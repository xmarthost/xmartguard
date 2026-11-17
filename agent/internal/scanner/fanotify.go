package scanner

import (
	"context"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Whole-filesystem realtime (owner, 2026-11-14: "har folder watch mein"):
// inotify needs a watch per folder, and the biggest servers have 5-6
// million folders (5.25 million watches still left 4-6 lakh folder trees to
// the hourly sweep). fanotify marks a whole filesystem at once (kernel 5.9+
// for names: FAN_REPORT_DFID_NAME), whatever the number of folders and from
// every mount namespace (CageFS), as Imunify360 and ClamAV's on-access
// scanner do. Each event names the folder by a file handle and the file by
// its name; the folder's path is resolved through our own mount, so a write
// made inside CageFS is seen at its real path. Where fanotify is not
// available (CloudLinux 8's 4.18 kernel), inotify and the sweep stay as they
// were.

// FanotifyEnabled can turn the whole-filesystem watcher off (tests).
var FanotifyEnabled = true

// FanInotifyCap: while fanotify covers the accounts, inotify watches are
// kept to this many (a second net for the first folders; the kernel memory
// of millions of watches is not needed). 1,000,000 kept ~1 GB of kernel
// memory and ~100 MB of the agent's on every CloudLinux 9 server for a
// net fanotify already covers (fleet, 2026-11-15: 0 folders unwatched).
var FanInotifyCap = 250000

const fanMask = unix.FAN_CLOSE_WRITE | unix.FAN_MOVED_TO | unix.FAN_CREATE | unix.FAN_ONDIR

type fanWatch struct {
	r      *Realtime
	fd     int
	mounts map[[2]int32]int // fsid -> an open folder on that filesystem (for open_by_handle_at)
	devs   map[uint64]bool  // filesystems covered
	roots  map[string]bool
	self   int32

	mu    sync.Mutex
	cache map[string]fanDir // folder handle -> path and whether its files are watched
}

type fanDir struct {
	path string
	ok   bool
	at   time.Time
}

// fanCacheTTL bounds how long a folder's resolved path is trusted (a folder
// renamed meanwhile is resolved again when a file is not found under it).
const fanCacheTTL = time.Minute

// startFanotify marks every filesystem holding a root. It returns nil when
// the kernel cannot (too old, no FID support on that filesystem): the
// caller keeps inotify alone.
func startFanotify(r *Realtime, roots []string) *fanWatch {
	if !FanotifyEnabled {
		return nil
	}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK|unix.FAN_REPORT_DFID_NAME, unix.O_RDONLY|unix.O_LARGEFILE)
	if err != nil {
		return nil
	}
	w := &fanWatch{r: r, fd: fd, mounts: map[[2]int32]int{}, devs: map[uint64]bool{}, roots: map[string]bool{}, self: int32(os.Getpid()), cache: map[string]fanDir{}}
	for _, root := range roots {
		var st unix.Stat_t
		if unix.Stat(root, &st) != nil {
			continue
		}
		w.roots[filepath.Clean(root)] = true
		if w.devs[uint64(st.Dev)] {
			continue
		}
		var sf unix.Statfs_t
		if unix.Statfs(root, &sf) != nil {
			continue
		}
		mfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
		if err != nil {
			continue
		}
		if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, fanMask, unix.AT_FDCWD, root); err != nil {
			unix.Close(mfd)
			r.S.Log.Info("whole-filesystem realtime not available here; inotify watches it", "root", root, "err", err)
			continue
		}
		w.mounts[sf.Fsid.Val] = mfd
		w.devs[uint64(st.Dev)] = true
	}
	if len(w.devs) == 0 {
		unix.Close(fd)
		return nil
	}
	return w
}

// covers reports whether a path's filesystem is watched whole.
func (w *fanWatch) covers(path string) bool {
	if w == nil {
		return false
	}
	var st unix.Stat_t
	return unix.Lstat(path, &st) == nil && w.devs[uint64(st.Dev)]
}

// coversAll: every root is on a filesystem watched whole.
func (w *fanWatch) coversAll(roots []string) bool {
	if w == nil {
		return false
	}
	for _, root := range roots {
		if _, err := os.Stat(root); err == nil && !w.covers(root) {
			return false
		}
	}
	return true
}

func (w *fanWatch) close() {
	unix.Close(w.fd)
	for _, m := range w.mounts {
		unix.Close(m)
	}
}

// run reads events until ctx ends.
func (w *fanWatch) run(ctx context.Context) {
	buf := make([]byte, 256*1024)
	pfd := []unix.PollFd{{Fd: int32(w.fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		if n, _ := unix.Poll(pfd, 200); n <= 0 {
			continue
		}
		for {
			n, err := unix.Read(w.fd, buf)
			if err != nil || n <= 0 {
				break
			}
			w.handle(buf[:n])
		}
	}
}

// fanMetaLen is sizeof(struct fanotify_event_metadata).
const fanMetaLen = 24

func (w *fanWatch) handle(buf []byte) {
	for off := 0; off+fanMetaLen <= len(buf); {
		evLen := int(binary.NativeEndian.Uint32(buf[off:]))
		metaLen := int(binary.NativeEndian.Uint16(buf[off+6:]))
		mask := binary.NativeEndian.Uint64(buf[off+8:])
		fd := int32(binary.NativeEndian.Uint32(buf[off+16:]))
		pid := int32(binary.NativeEndian.Uint32(buf[off+20:]))
		if evLen < fanMetaLen || off+evLen > len(buf) {
			return
		}
		ev := buf[off : off+evLen]
		off += evLen
		if fd >= 0 {
			unix.Close(int(fd)) // FID mode reports none; never leak one
		}
		w.r.events.Add(1)
		w.r.fanEvents.Add(1)
		if mask&unix.FAN_Q_OVERFLOW != 0 {
			w.r.overflow.Add(1)
			w.r.requestCatchUp(time.Now().Add(-10 * time.Minute))
			continue
		}
		if pid == w.self || metaLen >= len(ev) {
			continue // the agent's own writes (quarantine, restores)
		}
		dirKey, fsid, handle, name, ok := parseDFIDName(ev[metaLen:])
		if !ok || name == "" || name == "." {
			continue
		}
		dir, watched := w.resolve(dirKey, fsid, handle)
		if !watched {
			continue
		}
		full := filepath.Join(dir, name)
		if mask&unix.FAN_ONDIR != 0 {
			if mask&(unix.FAN_CREATE|unix.FAN_MOVED_TO) != 0 && !w.r.skip(full, name) {
				if w.r.OnPluginDir != nil && filepath.Base(dir) == "plugins" && filepath.Base(filepath.Dir(dir)) == "wp-content" {
					w.r.OnPluginDir(filepath.Dir(filepath.Dir(dir)))
				}
				if mask&unix.FAN_MOVED_TO != 0 {
					// A folder moved in with its files: scan them.
					select {
					case w.r.trees <- full:
					default:
					}
				}
			}
			continue
		}
		switch {
		case mask&(unix.FAN_CLOSE_WRITE|unix.FAN_MOVED_TO) != 0:
			if _, err := os.Lstat(full); err != nil {
				// The folder was renamed since it was cached: resolve again.
				w.forget(dirKey)
				if dir, ok := w.resolve(dirKey, fsid, handle); ok {
					full = filepath.Join(dir, name)
				}
			}
			w.r.queue(full)
		case mask&unix.FAN_CREATE != 0:
			// A link (symlink(), link()) is made without a write.
			if li, err := os.Lstat(full); err == nil && (li.Mode()&fs.ModeSymlink != 0 || (li.Mode().IsRegular() && li.Size() > 0)) {
				w.r.queue(full)
			}
		}
	}
}

// parseDFIDName reads the FAN_EVENT_INFO_TYPE_DFID_NAME record: the
// filesystem id, the folder's file handle and the entry's name.
func parseDFIDName(info []byte) (key string, fsid [2]int32, h unix.FileHandle, name string, ok bool) {
	for len(info) >= 4 {
		typ := info[0]
		ln := int(binary.NativeEndian.Uint16(info[2:]))
		if ln < 4 || ln > len(info) {
			return
		}
		rec := info[:ln]
		info = info[ln:]
		if typ != unix.FAN_EVENT_INFO_TYPE_DFID_NAME || len(rec) < 4+8+8 {
			continue
		}
		fsid[0] = int32(binary.NativeEndian.Uint32(rec[4:]))
		fsid[1] = int32(binary.NativeEndian.Uint32(rec[8:]))
		hb := int(binary.NativeEndian.Uint32(rec[12:]))
		ht := int32(binary.NativeEndian.Uint32(rec[16:]))
		if 20+hb > len(rec) {
			return
		}
		raw := rec[20 : 20+hb]
		rest := rec[20+hb:]
		if i := strings.IndexByte(string(rest), 0); i >= 0 {
			rest = rest[:i]
		}
		h = unix.NewFileHandle(ht, append([]byte(nil), raw...))
		key = strconv.Itoa(int(fsid[0])) + ":" + strconv.Itoa(int(fsid[1])) + ":" + strconv.Itoa(int(ht)) + ":" + string(raw)
		return key, fsid, h, string(rest), true
	}
	return
}

// resolve turns a folder handle into its path and whether files in it are
// watched (inside a root, not in a skipped folder).
func (w *fanWatch) resolve(key string, fsid [2]int32, h unix.FileHandle) (string, bool) {
	now := time.Now()
	w.mu.Lock()
	if d, ok := w.cache[key]; ok && now.Sub(d.at) < fanCacheTTL {
		w.mu.Unlock()
		return d.path, d.ok
	}
	w.mu.Unlock()
	mfd, ok := w.mounts[fsid]
	if !ok {
		return "", false
	}
	fd, err := unix.OpenByHandleAt(mfd, h, unix.O_PATH|unix.O_CLOEXEC)
	if err != nil {
		return "", false // the folder is gone
	}
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	unix.Close(fd)
	if err != nil || !strings.HasPrefix(path, "/") || strings.HasSuffix(path, " (deleted)") {
		return "", false
	}
	d := fanDir{path: path, ok: w.watched(path), at: now}
	w.mu.Lock()
	if len(w.cache) > 200000 {
		w.cache = map[string]fanDir{}
	}
	w.cache[key] = d
	w.mu.Unlock()
	return d.path, d.ok
}

func (w *fanWatch) forget(key string) {
	w.mu.Lock()
	delete(w.cache, key)
	w.mu.Unlock()
}

// addRoot takes in a root made later (a new hosting account); its
// filesystem must be one already marked.
func (w *fanWatch) addRoot(root string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.roots[filepath.Clean(root)] = true
	w.cache = map[string]fanDir{} // decisions under it may change
	w.mu.Unlock()
}

// watched: a folder inside a root whose every folder on the way is one the
// realtime scanner watches (the same rules as for inotify watches).
func (w *fanWatch) watched(dir string) bool {
	dir = filepath.Clean(dir)
	root := ""
	w.mu.Lock()
	for p := dir; ; p = filepath.Dir(p) {
		if w.roots[p] {
			root = p
		}
		if p == "/" || p == "." {
			break
		}
	}
	w.mu.Unlock()
	if root == "" {
		return false
	}
	p := root
	for _, part := range strings.Split(strings.TrimPrefix(strings.TrimPrefix(dir, root), "/"), "/") {
		if part == "" {
			continue
		}
		p = filepath.Join(p, part)
		if w.r.skip(p, part) {
			return false
		}
	}
	return true
}
