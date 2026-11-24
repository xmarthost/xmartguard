package scanner

import (
	"crypto/sha256"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Files rewritten with the same bytes again and again (cache plugins'
// minified scripts and styles, generated config, counters) were read
// through every regular expression each time: business300's agent used a
// whole core for about 95 files a second while business200 checked 670 a
// second with 8% (2026-11-24). A file found clean is remembered with the
// hash of what was checked; the same path with the same bytes within
// cleanTTL, under the same rules, is not checked again. Changed bytes, a
// new path or new rules are checked as before.

// cleanTTL is how long a clean verdict for unchanged bytes is reused.
var cleanTTL = time.Hour

// cleanMax bounds the remembered files.
const cleanMax = 100000

type cleanEntry struct {
	sum [32]byte
	at  time.Time
}

var cleanSeen = struct {
	sync.Mutex
	m map[string]cleanEntry
}{m: map[string]cleanEntry{}}

// rulesGen changes whenever signatures are loaded again (hash list, ClamAV
// database, feed patterns): every remembered clean verdict is then void.
var rulesGen atomic.Int64

// RulesChanged voids the remembered clean verdicts.
func RulesChanged() { rulesGen.Add(1) }

// cleanKey ties a verdict to the rules that gave it.
func cleanKey(path string) string {
	return DetectionVersion + "\x00" + strconv.FormatInt(rulesGen.Load(), 10) + "\x00" + path
}

// sameCleanContent: this path held exactly these bytes when last found
// clean, recently.
func sameCleanContent(path string, sum [32]byte) bool {
	cleanSeen.Lock()
	defer cleanSeen.Unlock()
	e, ok := cleanSeen.m[cleanKey(path)]
	return ok && e.sum == sum && time.Since(e.at) < cleanTTL
}

func rememberClean(path string, sum [32]byte) {
	cleanSeen.Lock()
	defer cleanSeen.Unlock()
	if len(cleanSeen.m) >= cleanMax {
		cleanSeen.m = map[string]cleanEntry{}
	}
	cleanSeen.m[cleanKey(path)] = cleanEntry{sum, time.Now()}
}

// cachedVerdict checks content once per distinct bytes of a path.
func (s *Scanner) cachedVerdict(path, ext string, content []byte) (*Detection, error) {
	sum := sha256.Sum256(content)
	if sameCleanContent(path, sum) {
		return nil, nil
	}
	d, err := s.contentVerdict(path, ext, content)
	if d == nil && err == nil {
		rememberClean(path, sum)
	}
	return d, err
}

// HotFolder is one folder's share of realtime checking.
type HotFolder struct {
	Folder  string  `json:"folder"`
	Files   int64   `json:"files"`
	Seconds float64 `json:"seconds"` // time spent checking its files
}

// hotFolders counts the files realtime checks per folder and the time
// they take, so a profile can name what keeps the scanner busy.
type hotFolders struct {
	mu sync.Mutex
	m  map[string]HotFolder
}

// hotKey is the folder a file is counted under: at most six levels deep
// (/home/user/site/wp-content/cache/min), enough to name a plugin's folder.
func hotKey(p string) string {
	d := filepath.Dir(p)
	parts := strings.Split(strings.TrimPrefix(d, "/"), "/")
	if len(parts) > 6 {
		parts = parts[:6]
	}
	return "/" + strings.Join(parts, "/")
}

func (h *hotFolders) add(p string, took time.Duration) {
	k := hotKey(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.m == nil || len(h.m) > 20000 {
		h.m = map[string]HotFolder{}
	}
	f := h.m[k]
	f.Folder = k
	f.Files++
	f.Seconds += took.Seconds()
	h.m[k] = f
}

func (h *hotFolders) snapshot() map[string]HotFolder {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[string]HotFolder, len(h.m))
	for k, v := range h.m {
		out[k] = v
	}
	return out
}

// TopHotFolders compares two snapshots and returns the n folders that took
// the most checking time between them.
func TopHotFolders(before, after map[string]HotFolder, n int) []HotFolder {
	var out []HotFolder
	for k, a := range after {
		b := before[k]
		if a.Files < b.Files { // the table was reset meanwhile
			b = HotFolder{}
		}
		if d := (HotFolder{Folder: k, Files: a.Files - b.Files, Seconds: a.Seconds - b.Seconds}); d.Files > 0 {
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seconds > out[j].Seconds })
	if len(out) > n {
		out = out[:n]
	}
	for i := range out {
		out[i].Seconds = float64(int(out[i].Seconds*100)) / 100
	}
	return out
}

// HotFolders is a snapshot of the realtime checking per folder.
func (r *Realtime) HotFolders() map[string]HotFolder { return r.hot.snapshot() }
