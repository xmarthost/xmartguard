package scanner

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// What realtime protection watches (owner, 2026-11-14): the websites, as
// cPGuard does, not whole home folders. Abuse goes live from a website
// folder; a file kept elsewhere in a home folder is found the moment it is
// moved or copied into one, and by the scheduled scans. Fleet numbers
// (2026-11-14): 94-99% of all detections were in website folders. Watching
// only them keeps inotify watches (CloudLinux 8) and fanotify events
// (CloudLinux 9) down.
//
// Watched:
//   - every account's public_html and every domain's document root from
//     cPanel's userdata (addon and subdomains, inside public_html or not,
//     WordPress or not),
//   - Node.js and Python applications outside them (CloudLinux selector /
//     Passenger: "PassengerAppRoot" in a document root's .htaccess; cPanel
//     Application Manager: userdata applications.json),
//   - /tmp, /var/tmp and /dev/shm (PHP's upload and session folders, where
//     web shells land first; cPGuard watches PHP's temporary folders too).

var (
	rePassengerRoot = regexp.MustCompile(`(?im)^\s*PassengerAppRoot\s+"?([^"\r\n]+?)"?\s*$`)
	reAppPath       = regexp.MustCompile(`"(?:path|app_root|appRoot|root_directory)"\s*:\s*"([^"]+)"`)
)

// AppRoots lists Node.js and Python application folders of the accounts.
func AppRoots() []string {
	var out []string
	seen := map[string]bool{}
	add := func(home, p string) {
		p = strings.TrimSpace(p)
		if p == "" {
			return
		}
		if !filepath.IsAbs(p) {
			p = filepath.Join(home, p)
		}
		p = filepath.Clean(p)
		// Only inside the account's own home, never a system folder.
		if home == "" || (p != home && !strings.HasPrefix(p, home+"/")) || p == home || systemPath(p) || seen[p] {
			return
		}
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, u := range Users() {
		docroots := append([]string{u.WebRoot}, cpanelDocroots(u.Name)...)
		for _, d := range docroots {
			if d == "" {
				continue
			}
			b, err := os.ReadFile(filepath.Join(d, ".htaccess"))
			if err != nil || len(b) > 1<<20 {
				continue
			}
			for _, m := range rePassengerRoot.FindAllSubmatch(b, 20) {
				add(u.Home, string(m[1]))
			}
		}
		if b, err := os.ReadFile(filepath.Join(cpanelUserdata, u.Name, "applications.json")); err == nil && len(b) < 1<<20 {
			for _, m := range reAppPath.FindAllSubmatch(b, 200) {
				add(u.Home, string(m[1]))
			}
		}
	}
	return out
}

// rtRootsCache keeps RealtimeRoots for a few minutes: reading every
// account's userdata each minute is not needed for new domains to be
// picked up quickly enough.
var rtRootsCache struct {
	sync.Mutex
	at    time.Time
	roots []string
}

// RealtimeRootsTTL is how long RealtimeRoots are reused.
var RealtimeRootsTTL = 3 * time.Minute

// RealtimeRoots are the folders realtime protection watches: website
// document roots, application folders and the temporary folders, without
// one nested in another.
func RealtimeRoots() []string {
	rtRootsCache.Lock()
	defer rtRootsCache.Unlock()
	if rtRootsCache.roots != nil && time.Since(rtRootsCache.at) < RealtimeRootsTTL {
		return append([]string(nil), rtRootsCache.roots...)
	}
	roots := outermost(append(WebRoots(), AppRoots()...))
	// The temporary folders apart (nesting is judged among the websites).
	for _, p := range []string{"/tmp", "/var/tmp", "/dev/shm"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() && !slices.Contains(roots, p) {
			roots = append(roots, p)
		}
	}
	rtRootsCache.roots, rtRootsCache.at = roots, time.Now()
	return append([]string(nil), rtRootsCache.roots...)
}

// outermost drops duplicates and folders inside another listed folder.
func outermost(paths []string) []string {
	clean := map[string]bool{}
	for _, p := range paths {
		if p != "" {
			clean[filepath.Clean(p)] = true
		}
	}
	var out []string
	for p := range clean {
		inside := false
		for q := filepath.Dir(p); q != "/" && q != "."; q = filepath.Dir(q) {
			if clean[q] {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, p)
		}
	}
	return out
}
