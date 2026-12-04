// Package scanner implements xPGuard's malware scanner: manual, scheduled
// and realtime scans, detection with xPGuard's own engine (behaviour
// rules, heuristics, signatures, YARA), and a reversible quarantine.
package scanner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/layout"
	"github.com/xmarthost/xmartguard/agent/internal/settings"
	"github.com/xmarthost/xmartguard/agent/internal/store"
	"github.com/xmarthost/xmartguard/agent/internal/wpcore"
)

// Finding is one detection.
type Finding struct {
	ID        int64  `json:"id"`
	ScanID    int64  `json:"scan_id"`
	Source    string `json:"source"`
	Path      string `json:"path"`
	Owner     string `json:"owner"`
	Category  string `json:"category"`
	Signature string `json:"signature"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Status    string `json:"status"`
	CreatedAt int64  `json:"created_at"`
	UpdatedAt int64  `json:"updated_at"`
	// AI scanner opinion, when one exists for this file content.
	AIVerdict    string `json:"ai_verdict,omitempty"`
	AIReason     string `json:"ai_reason,omitempty"`
	AIConfidence int    `json:"ai_confidence,omitempty"`
	AIModel      string `json:"ai_model,omitempty"`
	// AIInjected: the AI found malicious code added to a legitimate file
	// (it can be trimmed).
	AIInjected bool `json:"ai_injected,omitempty"`
	// Repeats: how often the quarantined file was written again.
	Repeats int64 `json:"repeats,omitempty"`
	// Note says how the file was cleaned.
	Note string `json:"note,omitempty"`
}

// Scan is one scan job.
type Scan struct {
	ID         int64  `json:"id"`
	Kind       string `json:"kind"`
	Target     string `json:"target"`
	Status     string `json:"status"`
	Files      int64  `json:"files"`
	Total      int64  `json:"total"` // files to check (scans before 0.21)
	Current    string `json:"current,omitempty"`
	Units      int64  `json:"units"`          // accounts or folders to scan
	UnitsDone  int64  `json:"units_done"`     // of them finished
	Unit       string `json:"unit,omitempty"` // the account or folder now
	Infected   int64  `json:"infected"`
	Initiator  string `json:"initiator"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
	Error      string `json:"error"`
}

// Scanner owns scan jobs and the quarantine.
type Scanner struct {
	// ignoreOwner: judge files by content even when root owns them
	// (UploadVerdict).
	ignoreOwner bool
	// NoHash skips the known-bad hash list (xpguard-agent check --no-hash,
	// to measure what the rules catch on their own).
	NoHash   bool
	DB       *sql.DB
	Settings *settings.Store
	Log      *slog.Logger
	// OnFinding is called for every new detection (notifications).
	OnFinding func(Finding)
	// OnReinfection is called when a quarantined file keeps coming back.
	OnReinfection func(Finding)
	// OnHtaccessStorm is called when an attack kit writes its .htaccess
	// lock into many folders of one account (the account is taken over).
	OnHtaccessStorm func(owner string, n int, sample string)
	// OnSignaturePaused is called when a signature quarantined SpikeLimit
	// files within an hour and is paused (see spike.go).
	OnSignaturePaused func(signature string, n int)
	// OnClean is called for new or changed code files the realtime scanner
	// found clean (the AI scanner's "all files" mode).
	OnClean func(path string, info fs.FileInfo)
	// KnownGood reports content that is an official file (WordPress core);
	// it is never flagged, whatever a rule or hash says.
	KnownGood func(md5 [16]byte) bool
	// KnownGoodPath reports an unmodified file of a published plugin
	// (checked against the official checksums of its version).
	KnownGoodPath func(path string, md5 [16]byte) bool
	// KnownPluginFile reports an unmodified file of a published plugin
	// version (slug, version, path inside the plugin's folder): the files
	// of a plugin's zip (WP-CLI's download cache, an uploaded package).
	KnownPluginFile func(slug, version, rel string, md5 [16]byte) bool
	// Cleared reports content (by SHA-256) the AI scanner or an
	// administrator found clean; it is not flagged again.
	Cleared func(sha256 string) bool
	// Unconfirmed reports a clean verdict that does not hold for this file
	// (cleared only by the AI, for a signature that nearly always catches
	// real malware or a place where malware hides): the file is flagged
	// again for an administrator to decide. signature is "" before the
	// content is checked.
	Unconfirmed func(sha256, path, signature string) bool

	mu      sync.Mutex
	storms  map[string]*htStorm
	spikes  map[string]*spikeCount
	cancels map[int64]context.CancelFunc
	sem     chan struct{}
	small   chan struct{} // one-folder scans (a new website, a path): not behind a full scan
	users   map[uint32]string
	// interrupted: new websites' scans an agent restart cut off.
	interrupted []queuedScan
}

type queuedScan struct{ target, initiator string }

// ScanRootFiles makes the scanner look at files owned by root. It is off:
// root's files are the system's (cPanel builds, SpamAssassin's compiled
// rules, package managers), and a hacked website can only create files as
// its account's user. Tests, which run as root, turn it on.
var ScanRootFiles = false

// UploadVerdict judges a file uploaded through a web form (the WAF upload
// approver): by its content, whoever owns it. The web server writes the
// temporary copy, as root on some setups, and root's files are skipped as
// the system's (ScanRootFiles), so every upload came out "clean": a
// one-line `system($_GET["cmd"])` shell, an eval(base64_decode()) loader,
// even the agent's own quarantined malware (server1.superfast,
// 2026-12-03). Nil when nothing is found.
func UploadVerdict(path string) *Detection {
	info, err := os.Stat(path)
	if err != nil || info.Size() > 32<<20 {
		return nil
	}
	s := NewOffline()
	s.ignoreOwner = true
	d, _ := s.CheckFile(path, info, settings.Scanner{MaxFileSizeMB: 32})
	return d
}

// New creates a scanner and marks scans interrupted by a restart as failed.
func New(db *sql.DB, st *settings.Store, log *slog.Logger) *Scanner {
	s := &Scanner{DB: db, Settings: st, Log: log, cancels: map[int64]context.CancelFunc{}, sem: make(chan struct{}, 1), small: make(chan struct{}, 1), users: map[uint32]string{},
		KnownGood: wpcore.Default().Known}
	if rows, err := db.Query(`SELECT target, initiator FROM scans WHERE kind = 'new' AND status IN ('queued','running') ORDER BY id`); err == nil {
		for rows.Next() {
			var q queuedScan
			if rows.Scan(&q.target, &q.initiator) == nil {
				s.interrupted = append(s.interrupted, q)
			}
		}
		rows.Close()
	}
	_, _ = db.Exec(`UPDATE scans SET status = 'failed', error = 'interrupted by agent restart', finished_at = ? WHERE status IN ('queued','running')`, store.Now())
	return s
}

// RestartNewSiteScans starts again the new websites' scans an agent restart
// (an update) cut off: their websites are not new any more when the agent
// looks again, so nothing else would scan them before the daily scan
// (business100 had six waiting, 2026-11-17). Returns how many.
func (s *Scanner) RestartNewSiteScans() int {
	s.mu.Lock()
	list := s.interrupted
	s.interrupted = nil
	s.mu.Unlock()
	n := 0
	for _, q := range list {
		if st, err := os.Stat(q.target); err != nil || !st.IsDir() {
			continue
		}
		if _, err := s.Start("new", q.target, q.initiator); err == nil {
			n++
		}
	}
	return n
}

// QuarantineDir holds quarantined files.
func QuarantineDir() string { return filepath.Join(store.StateDir(), "quarantine") }

// forbidden are never scanned or acted on.
// (/var/imunify360 holds Imunify360's own cleanup storage: copies of the
// files it cleaned, kept by that product, not a site's files; 23 were
// quarantined on business600, 2026-11-01.)
var forbidden = []string{"/proc", "/sys", "/dev", "/run", "/boot", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/var/imunify360"}

// scannable are writable temp areas inside forbidden trees that malware
// uses (/dev/shm); they are scanned like any other directory.
var scannable = []string{"/dev/shm", "/run/shm"}

// systemPath reports a path that must never be scanned or acted on.
func systemPath(p string) bool { return underAny(p, forbidden) && !underAny(p, scannable) }

// skipAnywhere are skipped at any depth: bind mounts and caches.
var skipAnywhere = map[string]bool{"virtfs": true, ".cagefs": true, ".trash": true}

// skipInHome are skipped directly inside a home directory (mailboxes, panel data).
var skipInHome = map[string]bool{"mail": true, ".cpanel": true, "etc": true, "logs": true, "tmp": false, ".cache": true, ".spamassassin": true}

func underAny(p string, prefixes []string) bool {
	for _, f := range prefixes {
		if p == f || strings.HasPrefix(p, f+"/") {
			return true
		}
	}
	return false
}

// ValidateTarget checks a user-supplied scan path.
func ValidateTarget(p string) (string, error) {
	if !filepath.IsAbs(p) {
		return "", errors.New("path must be absolute")
	}
	p = filepath.Clean(p)
	if p == "/" {
		return "", errors.New("scanning / is not allowed; use a Full scan")
	}
	if systemPath(p) || underAny(p, []string{store.StateDir(), store.HomeDir, layout.OldHomeDir}) {
		return "", fmt.Errorf("%s is a system path and cannot be scanned", p)
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", fmt.Errorf("path not found: %s", p)
	}
	if !st.IsDir() && !st.Mode().IsRegular() {
		return "", errors.New("path must be a directory or a regular file")
	}
	return p, nil
}

// HostingUser is an account whose files are scanned.
type HostingUser struct {
	Name    string `json:"name"`
	Home    string `json:"home"`
	WebRoot string `json:"web_root"`
}

// Account sources (variables for tests).
var (
	passwdFile     = "/etc/passwd"
	cpanelUsersDir = "/var/cpanel/users"
	cpanelUserdata = "/var/cpanel/userdata"
)

// Users lists hosting accounts: cPanel users when present, otherwise regular
// users (uid >= 1000) with a home directory. Homes may be on any partition
// (/home, /home2, /home3, /var/www/vhosts, …).
func Users() []HostingUser {
	cp := map[string]bool{}
	if entries, err := os.ReadDir(cpanelUsersDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") && e.Name() != "system" {
				cp[e.Name()] = true
			}
		}
	}
	f, err := os.Open(passwdFile)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []HostingUser
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		parts := strings.Split(sc.Text(), ":")
		if len(parts) < 7 {
			continue
		}
		uid, _ := strconv.Atoi(parts[2])
		name, home := parts[0], filepath.Clean(parts[5])
		// A home of "/" or a system folder is never an account's own folder,
		// even when cPanel lists the user: cPanel keeps a "nobody" entry
		// (home "/") in /var/cpanel/users, and scanning it as an account
		// walked every home on the server a second time (fleet, 2026-11-16:
		// full scans ran twice as long).
		if home == "/" || home == "." || systemPath(home) || home == "/nonexistent" {
			continue
		}
		if len(cp) > 0 {
			if !cp[name] {
				continue
			}
		} else if uid < 1000 || uid >= 60000 {
			continue
		}
		if st, err := os.Stat(home); err != nil || !st.IsDir() {
			continue
		}
		web := filepath.Join(home, "public_html")
		if _, err := os.Stat(web); err != nil {
			web = ""
		}
		out = append(out, HostingUser{Name: name, Home: home, WebRoot: web})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return dropParentHomes(out)
}

// dropParentHomes leaves out a "home" that holds other accounts' homes (a
// user whose home is /home or /home2): its folder is not one account's, and
// scanning it would scan those accounts again.
func dropParentHomes(users []HostingUser) []HostingUser {
	homes := make([]string, 0, len(users))
	for _, u := range users {
		homes = append(homes, u.Home)
	}
	out := users[:0]
	for _, u := range users {
		parent := false
		for _, h := range homes {
			if h != u.Home && strings.HasPrefix(h, u.Home+"/") {
				parent = true
				break
			}
		}
		if !parent {
			out = append(out, u)
		}
	}
	return out
}

// FullRoots are the directories covered by a full scan.
func FullRoots() []string {
	var roots []string
	for _, u := range Users() {
		roots = append(roots, u.Home)
	}
	for _, p := range []string{"/var/www", "/tmp", "/var/tmp", "/dev/shm"} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			roots = append(roots, p)
		}
	}
	return roots
}

// WebRoots are the document roots used by quick scans: every account's
// public_html plus cPanel addon/subdomain document roots outside it.
func WebRoots() []string {
	var roots []string
	seen := map[string]bool{}
	add := func(p string) {
		p = filepath.Clean(p)
		if !seen[p] {
			seen[p] = true
			roots = append(roots, p)
		}
	}
	for _, u := range Users() {
		if u.WebRoot != "" {
			add(u.WebRoot)
		}
		for _, d := range cpanelDocroots(u.Name) {
			if d != u.WebRoot && !underAny(d, []string{u.WebRoot}) {
				if st, err := os.Stat(d); err == nil && st.IsDir() {
					add(d)
				}
			}
		}
	}
	if st, err := os.Stat("/var/www/html"); err == nil && st.IsDir() {
		add("/var/www/html")
	}
	return roots
}

var reDocroot = regexp.MustCompile(`^documentroot:\s*(\S+)`)

// cpanelDocroots lists the document roots of an account's domains
// (/var/cpanel/userdata/<user>/<domain>: "documentroot: /home2/u/addon.com").
func cpanelDocroots(user string) []string {
	dir := filepath.Join(cpanelUserdata, user)
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range files {
		n := f.Name()
		if f.IsDir() || n == "main" || strings.HasSuffix(n, ".cache") || strings.HasSuffix(n, ".json") || strings.HasSuffix(n, ".yaml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil || len(b) > 1<<20 {
			continue
		}
		for _, line := range strings.Split(string(b), "\n") {
			if m := reDocroot.FindStringSubmatch(strings.TrimSpace(line)); m != nil && filepath.IsAbs(m[1]) && !systemPath(m[1]) {
				out = append(out, filepath.Clean(m[1]))
			}
		}
	}
	return out
}

// ELF file types (e_type).
const (
	elfExec = 2
	elfDyn  = 3
)

// elfType reads e_type from an ELF header (0 when too short).
func elfType(head []byte) int {
	if len(head) < 18 || !IsELF(head) {
		return 0
	}
	if head[5] == 2 { // big-endian
		return int(head[16])<<8 | int(head[17])
	}
	return int(head[17])<<8 | int(head[16])
}

func (s *Scanner) owner(uid uint32) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.users[uid]; ok {
		return n
	}
	n := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(n); err == nil {
		n = u.Username
	}
	s.users[uid] = n
	return n
}

// Detection is the result of checking one file.
type Detection struct {
	Category  string
	Signature string
}

// ErrTrusted is returned (with a nil detection) for content that must not be
// flagged by any engine: official WordPress core files and files the AI or
// an administrator found clean. Callers treat it as clean and skip YARA for
// the file.
var ErrTrusted = errors.New("trusted content")

// CheckFile applies whitelist/blacklist rules and signatures to one file,
// then the portal's signature decisions (AI Learning).
func (s *Scanner) CheckFile(path string, info fs.FileInfo, cfg settings.Scanner) (*Detection, error) {
	d, err := s.checkFile(path, info, cfg)
	if d != nil {
		d = applyOverride(d)
	}
	return d, err
}

// bareNameCode are the file types a whitelist entry must name by full path.
var bareNameCode = map[string]bool{".php": true, ".phtml": true, ".phar": true, ".inc": true, ".js": true, ".sh": true,
	".pl": true, ".py": true, ".cgi": true, ".htaccess": true, ".so": true, "": true}

func (s *Scanner) checkFile(path string, info fs.FileInfo, cfg settings.Scanner) (*Detection, error) {
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, nil
	}
	name := filepath.Base(path)
	for _, w := range cfg.WhitelistPaths {
		// A bare name (no folder) would exempt that file name on every
		// account: it is not enough for code (audit A2 F7).
		if (w == name && !bareNameCode[extOf(name)]) || w == path || (strings.HasPrefix(w, "/") && strings.HasPrefix(path, strings.TrimRight(w, "/")+"/")) {
			return nil, nil
		}
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		if st.Uid == 0 && !ScanRootFiles && !s.ignoreOwner {
			return nil, ErrTrusted // the system's own file (no YARA either)
		}
		owner := s.owner(st.Uid)
		for _, u := range cfg.WhitelistUsers {
			if u == owner {
				return nil, nil
			}
		}
	}
	for _, b := range cfg.BlacklistNames {
		if b == name {
			return &Detection{CatVirus, "XG-BLACKLIST.FileName"}, nil
		}
	}
	ext := extOf(name)
	if dataFile(path, ext) {
		return nil, ErrTrusted
	}
	if ScriptExts[ext] && info.Size() <= int64(cfg.MaxFileSizeMB)<<20 {
		content, err := readScanned(path, info, int64(cfg.MaxFileSizeMB)<<20)
		if err != nil {
			return nil, err
		}
		return s.cachedVerdict(path, ext, content)
	}
	// Known-bad hash lookup: only hash a file whose exact size matches an entry
	// in our blocklist, so this stays cheap across a full scan.
	if hdb := activeHashDB(); !s.NoHash && hdb.SizeKnown(info.Size()) {
		if label := hdb.LookupSums(info.Size(), func() (string, string) { return sha256File(path), md5File(path) }); label != "" {
			if s.clearedFile(path) {
				return nil, ErrTrusted
			}
			return &Detection{CatVirus, label}, nil
		}
	}
	if ScriptExts[ext] {
		if bigPHPExts[ext] {
			return s.bigScriptVerdict(path, ext, info)
		}
		return nil, nil // larger than the size limit
	}
	if ext == ".zip" {
		if backupArchive(path) {
			return nil, nil
		}
		d := scanZipKnown(path, info.Size(), s.KnownPluginFile)
		if d != nil && s.clearedFile(path) {
			return nil, ErrTrusted
		}
		return d, nil
	}
	f, err := openScanned(path, info)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 20)
	n, _ := io.ReadFull(f, head)
	f.Close()
	if IsELF(head[:n]) {
		d, err := binaryCheck(path, head[:n])
		if d != nil && s.clearedFile(path) {
			return nil, ErrTrusted
		}
		return d, err
	}
	// PHP in a temporary folder under any name: droppers write the code
	// they received to /tmp/temp_<hash>.temp and include it (seen running
	// for zeeittechnology.com and grandsphereexports.com on business100,
	// 2026-12-04); ".temp" is no script extension, so it was never read.
	if tmpScriptPath(path) && startsLikePHP(head[:n]) && info.Size() <= int64(cfg.MaxFileSizeMB)<<20 {
		content, err := readScanned(path, info, int64(cfg.MaxFileSizeMB)<<20)
		if err != nil {
			return nil, err
		}
		return s.cachedVerdict(path, ".php", content)
	}
	return nil, nil
}

// tmpScriptPath: a temporary folder of the server or of an account.
func tmpScriptPath(path string) bool {
	for _, d := range []string{"/tmp/", "/var/tmp/", "/dev/shm/"} {
		if strings.HasPrefix(path, d) {
			return true
		}
	}
	parts := strings.Split(path, "/")
	d := homeDepth(parts)
	return d > 0 && len(parts) > d+2 && parts[d+1] == "tmp"
}

// startsLikePHP: a PHP open tag at the start (after a byte-order mark or
// white space).
func startsLikePHP(head []byte) bool {
	h := bytes.ToLower(bytes.TrimLeft(head, " \t\r\n\ufeff"))
	return bytes.HasPrefix(h, []byte("<?php")) || bytes.HasPrefix(h, []byte("<?="))
}

// contentVerdict judges a script's content (read up to the size limit):
// checkFile and Recheck share it, so a quarantined copy is judged the way a
// fresh scan judges the file (audit A2 F17). ErrTrusted: known good.
func (s *Scanner) contentVerdict(path, ext string, content []byte) (*Detection, error) {
	sum := md5.Sum(content)
	if s.KnownGood != nil && s.KnownGood(sum) {
		return nil, ErrTrusted
	}
	if s.KnownGoodPath != nil && s.KnownGoodPath(path, sum) {
		return nil, ErrTrusted
	}
	// Softaculous and WP Toolkit login helpers (see hostingtools.go)
	// and translation files: trusted by shape, but only after the
	// known-bad hash lookup below.
	shapeOK := trustedHostingTool(path, content) || translationFile(path, content)
	// Content found clean whose verdict depends on what matches it (see
	// Unconfirmed): checked again once a signature matched.
	clearedSum := ""
	if s.Cleared != nil {
		sum := sha256.Sum256(content)
		hs := hex.EncodeToString(sum[:])
		if s.isCleared(hs, path, "") {
			return nil, ErrTrusted
		}
		if s.Cleared(hs) {
			clearedSum = hs
		}
	}
	final := func(d *Detection) (*Detection, error) {
		if d != nil && clearedSum != "" && s.isCleared(clearedSum, path, d.Signature) {
			return nil, ErrTrusted
		}
		return d, nil
	}
	// Known-bad hash lookup: only for an exact size in the blocklist.
	if hdb := activeHashDB(); !s.NoHash && hdb.SizeKnown(int64(len(content))) {
		if label := hdb.LookupSums(int64(len(content)), func() (string, string) {
			h, m := sha256.Sum256(content), md5.Sum(content)
			return hex.EncodeToString(h[:]), hex.EncodeToString(m[:])
		}); label != "" {
			return final(&Detection{CatVirus, label})
		}
	}
	if shapeOK {
		return nil, ErrTrusted
	}
	if d := hiddenHexScript(path, content); d != nil {
		return final(d)
	}
	// The business100 incident (shellpersist.go): shell startup files,
	// its web shell families and gambling doorway folders.
	if d := shellStartup(path, content); d != nil {
		return final(d)
	}
	if !IsELF(content) {
		if d := incidentShells(ext, content, lowerASCII(content)); d != nil {
			return final(d)
		}
		if d := gamblingDoorwayFolder(path, ext, content); d != nil {
			return final(d)
		}
	}
	// A PHP file planted among WordPress core's styles and images, hidden
	// or in the logs folder.
	// (Not a macOS AppleDouble file: "._name.php" beside a folder unpacked
	// from a Mac archive holds the original's metadata, no code.)
	if bigPHPExts[ext] && !appleDouble(content) && !inertPHP(content) {
		if d := plantedInCore(path); d != nil {
			return final(d)
		}
		if d := plantedByName(path, plantedMode); d != nil {
			return final(d)
		}
	}
	// Phishing kit pages, casino doorways and their printers, C2 address
	// files (kits.go).
	if d := kitByPlace(path, ext, content); d != nil {
		return final(d)
	}
	if d := placeRules(path, ext, content); d != nil {
		return final(d)
	}
	// The Alfa shell's helpers, SSI and Perl CGI shells (remoteshell.go).
	if d := shellKit(path, ext, content); d != nil {
		return final(d)
	}
	// A program, whatever it is called (also disguised as an image).
	if IsELF(content) {
		return binaryCheck(path, content)
	}
	// (Also tools shipped without the extension: vendor/phpunit/phpunit/
	// tools/composer, ~/composer.)
	if ext == ".phar" || ext == "" && bytes.Contains(content, []byte("__HALT_COMPILER")) {
		if d, ok := scanPhar(content); ok {
			return final(d)
		}
	}
	// A PHP file that stops before running anything (a Joomla page cache
	// file holds the saved page, code samples and all, after
	// '<?php die("Access Denied"); ?>') is not judged by its text; known
	// malware bytes still are (below).
	if !(bigPHPExts[ext] && inertPHP(content)) {
		// (Encoded data in a package's own tests - keccak and bitwasp test
		// vectors, SwiftMailer's NTLM samples, geo-io's WKB fixtures - is
		// test data: that weak sign there is no finding, the rules below
		// still read the file.)
		if d := analyze(ext, content); d != nil && !packageTestData(path, d) {
			return final(capHeuristic(path, ext, d))
		}
		if r := Match(ext, content); r != nil {
			return final(&Detection{r.Category, r.Name})
		}
	}
	// ClamAV-format databases (installed ClamAV, subscriptions).
	if d := clamCheck(content); d != nil {
		return final(d)
	}
	// Byte patterns from public feeds (Linux Malware Detect): reported
	// as suspicious so the AI scanner confirms them first.
	if name := feedPatterns.Match(content); name != "" {
		return final(&Detection{CatSuspicious, "LMD." + name})
	}
	return nil, nil
}

// bigPHPExts are PHP files judged by their start and end when they are
// larger than the size limit: a web shell padded past it (an 11 MB file
// with the code at one end) was never read. Other big scripts (JS
// bundles, data) stay unread.
var bigPHPExts = map[string]bool{".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php7": true,
	".php8": true, ".pht": true, ".inc": true}

// bigScriptEdge is how much of each end of a big PHP file is read.
const bigScriptEdge = 2 << 20

// bigScriptVerdict judges a PHP file over the size limit by its first and
// last bigScriptEdge bytes. An official plugin file (whole-file checksum)
// stays trusted.
func (s *Scanner) bigScriptVerdict(path, ext string, info fs.FileInfo) (*Detection, error) {
	if info.Size() > 1<<30 {
		return nil, nil
	}
	f, err := openScanned(path, info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	var sum [16]byte
	copy(sum[:], h.Sum(nil))
	if (s.KnownGood != nil && s.KnownGood(sum)) || (s.KnownGoodPath != nil && s.KnownGoodPath(path, sum)) {
		return nil, ErrTrusted
	}
	head := make([]byte, bigScriptEdge)
	n, _ := f.ReadAt(head, 0)
	tail := make([]byte, bigScriptEdge)
	m, _ := f.ReadAt(tail, max(0, info.Size()-bigScriptEdge))
	content := append(append(head[:n:n], '\n'), tail[:m]...)
	return s.contentVerdict(path, ext, content)
}

// knownBadHash reports a finding whose exact content is in the known-bad
// hash DB.
func (s *Scanner) knownBadHash(path string, f *Finding) bool {
	hdb := activeHashDB()
	if f.SHA256 == "" || !hdb.SizeKnown(f.Size) {
		return false
	}
	return hdb.LookupSums(f.Size, func() (string, string) { return f.SHA256, md5File(path) }) != ""
}

// clearedFile reports whether the AI scanner or an administrator cleared
// this exact file content. Files whose content is not read for scanning
// (archives, binaries, large files) are hashed only once something matched,
// so a clean verdict holds for them too until the file changes.
func (s *Scanner) clearedFile(path string) bool {
	if s.Cleared == nil {
		return false
	}
	sum := sha256File(path)
	return sum != "" && s.isCleared(sum, path, "")
}

// isCleared: a clean verdict for this content that holds for this file.
func (s *Scanner) isCleared(sum, path, signature string) bool {
	if s.Cleared == nil || !s.Cleared(sum) {
		return false
	}
	return s.Unconfirmed == nil || !s.Unconfirmed(sum, path, signature)
}

// binaryCheck flags executables inside web-accessible directories.
// Only programs and shared libraries count: relocatable objects (.o, e.g.
// SpamAssassin's sa-compile output in /var/tmp) and core dumps cannot run.
func binaryCheck(path string, head []byte) (*Detection, error) {
	if t := elfType(head); t != elfExec && t != elfDyn {
		return nil, nil
	}
	parts := strings.Split(path, "/")
	base := filepath.Base(path)
	// Hidden: the file or a folder it is in (not the account's own dot
	// folders such as ~/.local, which hold developer tools).
	hidden := strings.HasPrefix(base, ".")
	for i, part := range parts[:len(parts)-1] {
		if i > homeDepth(parts)+1 && strings.HasPrefix(part, ".") && part != ".well-known" {
			hidden = true
		}
	}
	// Build and package folders hold real programs and libraries: npm's
	// node_modules (and copies of it), Python virtual environments,
	// Composer's vendor, Android/CMake build output.
	lib := reSharedLib.MatchString(base)
	if reDevDir.MatchString(path) {
		// WordPress plugins ship PHP packages, not programs: in wp-content
		// a package folder holds only image tools (webp-convert's
		// cwebp-120-linux-x86-64) and libraries. Malware hid a botnet
		// program in wp-rocket/vendor/monolog/.../SyslogUdp/.
		if !strings.Contains(path, "/wp-content/") || lib || imageTools[strings.ToLower(strings.SplitN(base, "-", 2)[0])] {
			return nil, nil
		}
	}
	web, wpContent := false, false
	for i, part := range parts {
		switch {
		// WordPress core never ships programs: one in wp-includes or
		// wp-admin is malware (botnet binaries hide there).
		case part == "wp-includes" || part == "wp-admin":
			return &Detection{CatVirus, "Binary.ELF.InWordPressCore"}, nil
		// Some plugins ship image tools (cwebp, jpegtran); a hidden one, or
		// one named like a system service, is not one of them.
		case part == "wp-content":
			web, wpContent = true, true
		case part == "public_html" || part == "www" || part == "html" || part == "tmp" || part == "shm":
			web = true
		// An addon domain's document root: /home/user/example.com/.
		case i >= 3 && i == homeDepth(parts)+1 && reDomainDir.MatchString(part):
			web = true
		}
	}
	switch {
	case web && hidden:
		return &Detection{CatVirus, "Binary.ELF.HiddenInWebsite"}, nil
	case web && SystemServiceName(base):
		return &Detection{CatVirus, "Binary.ELF.FakeSystemService"}, nil
	// Anywhere in the account (not a build folder): gsocket's program as
	// ~/.ssh/authorized_key/sshd (business100, 2026-12-04).
	case homeDepth(parts) > 0 && SystemServiceName(base) && !lib:
		return &Detection{CatVirus, "Binary.ELF.FakeSystemService"}, nil
	// Image optimizers ship their tools (EWWW: optipng, gifsicle,
	// jpegtran, pngquant, cwebp), and applications their libraries (.so).
	case wpContent && imageTools[strings.ToLower(base)], lib:
		return nil, nil
	case wpContent:
		return &Detection{CatBinary, "Binary.ELF.InWordPressContent"}, nil
	case web:
		return &Detection{CatBinary, "Binary.ELF.InWebOrTempDir"}, nil
	case accountConfigProgram(path):
		return &Detection{CatBinary, "Binary.ELF.InAccountConfig"}, nil
	}
	return nil, nil
}

var (
	reDevDir = regexp.MustCompile(`/(?:node_modules[^/]*|venv|\.venv|site-packages|vendor|\.cxx|\.gradle|\.dart_tool|CMakeFiles)/`)
	// Shared libraries and native modules (Node, Bare) load into an
	// application; they are not run on their own.
	reSharedLib = regexp.MustCompile(`\.(?:so(?:\.[0-9.]+)?|node|bare)$`)
	imageTools  = map[string]bool{"optipng": true, "gifsicle": true, "jpegtran": true, "pngquant": true, "cwebp": true, "dwebp": true,
		"gif2webp": true, "avifenc": true, "jpegoptim": true, "pngout": true, "advpng": true, "svgcleaner": true, "cjpeg": true}
)

// systemServices are names malware gives its programs to pass for the
// operating system's own (seen running from wp-content: polkitd, gdm3,
// kthreadd, journald, networkd, resolved, dbus-daemon).
var systemServices = map[string]bool{"polkitd": true, "gdm3": true, "gdm": true, "kthreadd": true, "systemd": true, "journald": true,
	"networkd": true, "resolved": true, "dbus-daemon": true, "avahi-daemon": true, "sshd": true, "crond": true, "cron": true, "rsyslogd": true,
	"udevd": true, "init": true, "agetty": true, "irqbalance": true, "auditd": true, "kworker": true, "ksoftirqd": true, "kswapd0": true,
	"migration": true, "watchdogd": true, "atd": true, "bash": true, "sh": true, "httpd": true, "nginx": true, "php-fpm": true, "mysqld": true}

// SystemServiceName reports a program name the operating system uses
// (systemd-*, kworker/0:1 and similar included).
func SystemServiceName(name string) bool {
	n := strings.TrimPrefix(strings.ToLower(name), ".")
	if i := strings.IndexAny(n, "/:"); i > 0 {
		n = n[:i]
	}
	return systemServices[n] || strings.HasPrefix(n, "systemd-") || strings.HasPrefix(n, "kworker")
}

// reDomainDir is a folder named like a domain (example.com, shop.example.pk),
// not a versioned tool (node-v18.17.0-linux-x64, python3.11).
var reDomainDir = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,24}$`)

// homeDepth is the index of the account folder in /home*/user/... (-1 if
// the path is not in a home directory).
func homeDepth(parts []string) int {
	for i, p := range parts {
		if i == 1 && strings.HasPrefix(p, "home") {
			return 2
		}
	}
	return -1
}

func md5File(path string) string {
	f, err := openScanned(path, nil)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := md5.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func sha256File(path string) string {
	f, err := openScanned(path, nil)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Record stores a detection and applies the configured action.
func (s *Scanner) Record(scanID int64, source, path string, info fs.FileInfo, d Detection) (Finding, error) {
	now := store.Now()
	sum := ""
	if d.Category != CatSymlink {
		sum = sha256File(path)
	}
	// The AI scanner's (or an administrator's) clean verdict is final for this
	// exact content, whatever the file type and however it was found: it is
	// not recorded or quarantined again until the file changes.
	if sum != "" && s.isCleared(sum, path, d.Signature) {
		return Finding{}, errExists
	}
	f := Finding{ScanID: scanID, Source: source, Path: path, Category: d.Category, Signature: d.Signature,
		SHA256: sum, Size: info.Size(), Status: "detected", CreatedAt: now, UpdatedAt: now}
	uid, gid := -1, -1
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		f.Owner = s.owner(st.Uid)
		uid, gid = int(st.Uid), int(st.Gid)
	}
	// A file that is already tracked (same path and content) is reported
	// again in this scan with its current signature, and the configured
	// action is applied if it was only reported before (for example when the
	// server was on "notify" and is now on "quarantine"). Ignored files stay
	// ignored. A quarantined file that is back on disk is a re-infection and
	// is recorded as a new finding below.
	var existing int64
	var status string
	if err := s.DB.QueryRow(`SELECT id, status FROM findings WHERE path = ? AND sha256 = ? AND status IN ('detected','disabled','ignored') ORDER BY id DESC LIMIT 1`, path, f.SHA256).Scan(&existing, &status); err == nil {
		if status == "ignored" {
			return Finding{}, errExists
		}
		_, _ = s.DB.Exec(`UPDATE findings SET scan_id = CASE WHEN ? > 0 THEN ? ELSE scan_id END, category = ?, signature = ?, updated_at = ? WHERE id = ?`,
			scanID, scanID, d.Category, d.Signature, now, existing)
		f.ID, f.Status = existing, status
		if status == "detected" {
			s.applyAction(&f, d, path)
		}
		return f, nil
	}
	// The same file back after it was quarantined: something keeps writing
	// it (a running process, a cron job, a malicious plugin or database
	// entry). One copy is kept already, so the file is removed again and the
	// finding counts the return instead of adding a row, a notification
	// and an email every time.
	if f.SHA256 != "" {
		var qid int64
		var repeats int64
		// Also a changed copy with the same detection at the same place (a
		// kit rewrites its .htaccess with another shell's name): one copy
		// is in quarantine already, the others are removed, not kept
		// (owner, 2026-11-14: space, and no "too many quarantined").
		if err := s.DB.QueryRow(`SELECT id, repeats FROM findings WHERE path = ? AND (sha256 = ? OR signature = ?) AND status = 'quarantined' ORDER BY id DESC LIMIT 1`, path, f.SHA256, d.Signature).Scan(&qid, &repeats); err == nil && s.actionFor(d.Category, f.Owner) == settings.ActionQuarantine {
			if sha256File(path) == f.SHA256 && removeReturned(path, d, info) == nil {
				repeats++
				_, _ = s.DB.Exec(`UPDATE findings SET repeats = ?, updated_at = ?, scan_id = CASE WHEN ? > 0 THEN ? ELSE scan_id END WHERE id = ?`, repeats, now, scanID, scanID, qid)
				f.ID, f.Status, f.Repeats = qid, "quarantined", repeats
				if s.OnReinfection != nil && reinfectionAlert(repeats) {
					s.OnReinfection(f)
				}
				return f, nil
			}
		}
	}
	res, err := s.DB.Exec(`INSERT INTO findings (scan_id, source, path, owner, category, signature, sha256, size, status, created_at, updated_at, orig_mode, orig_uid, orig_gid)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, scanID, source, path, f.Owner, f.Category, f.Signature, f.SHA256, f.Size, f.Status, now, now, int(info.Mode().Perm()), uid, gid)
	if err != nil {
		return f, err
	}
	f.ID, _ = res.LastInsertId()
	s.applyAction(&f, d, path)
	s.Log.Info("detection", "path", path, "signature", d.Signature, "category", d.Category, "status", f.Status)
	if s.OnFinding != nil {
		s.OnFinding(f)
	}
	if strings.HasPrefix(d.Signature, "Htaccess.") {
		s.noteHtaccess(f.Owner, path, now)
	}
	return f, nil
}

// removeReturned takes a returned infected file away again. A site's own
// .htaccess (a WordPress root) is cleaned in place instead: removing it
// took the site's permalinks away each time the kit wrote it back
// (business500 masfosur: 784 times).
func removeReturned(path string, d Detection, info fs.FileInfo) error {
	if strings.HasPrefix(d.Signature, "Htaccess.") && filepath.Base(path) == ".htaccess" && isWPRoot(filepath.Dir(path)) {
		raw, more, err := ReadFileLimit(path, 4<<20)
		st, ok := info.Sys().(*syscall.Stat_t)
		if err == nil && !more && ok {
			if p, err := pin(path, false); err == nil {
				defer p.Close()
				return p.write(bytes.NewReader(CleanHtaccess(raw, siteBase(filepath.Dir(path)))), int(st.Uid), int(st.Gid), info.Mode().Perm(), true)
			}
		}
	}
	return removeFile(path)
}

// htStorm counts an account's hacked .htaccess files in a window.
type htStorm struct {
	start int64
	n     int
}

// HtaccessStormFiles hacked .htaccess files of one account within
// HtaccessStormWindow seconds raise one alert: kits lock every folder at
// once, and quarantining file by file does not tell the administrator the
// account is taken over.
var (
	HtaccessStormFiles        = 10
	HtaccessStormWindow int64 = 600
)

func (s *Scanner) noteHtaccess(owner, path string, now int64) {
	s.mu.Lock()
	if s.storms == nil {
		s.storms = map[string]*htStorm{}
	}
	st := s.storms[owner]
	if st == nil || now-st.start > HtaccessStormWindow {
		st = &htStorm{start: now}
		s.storms[owner] = st
	}
	st.n++
	n := st.n
	s.mu.Unlock()
	if n == HtaccessStormFiles && s.OnHtaccessStorm != nil {
		s.OnHtaccessStorm(owner, n, path)
	}
}

var errExists = errors.New("already recorded")

// reinfectionAlert says which returns of a file are worth an alert: the
// 3rd, then every thousandth (a dropper running every few seconds would
// otherwise send thousands).
func reinfectionAlert(n int64) bool { return n == 3 || n%1000 == 0 }

// actionFor is the configured action for a category of a file's owner.
func (s *Scanner) actionFor(category, owner string) string {
	cfg := s.Settings.Get().Scanner
	if owner == "root" && !ScanRootFiles {
		return settings.ActionNotify
	}
	switch category {
	case CatSuspicious:
		return cfg.SuspiciousAction
	case CatBinary:
		return cfg.BinaryAction
	case CatSymlink:
		return settings.ActionNotify
	}
	return cfg.VirusAction
}

// applyAction runs the configured action (quarantine, disable, …) for a
// finding's category and updates f.Status.
func (s *Scanner) applyAction(f *Finding, d Detection, path string) {
	cfg := s.Settings.Get().Scanner
	action := cfg.VirusAction
	switch d.Category {
	case CatSuspicious:
		action = cfg.SuspiciousAction
	case CatBinary:
		action = cfg.BinaryAction
	case CatSymlink:
		// A link that opens another account's files (wp-config.php,
		// .accesshash, .env: a credential theft kit on server1 held
		// 265,000) is removed whenever malware is quarantined; its target
		// is never touched and Restore makes the link again.
		switch {
		case cfg.DeleteSymlinks:
			if err := removeFile(path); err == nil {
				f.Status = "deleted"
				_ = s.setStatus(f.ID, "deleted", "")
			}
		case cfg.VirusAction == settings.ActionQuarantine || cfg.VirusAction == settings.ActionDisable:
			if f.Owner == "root" && !ScanRootFiles {
				break
			}
			if err := s.QuarantineLink(f.ID); err == nil {
				f.Status = "quarantined"
			} else if errors.Is(err, ErrFileGone) {
				f.Status, f.Note = "deleted", NoteGone
				_, _ = s.DB.Exec(`UPDATE findings SET status = 'deleted', note = ?, updated_at = ? WHERE id = ?`, NoteGone, store.Now(), f.ID)
			} else {
				s.Log.Warn("removing a link to another account failed", "path", path, "err", err)
			}
		}
		return
	}
	// Root's files are never acted on (see ScanRootFiles).
	if f.Owner == "root" && !ScanRootFiles {
		action = settings.ActionNotify
	}
	if action == settings.ActionQuarantine || action == settings.ActionDisable {
		// Known-bad content (exact hash) is never a wrong rule: not paused.
		ok, paused := true, false
		if !s.knownBadHash(path, f) {
			ok, paused = s.spikeAllows(d.Signature, f.Owner)
		}
		if !ok {
			action = settings.ActionNotify
			f.Note = NotePaused
			_, _ = s.DB.Exec(`UPDATE findings SET note = ? WHERE id = ?`, NotePaused, f.ID)
			if paused && s.OnSignaturePaused != nil {
				s.OnSignaturePaused(d.Signature, SpikeLimit)
			}
		}
	}
	switch action {
	case settings.ActionQuarantine:
		if err := s.Quarantine(f.ID); errors.Is(err, ErrFileGone) {
			// A temporary file (tempnam(), then renamed) needs no action:
			// it is not left open as if it waited for one.
			f.Status, f.Note = "deleted", NoteGone
			if _, err := s.DB.Exec(`UPDATE findings SET status = 'deleted', note = ?, updated_at = ? WHERE id = ?`, NoteGone, store.Now(), f.ID); err != nil {
				s.Log.Warn("marking a vanished file failed", "path", path, "err", err)
			}
		} else if err != nil {
			s.Log.Warn("quarantine failed", "path", path, "err", err)
		} else {
			f.Status = "quarantined"
			// A site's own .htaccess is cleaned, not left missing.
			if strings.HasPrefix(d.Signature, "Htaccess.") && filepath.Base(path) == ".htaccess" && isWPRoot(filepath.Dir(path)) {
				if err := s.CleanHackedHtaccess(f.ID); err != nil {
					s.Log.Warn("cleaning .htaccess failed", "path", path, "err", err)
				} else {
					f.Status, f.Note = "cleaned", NoteHtaccess
				}
			}
			// A theme's functions.php with the fake-check loader appended
			// is put back without the loader's lines: the site keeps its
			// theme (the original stays in quarantine).
			// A theme, plugin or core file with a password gate in front of
			// its own code goes back without the gate (RAHASIA campaign:
			// whole-file quarantine took a site down).
			if d.Signature == "PHP.Injected.PasswordGate" {
				if err := s.trimPasswordGate(f.ID); err != nil {
					s.Log.Info("removing the password gate not possible; the file stays in quarantine", "path", path, "err", err)
				} else {
					f.Status, f.Note = "trimmed", "Injected password gate removed; the rest of the file kept"
				}
			}
			if d.Signature == "PHP.Injector.FooterScriptLoader" {
				// (The engine knows the exact lines, so a short child theme's
				// file, mostly loader, is trimmed too.)
				if err := s.trimFooterLoader(f.ID, max(cfg.TrimMaxPercent, 90)); err != nil {
					s.Log.Info("removing the footer loader not possible; the file stays in quarantine", "path", path, "err", err)
				} else {
					f.Status, f.Note = "trimmed", "Injected code removed; the rest of the file kept"
				}
			}
		}
	case settings.ActionDisable:
		if err := s.Disable(f.ID); err != nil {
			s.Log.Warn("disable failed", "path", path, "err", err)
		} else {
			f.Status = "disabled"
		}
	}
}

// Start queues a scan and returns its ID. kind: full | quick | path | daily |
// weekly | new (a new, transferred or restored account, at low speed).
func (s *Scanner) Start(kind, target, initiator string) (int64, error) {
	var roots []string
	var since time.Time
	switch kind {
	case "full":
		roots = FullRoots()
		target = "all accounts"
	case "daily", "weekly":
		roots = FullRoots()
		var days int
		since, days = s.sweepSince(kind, time.Now())
		target = fmt.Sprintf("files changed in the last %d day(s)", days)
	case "quick", "path", "new":
		p, err := ValidateTarget(target)
		if err != nil {
			return 0, err
		}
		target, roots = p, []string{p}
	default:
		return 0, fmt.Errorf("unknown scan type %q", kind)
	}
	if len(roots) == 0 {
		return 0, errors.New("no hosting accounts found to scan")
	}
	if kind == "daily" || kind == "weekly" {
		// One whole-server scan waiting is enough: the next one starts from
		// the last that finished (sweepSince), so a second queued behind a
		// long full scan would only read the same files again (business100,
		// 2026-11-17: two daily scans queued behind the full scan).
		var waiting int64
		if s.DB.QueryRow(`SELECT id FROM scans WHERE kind IN ('daily','weekly','full') AND status = 'queued' ORDER BY id LIMIT 1`).Scan(&waiting) == nil && waiting > 0 {
			return waiting, nil
		}
	}
	res, err := s.DB.Exec(`INSERT INTO scans (kind, target, status, initiator, started_at) VALUES (?,?,?,?,?)`, kind, target, "queued", initiator, store.Now())
	if err != nil {
		return 0, err
	}
	id, _ := res.LastInsertId()
	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.cancels[id] = cancel
	s.mu.Unlock()
	go s.run(ctx, id, kind, roots, since)
	return id, nil
}

// sweepSince is where a daily or weekly scan starts: a day or a week back,
// or the last whole-server scan that finished if that is longer ago (up
// to a week). A scan cut short by a restart (an update) left that day's
// changes unscanned (business500 and s1, "interrupted by agent restart",
// 2026-11-05).
func (s *Scanner) sweepSince(kind string, now time.Time) (time.Time, int) {
	days := 1
	if kind == "weekly" {
		days = 7
	}
	since := now.AddDate(0, 0, -days)
	if last := s.lastCompletedSweep(); !last.IsZero() && last.Before(since) {
		since = max64Time(last, now.AddDate(0, 0, -7))
		days = int(now.Sub(since).Hours()/24 + 0.999)
	}
	return since, days
}

// lastCompletedSweep is when the last finished daily, weekly or full scan
// started (zero when none finished).
func (s *Scanner) lastCompletedSweep() time.Time {
	var at sql.NullInt64
	_ = s.DB.QueryRow(`SELECT max(started_at) FROM scans WHERE kind IN ('daily','weekly','full') AND status = 'completed'`).Scan(&at)
	if !at.Valid || at.Int64 <= 0 {
		return time.Time{}
	}
	return time.Unix(at.Int64, 0)
}

func max64Time(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// oneFolderScan: kinds that scan one folder, not the whole server.
func oneFolderScan(kind string) bool { return kind == "new" || kind == "quick" || kind == "path" }

// Stop cancels a queued or running scan.
func (s *Scanner) Stop(id int64) error {
	s.mu.Lock()
	cancel, ok := s.cancels[id]
	s.mu.Unlock()
	if !ok {
		return errors.New("scan is not running")
	}
	cancel()
	return nil
}

// EngineRetries is how often a scan whose engine was killed (the server
// ran out of memory, someone killed it) is started again, and RetryWait how
// long it waits first.
var (
	EngineRetries = 3
	RetryWait     = 2 * time.Minute
)

func (s *Scanner) run(ctx context.Context, id int64, kind string, roots []string, since time.Time) {
	defer func() {
		s.mu.Lock()
		delete(s.cancels, id)
		s.mu.Unlock()
	}()
	// A scan of one folder (a new website, a manual path) does not wait for
	// a whole-server scan: a full scan runs for a day or two on the biggest
	// servers, and new websites waited behind it for 33 hours (business100,
	// 2026-11-16). They run one at a time beside it, at low speed.
	sem := s.sem
	if oneFolderScan(kind) {
		sem = s.small
	}
	select {
	case sem <- struct{}{}:
	case <-ctx.Done():
		_, _ = s.DB.Exec(`UPDATE scans SET status='stopped', finished_at=? WHERE id=?`, store.Now(), id)
		return
	}
	defer func() { <-sem }()
	// This goroutine reads the engine's results and checks its hits again:
	// lowest priority too.
	lowPriorityThread()
	_, _ = s.DB.Exec(`UPDATE scans SET status='running', started_at=? WHERE id=?`, store.Now(), id)

	cfg := s.Settings.Get().Scanner
	if kind == "new" {
		// New, transferred and restored accounts: scanned at once, gently.
		cfg.ScanSpeed = "low"
	}
	if kind == "path" {
		// A folder someone asked for and waits on (SpeedManual).
		cfg.ScanSpeed = SpeedManual
	}
	var infected atomic.Int64
	var base int64 // files of earlier attempts
	unitsDone := 0
	hooks := treeHooks{
		total: func(n int64) { _, _ = s.DB.Exec(`UPDATE scans SET units = ? WHERE id = ?`, n, id) },
		progress: func(files int64, current string, done int, unit string) {
			unitsDone = done
			_, _ = s.DB.Exec(`UPDATE scans SET files=?, infected=?, current=?, units_done=?, unit=? WHERE id=?`, base+files, infected.Load(), current, done, unit, id)
		},
		hit: func(path string, info fs.FileInfo, d Detection) {
			if _, err := s.Record(id, "manual", path, info, d); err == nil {
				infected.Add(1)
			}
		},
	}
	var files int64
	var walkErr error
	for attempt := 0; ; attempt++ {
		var n int64
		if EngineCommand != nil {
			n, walkErr = s.runEngine(ctx, roots, since, unitsDone, cfg, hooks)
		} else {
			n, walkErr = s.scanTree(ctx, roots, since, unitsDone, cfg, hooks)
		}
		files = base + n
		if walkErr == nil || ctx.Err() != nil || !engineCrashed(walkErr) || attempt >= EngineRetries {
			break
		}
		// The engine process died (out of memory, killed): carry on from the
		// account it was in after a pause.
		base = files
		s.Log.Warn("scan engine stopped unexpectedly; resuming", "id", id, "err", walkErr, "attempt", attempt+1)
		_, _ = s.DB.Exec(`UPDATE scans SET error=? WHERE id=?`, fmt.Sprintf("engine stopped (%v); resuming", walkErr), id)
		select {
		case <-ctx.Done():
		case <-time.After(RetryWait):
		}
		if ctx.Err() != nil {
			break
		}
	}
	status, errText := "completed", ""
	if errors.Is(walkErr, context.Canceled) || ctx.Err() != nil {
		status = "stopped"
	} else if walkErr != nil {
		status, errText = "failed", walkErr.Error()
	}
	_, _ = s.DB.Exec(`UPDATE scans SET status=?, files=?, infected=?, finished_at=?, error=?, current='', unit='', units_done=CASE WHEN ? = 'completed' THEN units ELSE units_done END WHERE id=?`, status, files, infected.Load(), store.Now(), errText, status, id)
	s.Log.Info("scan finished", "id", id, "status", status, "files", files, "infected", infected.Load())
}

// engineCrashed reports an engine process that ended without finishing
// (killed by a signal or crashed), as opposed to a scan error it reported.
func engineCrashed(err error) bool {
	return strings.HasPrefix(err.Error(), "scan engine: ") && !strings.Contains(err.Error(), "executable file not found")
}

// yaraBatch is how many files YARA checks at a time during a scan.
const yaraBatch = 20000

// treeHooks receive what a scan of a tree finds.
type treeHooks struct {
	total    func(units int64)                                        // accounts or folders to scan
	progress func(files int64, current string, done int, unit string) // at most once a second
	hit      func(path string, info fs.FileInfo, d Detection)
}

// scanUnit is one step of a scan's progress: an account, or one folder
// (shallow: only the files directly in it) of a single scanned folder.
type scanUnit struct {
	base, path, label string
	shallow           bool
}

// scanUnits splits the roots into progress units: each root is one (an
// account's home); a single folder is split into its subfolders, so a
// path or account scan shows progress too.
func scanUnits(roots []string, skipDir func(root, path string, d fs.DirEntry) bool) []scanUnit {
	if len(roots) == 1 {
		r := roots[0]
		ents, err := os.ReadDir(r)
		if st, serr := os.Stat(r); err == nil && serr == nil && st.IsDir() {
			out := []scanUnit{{base: r, path: r, label: filepath.Base(r), shallow: true}}
			for _, e := range ents { // sorted by name
				p := filepath.Join(r, e.Name())
				if e.IsDir() && !skipDir(r, p, e) {
					out = append(out, scanUnit{base: r, path: p, label: e.Name()})
				}
			}
			return out
		}
	}
	owners := map[string]string{}
	for _, u := range Users() {
		owners[filepath.Clean(u.Home)] = u.Name
	}
	out := make([]scanUnit, 0, len(roots))
	for _, r := range roots {
		label := filepath.Base(r)
		if u := owners[filepath.Clean(r)]; u != "" {
			label = u
		}
		out = append(out, scanUnit{base: r, path: r, label: label})
	}
	return out
}

// scanTree walks the roots and checks every file (changed since since,
// when set): the work of a scan, in this process or in the scan engine.
func (s *Scanner) scanTree(ctx context.Context, roots []string, since time.Time, skip int, cfg settings.Scanner, h treeHooks) (int64, error) {
	var files int64
	qdir := QuarantineDir()
	homeMap := homes()
	skipDir := func(root, path string, d fs.DirEntry) bool {
		return path != root && (skipAnywhere[d.Name()] || (filepath.Dir(path) == root && skipInHome[d.Name()]) || path == qdir || systemPath(path))
	}
	// Progress is counted in units (accounts, or a folder's subfolders), not
	// files: counting every file first would read the whole disk twice.
	units := scanUnits(roots, skipDir)
	if h.total != nil {
		h.total(int64(len(units)))
	}
	lastProgress := time.Now()
	var scripts []string // for YARA
	useYARA := cfg.YARA && YARABin() != "" && len(YARARules()) > 0
	maxSize := int64(cfg.MaxFileSizeMB) << 20

	// Files are checked by a worker pool sized by the scan speed setting,
	// at the lowest priority (see throttle.go); one collector reports
	// results, so the YARA batch needs no locking.
	type job struct {
		path string
		info fs.FileInfo
		unit int
	}
	// A unit is done once every one of its files has been checked (not
	// just queued): a resumed scan skips only those.
	queued := make([]atomic.Int64, len(units))
	checked := make([]atomic.Int64, len(units))
	walked := 0 // units the walker has left
	doneUnits := skip
	finished := func() int {
		for doneUnits < walked && checked[doneUnits].Load() == queued[doneUnits].Load() {
			doneUnits++
		}
		return doneUnits
	}
	type result struct {
		job
		det *Detection
		err error
	}
	gov, workers := newGovernor(ctx, cfg.ScanSpeed, runtime.GOMAXPROCS(0))
	yaraReport := func(batch []string) {
		if ctx.Err() != nil {
			return
		}
		for path, rule := range yaraScan(ctx, batch, workers) {
			// Public feed rules are broad: suspicious, confirmed by the AI.
			cat := CatVirus
			if ns, name, ok := strings.Cut(rule, ":"); ok {
				rule = name
				if ns == "feed" {
					cat = CatSuspicious
				}
			}
			if info, err := os.Lstat(path); err == nil {
				h.hit(path, info, Detection{cat, "YARA." + rule})
			}
		}
	}
	jobs := make(chan job, 256)
	results := make(chan result, 256)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			lowPriorityThread()
			for {
				gov.wait(ctx, i)
				j, ok := <-jobs
				if !ok {
					return
				}
				waitForIdle(ctx, cfg.ScanSpeed)
				det, err := s.CheckFile(j.path, j.info, cfg)
				results <- result{j, det, err}
			}
		}()
	}
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		handle := func(r result) {
			if errors.Is(r.err, ErrTrusted) {
				return
			}
			if useYARA && (r.err != nil || r.det == nil) && r.info.Size() <= maxSize {
				scripts = append(scripts, r.path)
				// In batches: a list of every file of a big server would
				// take hundreds of MB.
				if len(scripts) >= yaraBatch {
					yaraReport(scripts)
					scripts = scripts[:0]
				}
			}
			if r.err != nil || r.det == nil {
				return
			}
			h.hit(r.path, r.info, *r.det)
		}
		for r := range results {
			handle(r)
			checked[r.unit].Add(1) // after its hit was reported
		}
	}()

	var walkErr error
	for i, u := range units {
		if i < skip {
			continue
		}
		root := u.base
		walked = i
		if h.progress != nil {
			h.progress(files, u.path, finished(), u.label)
			lastProgress = time.Now()
		}
		queue := func(path string, d fs.DirEntry) error {
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if !since.IsZero() && info.ModTime().Before(since) {
				return nil
			}
			files++
			if time.Since(lastProgress) >= time.Second {
				lastProgress = time.Now()
				if h.progress != nil {
					h.progress(files, path, finished(), u.label)
				}
			}
			select {
			case jobs <- job{path, info, i}:
				queued[i].Add(1)
			case <-ctx.Done():
				return ctx.Err()
			}
			return nil
		}
		walkErr = filepath.WalkDir(u.path, func(path string, d fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				return nil // unreadable entry: skip
			}
			if d.IsDir() {
				if path != u.path && (u.shallow || skipDir(root, path, d)) {
					// ~/.cache holds package caches (skipped), but malware
					// run by cron hides directly in it as .<hex>
					// (business500: baezonco, dndsnatu): its own files are
					// checked.
					// ~/logs holds the web server's logs, never a script, but
					// self-healing kits keep their droppers and spare copies
					// there (s1, 2026-11-06: cache_gc.php run by cron every
					// minute in 8 accounts, never scanned): its scripts are
					// checked.
					if d.Name() == "logs" && filepath.Dir(path) == root {
						_ = filepath.WalkDir(path, func(p string, e fs.DirEntry, err error) error {
							if err != nil || ctx.Err() != nil || !e.Type().IsRegular() {
								return nil
							}
							if bigPHPExts[extOf(e.Name())] || reHiddenHex.MatchString(e.Name()) {
								return queue(p, e)
							}
							return nil
						})
					}
					if d.Name() == ".cache" && filepath.Dir(path) == root {
						if ents, err := os.ReadDir(path); err == nil {
							for _, e := range ents {
								if e.Type().IsRegular() {
									if err := queue(filepath.Join(path, e.Name()), e); err != nil {
										return err
									}
								}
							}
						}
					}
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 {
				if target, bad := InsecureSymlink(path, homeMap); bad {
					if info, err := os.Lstat(path); err == nil {
						h.hit(path, info, Detection{CatSymlink, "Symlink.OtherAccount -> " + target})
					}
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			return queue(path, d)
		})
		if walkErr != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	close(results)
	<-collected
	if h.progress != nil && walkErr == nil {
		walked = len(units)
		h.progress(files, "", finished(), "")
	}
	if len(scripts) > 0 {
		yaraReport(scripts)
	}
	return files, walkErr
}

// ScanFile checks a single file (realtime protection).
func (s *Scanner) ScanFile(path string) {
	cfg := s.Settings.Get().Scanner
	info, err := os.Lstat(path)
	if err == nil && info.Mode()&fs.ModeSymlink != 0 {
		s.scanLink(path, info)
		return
	}
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	det, err := s.CheckFile(path, info, cfg)
	if err != nil {
		return
	}
	if det == nil {
		if s.OnClean != nil && CodeExts[extOf(filepath.Base(path))] {
			s.OnClean(path, info)
		}
		return
	}
	_, _ = s.Record(0, "realtime", path, info, *det)
}

// scanLink judges a link made while realtime protection runs: a credential
// theft kit's links to other accounts' wp-config.php and .env files are
// made with symlink(), which writes no file, so only a full scan found them
// (server1: a farm made again after scan 50 quarantined 231,822). A link an
// administrator restored or ignored is left alone.
func (s *Scanner) scanLink(path string, info fs.FileInfo) {
	target, bad := InsecureSymlink(path, cachedHomes())
	if !bad {
		return
	}
	var n int
	if s.DB.QueryRow(`SELECT count(*) FROM findings WHERE path = ? AND category = ? AND status IN ('restored','ignored')`, path, CatSymlink).Scan(&n) == nil && n > 0 {
		return
	}
	_, _ = s.Record(0, "realtime", path, info, Detection{CatSymlink, "Symlink.OtherAccount -> " + target})
}

// ListScans returns recent scans, newest first.
func (s *Scanner) ListScans(limit int) ([]Scan, error) { return s.ListScansUnder("", limit) }

// GetScan returns one scan.
func (s *Scanner) GetScan(id int64) (Scan, error) {
	var sc Scan
	err := s.DB.QueryRow(`SELECT id, kind, target, status, files, total, current, units, units_done, unit, infected, initiator, started_at, finished_at, error FROM scans WHERE id = ?`, id).
		Scan(&sc.ID, &sc.Kind, &sc.Target, &sc.Status, &sc.Files, &sc.Total, &sc.Current, &sc.Units, &sc.UnitsDone, &sc.Unit, &sc.Infected, &sc.Initiator, &sc.StartedAt, &sc.FinishedAt, &sc.Error)
	return sc, err
}

const scanCols = `id, kind, target, status, files, total, current, units, units_done, unit, infected, initiator, started_at, finished_at, error`

// ListScansPage lists scans newest first, a page at a time, with the count.
func (s *Scanner) ListScansPage(limit, offset int) ([]Scan, int, error) {
	var total int
	_ = s.DB.QueryRow(`SELECT count(*) FROM scans`).Scan(&total)
	rows, err := s.DB.Query(`SELECT `+scanCols+` FROM scans ORDER BY id DESC LIMIT ? OFFSET ?`, limit, offset)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		var sc Scan
		if err := rows.Scan(&sc.ID, &sc.Kind, &sc.Target, &sc.Status, &sc.Files, &sc.Total, &sc.Current, &sc.Units, &sc.UnitsDone, &sc.Unit, &sc.Infected, &sc.Initiator, &sc.StartedAt, &sc.FinishedAt, &sc.Error); err != nil {
			return nil, 0, err
		}
		out = append(out, sc)
	}
	return out, total, rows.Err()
}

// LastScan is the newest completed scan of a kind.
func (s *Scanner) LastScan(kind string) (Scan, error) {
	var sc Scan
	err := s.DB.QueryRow(`SELECT `+scanCols+` FROM scans WHERE kind = ? AND status = 'completed' ORDER BY id DESC LIMIT 1`, kind).
		Scan(&sc.ID, &sc.Kind, &sc.Target, &sc.Status, &sc.Files, &sc.Total, &sc.Current, &sc.Units, &sc.UnitsDone, &sc.Unit, &sc.Infected, &sc.Initiator, &sc.StartedAt, &sc.FinishedAt, &sc.Error)
	return sc, err
}

// ListScansUnder lists scans whose target is dir or below it ("" = all).
func (s *Scanner) ListScansUnder(dir string, limit int) ([]Scan, error) {
	q, args := `SELECT id, kind, target, status, files, total, current, units, units_done, unit, infected, initiator, started_at, finished_at, error FROM scans`, []any{}
	if dir != "" {
		q, args = q+` WHERE target = ? OR substr(target, 1, ?) = ?`, append(args, dir, len(dir)+1, dir+"/")
	}
	rows, err := s.DB.Query(q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Scan{}
	for rows.Next() {
		var sc Scan
		if err := rows.Scan(&sc.ID, &sc.Kind, &sc.Target, &sc.Status, &sc.Files, &sc.Total, &sc.Current, &sc.Units, &sc.UnitsDone, &sc.Unit, &sc.Infected, &sc.Initiator, &sc.StartedAt, &sc.FinishedAt, &sc.Error); err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	return out, rows.Err()
}

// DeleteScan removes a finished scan record (its findings are kept).
func (s *Scanner) DeleteScan(id int64) error {
	res, err := s.DB.Exec(`DELETE FROM scans WHERE id = ? AND status NOT IN ('queued','running')`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("scan not found or still running")
	}
	return nil
}

// FindingFilter narrows ListFindings.
type FindingFilter struct {
	ScanID   int64  `json:"scan_id"`
	Category string `json:"category"`
	Status   string `json:"status"`
	Query    string `json:"q"`
	Limit    int    `json:"limit"`
	Offset   int    `json:"offset"`
	// Under limits results to files below this directory (panel users).
	Under string `json:"-"`
	// Source: manual, realtime, scheduled, ai, or "background" (anything
	// but manual scans).
	Source string `json:"source"`
	// Since keeps detections from this time on; BeforeID pages through an
	// export without repeats while new detections arrive.
	Since    int64 `json:"since"`
	BeforeID int64 `json:"before_id"`
	// Recent orders by the last activity (a file found again, written
	// again or acted on comes first) instead of by first detection.
	Recent bool `json:"recent"`
}

// ListFindings returns detections, newest first, with the total count.
func (s *Scanner) ListFindings(f FindingFilter) ([]Finding, int, error) {
	where := []string{"1=1"}
	args := []any{}
	if f.ScanID > 0 {
		where, args = append(where, "scan_id = ?"), append(args, f.ScanID)
	}
	if f.Category != "" {
		where, args = append(where, "category = ?"), append(args, f.Category)
	}
	if f.Since > 0 {
		// Detected, found again or acted on in the period.
		where, args = append(where, "updated_at >= ?"), append(args, f.Since)
	}
	if f.BeforeID > 0 {
		where, args = append(where, "id < ?"), append(args, f.BeforeID)
	}
	if f.Status != "" {
		where, args = append(where, "status = ?"), append(args, f.Status)
	}
	if f.Query != "" {
		where, args = append(where, "(path LIKE ? OR signature LIKE ? OR owner LIKE ?)"), append(args, "%"+f.Query+"%", "%"+f.Query+"%", "%"+f.Query+"%")
	}
	if f.Under != "" {
		where, args = append(where, "substr(path, 1, ?) = ?"), append(args, len(f.Under)+1, f.Under+"/")
	}
	switch f.Source {
	case "":
	case "background":
		where = append(where, "findings.source != 'manual'")
	default:
		where, args = append(where, "findings.source = ?"), append(args, f.Source)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	cond := strings.Join(where, " AND ")
	order := "id DESC" // exports page through with BeforeID
	if f.Recent && f.BeforeID == 0 {
		order = "findings.updated_at DESC, id DESC"
	}
	var total int
	if err := s.DB.QueryRow(`SELECT count(*) FROM findings WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := s.DB.Query(`SELECT id, scan_id, findings.source, path, owner, category, signature, findings.sha256, findings.size, status, created_at, updated_at,
		coalesce(v.verdict, ''), coalesce(v.reason, ''), coalesce(v.confidence, 0), coalesce(v.model, ''), coalesce(v.injected, 0), findings.repeats, findings.note
		FROM findings LEFT JOIN ai_verdicts v ON v.sha256 = findings.sha256 AND findings.sha256 != ''
		WHERE `+cond+` ORDER BY `+order+` LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Finding{}
	for rows.Next() {
		var x Finding
		if err := rows.Scan(&x.ID, &x.ScanID, &x.Source, &x.Path, &x.Owner, &x.Category, &x.Signature, &x.SHA256, &x.Size, &x.Status, &x.CreatedAt, &x.UpdatedAt, &x.AIVerdict, &x.AIReason, &x.AIConfidence, &x.AIModel, &x.AIInjected, &x.Repeats, &x.Note); err != nil {
			return nil, 0, err
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// Stats summarises scanner activity for dashboards.
type Stats struct {
	Threats30d    int   `json:"threats_30d"`
	ThreatsTotal  int   `json:"threats_total"`
	Quarantined   int   `json:"quarantined"`
	OpenFindings  int   `json:"open_findings"`
	LastScanAt    int64 `json:"last_scan_at"`
	RealtimeWatch int   `json:"realtime_watches"`
}

// Stats returns dashboard counters.
func (s *Scanner) Stats() Stats {
	var st Stats
	since := store.Now() - 30*86400
	_ = s.DB.QueryRow(`SELECT count(*) FROM findings WHERE created_at >= ?`, since).Scan(&st.Threats30d)
	_ = s.DB.QueryRow(`SELECT count(*) FROM findings`).Scan(&st.ThreatsTotal)
	_ = s.DB.QueryRow(`SELECT count(*) FROM findings WHERE status = 'quarantined'`).Scan(&st.Quarantined)
	_ = s.DB.QueryRow(`SELECT count(*) FROM findings WHERE status IN ('detected','disabled')`).Scan(&st.OpenFindings)
	_ = s.DB.QueryRow(`SELECT coalesce(max(finished_at),0) FROM scans WHERE status='completed'`).Scan(&st.LastScanAt)
	return st
}

// DailyCounts returns detections per day for the last n days (oldest first).
func (s *Scanner) DailyCounts(days int) []map[string]any {
	out := make([]map[string]any, 0, days)
	start := time.Now().Truncate(24*time.Hour).AddDate(0, 0, -(days - 1))
	counts := map[string]map[string]int{}
	rows, err := s.DB.Query(`SELECT created_at, category FROM findings WHERE created_at >= ?`, start.Unix())
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var ts int64
			var cat string
			if rows.Scan(&ts, &cat) == nil {
				day := time.Unix(ts, 0).UTC().Format("2006-01-02")
				if counts[day] == nil {
					counts[day] = map[string]int{}
				}
				counts[day][cat]++
			}
		}
	}
	for i := 0; i < days; i++ {
		day := start.AddDate(0, 0, i).UTC().Format("2006-01-02")
		c := counts[day]
		out = append(out, map[string]any{"day": day, "virus": c[CatVirus], "suspicious": c[CatSuspicious], "binary": c[CatBinary]})
	}
	return out
}

// NewOffline returns a scanner usable for CheckFile without a database
// (CLI checks and benchmarks).
func NewOffline() *Scanner {
	return &Scanner{users: map[uint32]string{}, cancels: map[int64]context.CancelFunc{}, KnownGood: wpcore.Default().Known}
}

// capHeuristic reports heuristic detections in packages' test suites and in
// PHP archives as suspicious: test code exercises eval, exec and uploads on
// purpose, and a .phar bundles whole libraries. The AI scanner then
// confirms them. A "test" folder of its own in a site (public_html/test/)
// is where attackers drop shells too, so only a test folder inside a
// package (a Composer vendor folder, an npm module, a WordPress
// plugin or theme) is capped.
var (
	reBuilderThumbs = regexp.MustCompile(`/wp-content/uploads/(?:master_addons|elementor|envato-elements|templately|starter-templates|astra-sites|ocdi)/`)
	rePackageTests  = regexp.MustCompile(`/(?:vendor/[^/]+|node_modules/(?:@[^/]+/)?[^/]+|wp-content/(?:plugins|themes)/[^/]+)/(?:[^/]+/)*(?:tests?|Tests?)/`)
	reComposerPkg   = regexp.MustCompile(`/vendor/[^/]+/[^/]+/`)
)

func packageTestData(path string, d *Detection) bool {
	switch d.Signature {
	case "PHP.Suspicious.EncodedPayload", "PHP.Obfuscated.HaltCompilerPayload", "PHP.Obfuscated.GotoFlow":
		// Test vectors, a code sniffer's keyword samples ending in
		// __HALT_COMPILER(), a router dumper's generated goto matchers
		// (Symfony Routing/Tests/Fixtures).
		return rePackageTests.MatchString(path)
	}
	return false
}

func capHeuristic(path, ext string, d *Detection) *Detection {
	// Composer packages (PHPStan) start from their own .phar.
	if d.Signature == "PHP.Suspicious.PharInclude" && reComposerPkg.MatchString(path) {
		return nil
	}
	// Template-kit thumbnails page builders download into their own upload
	// folder: when the remote answers with a page, it is saved as the image.
	if d.Signature == "Disguised.MarkupInImage" && reBuilderThumbs.MatchString(path) {
		return nil
	}
	// A Node package's own code (js-beautify's unpackers carry packed
	// samples to undo): weak JavaScript signs there are no finding. A
	// malicious verdict stays.
	if d.Category == CatSuspicious && strings.HasPrefix(d.Signature, "JS.") && strings.Contains(path, "/node_modules/") {
		return nil
	}
	if d.Category != CatVirus {
		return d
	}
	if ext == ".phar" || rePackageTests.MatchString(path) {
		return &Detection{CatSuspicious, d.Signature}
	}
	return d
}
