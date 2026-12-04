package scanner

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/settings"
	"github.com/xmarthost/xmartguard/agent/internal/store"
)

// Test samples are assembled at runtime so this source file itself is not
// flagged by antivirus products.
func j(parts ...string) string { return strings.Join(parts, "") }

var malicious = map[string]string{
	"eicar.com":    j(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR`, `-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`),
	"eicar.txt":    j(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR`, `-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`),
	"exec.php":     j("<?php sys", "tem($_GET['cmd']); ?>"),
	"eval.php":     j("<?php @ev", "al($_POST['x']); ?>"),
	"evalb64.php":  j("<?php ev", "al(stripslashes(base64_decode($_REQUEST['c']))); ?>"),
	"varfunc.php":  j("<?php @$_POST['a']", "(@$_POST['b']); ?>"),
	"obf.php":      j("<?php ev", "al(gzinflate(base64_decode('", strings.Repeat("QUJD", 80), "'))); ?>"),
	"wso.php":      j("<?php $default_action = 'Files", "Man'; ?>"),
	"uploader.php": j("<?php if(isset($_FILES['f'])){ move_uploaded_file", "($_FILES['f']['tmp_name'], $_FILES['f']['name']); } ?>"),
	"miner.js":     j("var m = new Coin", "Hive.Anonymous('key');"),
	"hexeval.php":  j(`<?php $f = "\x65\x76`, `\x61\x6c"; ?>`),
	"shell.jpg":    j("GIF89a<?", "php echo 1; ?>"),
}

var clean = map[string]string{
	"wp-config.php": "<?php define('DB_NAME', 'wp'); $table_prefix = 'wp_'; require_once ABSPATH . 'wp-settings.php';",
	"plugin.php":    "<?php function hello() { $name = sanitize_text_field($_POST['name']); echo esc_html($name); } add_action('init', 'hello');",
	"jquery.js":     "(function(a){a.fn.extend({toggle:function(){return this.each(function(){})}})})(jQuery);",
	"image.jpg":     "\xff\xd8\xff\xe0JFIF binary data here",
	"b64ok.php":     "<?php $icon = base64_decode('iVBORw0KGgo='); header('Content-Type: image/png'); echo $icon;",
}

func newScanner(t *testing.T) *Scanner {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("XG_CONFIG_DIR", filepath.Join(dir, "conf"))
	db, err := store.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st, err := settings.Load()
	if err != nil {
		t.Fatal(err)
	}
	// Tests choose actions explicitly; start from "report only".
	if _, err := st.Patch([]byte(`{"scanner":{"virus_action":"notify"}}`)); err != nil {
		t.Fatal(err)
	}
	return New(db, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "public_html")
	for name, content := range files {
		p := filepath.Join(root, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestRulesDetectMaliciousSamples(t *testing.T) {
	for name, content := range malicious {
		if r := Match(extOf(name), []byte(content)); r == nil {
			t.Errorf("%s: not detected", name)
		}
	}
}

func TestRulesIgnoreCleanFiles(t *testing.T) {
	for name, content := range clean {
		if r := Match(extOf(name), []byte(content)); r != nil {
			t.Errorf("%s: false positive %s", name, r.Name)
		}
	}
}

func waitScan(t *testing.T, s *Scanner, id int64) Scan {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		scans, _ := s.ListScans(10)
		for _, sc := range scans {
			if sc.ID == id && sc.Status != "queued" && sc.Status != "running" {
				return sc
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("scan did not finish")
	return Scan{}
}

func TestPathScanFindsAllSamples(t *testing.T) {
	s := newScanner(t)
	files := map[string]string{}
	for k, v := range malicious {
		files["mal/"+k] = v
	}
	for k, v := range clean {
		files["ok/"+k] = v
	}
	root := writeTree(t, files)
	id, err := s.Start("path", root, "test")
	if err != nil {
		t.Fatal(err)
	}
	sc := waitScan(t, s, id)
	if sc.Status != "completed" || sc.Files != int64(len(files)) {
		t.Fatalf("scan: %+v", sc)
	}
	if sc.Infected != int64(len(malicious)) {
		fs, _, _ := s.ListFindings(FindingFilter{ScanID: id, Limit: 100})
		t.Fatalf("infected=%d want %d: %+v", sc.Infected, len(malicious), fs)
	}
	fs, total, lerr := s.ListFindings(FindingFilter{ScanID: id, Limit: 100})
	if lerr != nil {
		t.Fatal(lerr)
	}
	for _, f := range fs {
		if !strings.Contains(f.Path, "/mal/") {
			t.Errorf("false positive: %s (%s)", f.Path, f.Signature)
		}
		if f.Status != "detected" {
			t.Errorf("default action should only report, got %s", f.Status)
		}
	}
	if total != len(malicious) {
		t.Fatalf("total %d", total)
	}
	// Re-scanning the same unchanged files reports them in the new scan
	// without creating duplicate findings.
	id2, _ := s.Start("path", root, "test")
	if sc2 := waitScan(t, s, id2); sc2.Infected != int64(len(malicious)) {
		t.Fatalf("rescan infected=%d want %d", sc2.Infected, len(malicious))
	}
	if _, all, _ := s.ListFindings(FindingFilter{Limit: 100}); all != len(malicious) {
		t.Fatalf("rescan created duplicates: %d findings", all)
	}
	if _, inScan2, _ := s.ListFindings(FindingFilter{ScanID: id2, Limit: 100}); inScan2 != len(malicious) {
		t.Fatalf("rescan lists %d findings", inScan2)
	}
	// Switching to quarantine and scanning again quarantines the files that
	// were only reported before.
	if _, err := s.Settings.Patch([]byte(`{"scanner":{"virus_action":"quarantine"}}`)); err != nil {
		t.Fatal(err)
	}
	id3, _ := s.Start("path", root, "test")
	waitScan(t, s, id3)
	fs3, _, _ := s.ListFindings(FindingFilter{ScanID: id3, Limit: 100})
	for _, f := range fs3 {
		if f.Category == CatVirus && f.Status != "quarantined" {
			t.Errorf("%s still %s after switching to quarantine", f.Path, f.Status)
		}
		if _, err := os.Stat(f.Path); f.Category == CatVirus && err == nil {
			t.Errorf("%s still on disk", f.Path)
		}
	}
	// A quarantined file that comes back is a new finding (re-infection).
	var back string
	for _, f := range fs3 {
		if f.Category == CatVirus {
			back = f.Path
			break
		}
	}
	os.MkdirAll(filepath.Dir(back), 0o755)
	os.WriteFile(back, []byte(malicious[filepath.Base(back)]), 0o644)
	info, _ := os.Lstat(back)
	det, _ := s.CheckFile(back, info, s.Settings.Get().Scanner)
	if det == nil {
		t.Fatalf("%s not detected again", back)
	}
	if f, err := s.Record(0, "realtime", back, info, *det); err != nil || f.Status != "quarantined" {
		t.Fatalf("re-infection not handled: %+v %v", f, err)
	}
}

func TestQuarantineRestoreDeleteLifecycle(t *testing.T) {
	s := newScanner(t)
	root := writeTree(t, map[string]string{"x/exec.php": malicious["exec.php"]})
	file := filepath.Join(root, "x/exec.php")
	os.Chmod(file, 0o640)
	id, _ := s.Start("path", root, "test")
	waitScan(t, s, id)
	fs, _, _ := s.ListFindings(FindingFilter{ScanID: id})
	if len(fs) != 1 {
		t.Fatalf("findings: %+v", fs)
	}
	fid := fs[0].ID

	if err := s.Quarantine(fid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("file still present after quarantine")
	}
	q := filepath.Join(QuarantineDir(), "1.q")
	if st, err := os.Stat(q); err != nil || st.Mode().Perm() != 0 {
		t.Fatalf("quarantined copy: %v %v", st, err)
	}
	if err := s.Quarantine(fid); err == nil {
		t.Fatal("double quarantine should fail")
	}

	// Restore refuses to overwrite a file that reappeared.
	os.WriteFile(file, []byte("new"), 0o644)
	if err := s.Restore(fid); err == nil {
		t.Fatal("restore overwrote an existing file")
	}
	os.Remove(file)
	if err := s.Restore(fid); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(file)
	if err != nil || st.Mode().Perm() != 0o640 {
		t.Fatalf("restored mode: %v %v", st, err)
	}
	if b, _ := os.ReadFile(file); string(b) != malicious["exec.php"] {
		t.Fatal("restored content differs")
	}

	if err := s.Disable(fid); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(file); st.Mode().Perm() != 0 {
		t.Fatal("disable did not chmod 000")
	}
	if err := s.Delete(fid); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("delete left the file")
	}
}

func TestAutoQuarantineAndWhitelist(t *testing.T) {
	s := newScanner(t)
	root := writeTree(t, map[string]string{"exec.php": malicious["exec.php"], "eval.php": malicious["eval.php"]})
	// A code file is whitelisted by its full path (audit A2 F7).
	if _, err := s.Settings.Patch([]byte(`{"scanner":{"virus_action":"quarantine","whitelist_paths":["` + filepath.Join(root, "eval.php") + `"]}}`)); err != nil {
		t.Fatal(err)
	}
	id, _ := s.Start("path", root, "test")
	sc := waitScan(t, s, id)
	if sc.Infected != 1 {
		t.Fatalf("infected %d, whitelist not applied", sc.Infected)
	}
	fs, _, _ := s.ListFindings(FindingFilter{ScanID: id})
	if fs[0].Status != "quarantined" {
		t.Fatalf("status %s", fs[0].Status)
	}
	if _, err := os.Stat(filepath.Join(root, "exec.php")); !os.IsNotExist(err) {
		t.Fatal("auto quarantine left the file")
	}
}

func TestBlacklistNameAndBinary(t *testing.T) {
	s := newScanner(t)
	s.Settings.Patch([]byte(`{"scanner":{"blacklist_names":["libworker.so"]}}`))
	root := writeTree(t, map[string]string{"libworker.so": "harmless", "bin/miner": "\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00rest-of-binary"})
	id, _ := s.Start("path", root, "test")
	fs, _, _ := s.ListFindings(FindingFilter{ScanID: id})
	waitScan(t, s, id)
	fs, _, _ = s.ListFindings(FindingFilter{ScanID: id})
	cats := map[string]bool{}
	for _, f := range fs {
		cats[f.Category] = true
	}
	if !cats[CatVirus] || !cats[CatBinary] {
		t.Fatalf("findings: %+v", fs)
	}
}

func TestValidateTarget(t *testing.T) {
	for _, bad := range []string{"relative/path", "/", "/proc/1", "/etc", "/usr/bin", "/does/not/exist"} {
		if _, err := ValidateTarget(bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if _, err := ValidateTarget(t.TempDir()); err != nil {
		t.Error(err)
	}
}

func TestStopScan(t *testing.T) {
	s := newScanner(t)
	files := map[string]string{}
	for i := 0; i < 3000; i++ {
		files[filepath.Join("d", strings.Repeat("a", i%50+1), "f"+string(rune('a'+i%26))+".php")+string(rune('0'+i%10))] = "<?php echo 1;"
	}
	root := writeTree(t, files)
	id, _ := s.Start("path", root, "test")
	s.Stop(id)
	if sc := waitScan(t, s, id); sc.Status != "stopped" && sc.Status != "completed" {
		t.Fatalf("status %s", sc.Status)
	}
}

func TestRealtimeDetectsNewFile(t *testing.T) {
	s := newScanner(t)
	root := writeTree(t, map[string]string{"index.php": "<?php echo 'hi';"})
	rt := &Realtime{S: s}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Drive a session directly on our temp root.
	if err := rt.init([]string{root}); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	go rt.loop(ctx)
	time.Sleep(300 * time.Millisecond)
	os.MkdirAll(filepath.Join(root, "wp-content/uploads"), 0o755)
	time.Sleep(300 * time.Millisecond)
	os.WriteFile(filepath.Join(root, "wp-content/uploads/x.php"), []byte(malicious["exec.php"]), 0o644)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		fs, _, _ := s.ListFindings(FindingFilter{})
		if len(fs) == 1 && fs[0].Source == "realtime" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("realtime did not detect the new file")
}

// Extracting an archive creates directories and fills them at once, before
// any watch on them exists; moving a finished folder in produces a single
// event for the folder. Every file must still be scanned.
func TestRealtimeCatchesExtractedAndMovedTrees(t *testing.T) {
	s := newScanner(t)
	root := t.TempDir()
	rt := &Realtime{S: s, Roots: func() []string { return []string{root} }}
	if err := rt.init([]string{root}); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rt.loop(ctx)
	time.Sleep(100 * time.Millisecond)

	want := 0
	// "unzip": nested directories written immediately.
	for i := 0; i < 20; i++ {
		d := filepath.Join(root, "cpguard", "a", fmt.Sprint(i), "deep")
		os.MkdirAll(d, 0o755)
		os.WriteFile(filepath.Join(d, "shell.php"), []byte(malicious["eval.php"]+fmt.Sprint(i)), 0o644)
		want++
	}
	// A folder prepared elsewhere and moved in.
	outside := t.TempDir()
	os.MkdirAll(filepath.Join(outside, "pkg", "inc"), 0o755)
	os.WriteFile(filepath.Join(outside, "pkg", "inc", "x.php"), []byte(malicious["exec.php"]), 0o644)
	os.Rename(filepath.Join(outside, "pkg"), filepath.Join(root, "pkg"))
	want++

	deadline := time.Now().Add(15 * time.Second)
	got := 0
	for time.Now().Before(deadline) {
		_, got, _ = s.ListFindings(FindingFilter{Limit: 100})
		if got >= want {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got != want {
		t.Fatalf("realtime found %d of %d files", got, want)
	}
}

// A zip the AI cleared must not be detected again (it used to be quarantined
// and restored in a loop), until its content changes.
func TestClearedArchiveStaysClean(t *testing.T) {
	s := newScanner(t)
	p := filepath.Join(t.TempDir(), "theme-core.zip")
	write := func(body string) {
		f, _ := os.Create(p)
		w := zip.NewWriter(f)
		x, _ := w.Create("core/x.php")
		x.Write([]byte(body))
		w.Close()
		f.Close()
	}
	write("<?php @eval($_POST['a']); ?>")
	cfg := s.Settings.Get().Scanner
	info, _ := os.Lstat(p)
	if d, _ := s.CheckFile(p, info, cfg); d == nil {
		t.Fatal("zip not detected")
	}
	cleared := sha256File(p)
	s.Cleared = func(sha string) bool { return sha == cleared }
	if d, err := s.CheckFile(p, info, cfg); d != nil || err != ErrTrusted {
		t.Fatalf("cleared zip detected again: %+v %v", d, err)
	}
	write("<?php @eval($_POST['b']); ?>")
	info, _ = os.Lstat(p)
	if d, _ := s.CheckFile(p, info, cfg); d == nil {
		t.Fatal("changed zip not detected")
	}
}

// Whatever the file type or source, content the AI cleared is not recorded.
func TestRecordSkipsClearedContent(t *testing.T) {
	s := newScanner(t)
	p := filepath.Join(t.TempDir(), "shell.php")
	os.WriteFile(p, []byte("<?php @eval($_POST['a']); ?>"), 0o644)
	info, _ := os.Lstat(p)
	cleared := sha256File(p)
	s.Cleared = func(sha string) bool { return sha == cleared }
	for _, src := range []string{"realtime", "manual"} {
		if f, err := s.Record(0, src, p, info, Detection{CatVirus, "Test.Sig"}); err != errExists || f.ID != 0 {
			t.Fatalf("%s: cleared file recorded: %+v %v", src, f, err)
		}
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("cleared file was moved")
	}
}

// A hosting account created while the agent runs is watched within a
// minute. (The files put into it before that are left to its "new" scan,
// see TestNewWebsiteScanned, so a migration does not flood realtime.)
func TestRealtimeWatchesNewAccounts(t *testing.T) {
	s := newScanner(t)
	base := t.TempDir()
	first := filepath.Join(base, "old")
	os.MkdirAll(first, 0o755)
	roots := []string{first}
	var mu sync.Mutex
	rt := &Realtime{S: s, Roots: func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), roots...) }}
	old := RootsRefresh
	RootsRefresh = 200 * time.Millisecond
	defer func() { RootsRefresh = old }()
	if err := rt.init(rt.roots()); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rt.loop(ctx)
	// The new account is filled before anyone watches it...
	acct := filepath.Join(base, "new")
	os.MkdirAll(filepath.Join(acct, "public_html"), 0o755)
	os.WriteFile(filepath.Join(acct, "public_html", "early.php"), []byte(malicious["exec.php"]), 0o644)
	mu.Lock()
	roots = append(roots, acct)
	mu.Unlock()
	// ...and written to after.
	time.Sleep(time.Second)
	os.WriteFile(filepath.Join(acct, "public_html", "late.php"), []byte(malicious["eval.php"]), 0o644)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if fs, n, _ := s.ListFindings(FindingFilter{Limit: 10}); n == 1 && strings.HasSuffix(fs[0].Path, "late.php") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	fs, _, _ := s.ListFindings(FindingFilter{Limit: 10})
	t.Fatalf("new account: want late.php only, found %v", fs)
}

// On servers with more folders than the watch limit, every account's top
// folders are still watched (a File Manager upload into a new folder of the
// home directory is caught at once), and deep folders beyond the limit are
// swept for new files.
func TestRealtimeWatchLimit(t *testing.T) {
	s := newScanner(t)
	base := t.TempDir()
	var homes []string
	for _, u := range []string{"aaa", "bbb", "cart"} {
		h := filepath.Join(base, u)
		for i := 0; i < 4; i++ {
			os.MkdirAll(filepath.Join(h, "public_html", "wp-content", "plugins", fmt.Sprint("p", i), "inc"), 0o755)
		}
		os.MkdirAll(filepath.Join(h, "public_html", "wp-content", "cache", "page"), 0o755)
		homes = append(homes, h)
	}
	oldMax, oldSweep, oldRes := MaxWatches, SweepEvery, WatchReserve
	MaxWatches, SweepEvery, WatchReserve = 10, 4*time.Second, 1
	defer func() { MaxWatches, SweepEvery, WatchReserve = oldMax, oldSweep, oldRes }()
	rt := &Realtime{S: s, Roots: func() []string { return homes }}
	if err := rt.init(homes); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	if rt.Watches() != 9 || rt.Unwatched() == 0 {
		t.Fatalf("watches %d, unwatched %d", rt.Watches(), rt.Unwatched())
	}
	for _, h := range homes {
		if _, ok := rt.byPath[h]; !ok {
			t.Fatalf("home %s not watched", h)
		}
	}
	if rt.unwatched[filepath.Join(homes[0], "public_html", "wp-content", "cache")] {
		t.Fatal("page cache should be skipped, not swept")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rt.loop(ctx)
	time.Sleep(200 * time.Millisecond)
	// A folder made in the home directory, files uploaded into it.
	up := filepath.Join(homes[2], "123")
	os.MkdirAll(up, 0o755)
	os.WriteFile(filepath.Join(up, "a.php"), []byte(malicious["exec.php"]), 0o644)
	caught := false
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && !caught; time.Sleep(50 * time.Millisecond) {
		_, n, _ := s.ListFindings(FindingFilter{Limit: 10})
		caught = n == 1
	}
	if !caught {
		t.Fatal("upload into a new home folder not caught before the sweep")
	}
	// A file written deep below the limit: found by the sweep.
	os.WriteFile(filepath.Join(homes[2], "public_html", "wp-content", "plugins", "p3", "inc", "b.php"), []byte(malicious["eval.php"]), 0o644)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, n, _ := s.ListFindings(FindingFilter{Limit: 10}); n == 2 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	_, n, _ := s.ListFindings(FindingFilter{Limit: 10})
	t.Fatalf("found %d of 2 files", n)
}

// A2 F11: renaming a watched folder (inotify gives back the same watch)
// moves the watch to the new name; the count does not grow.
func TestRealtimeRenameKeepsWatchCount(t *testing.T) {
	s := newScanner(t)
	home := filepath.Join(t.TempDir(), "acct")
	os.MkdirAll(filepath.Join(home, "public_html", "a"), 0o755)
	rt := &Realtime{S: s, Roots: func() []string { return []string{home} }}
	if err := rt.init([]string{home}); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	before := rt.Watches()
	cur := filepath.Join(home, "public_html", "a")
	for i := 0; i < 5; i++ {
		os.Rename(cur, cur+"x")
		cur += "x"
		rt.addWatchKeeping(cur, 0)
	}
	if rt.Watches() != before || len(rt.byPath) != before || len(rt.dirs) != before {
		t.Fatalf("watches %d -> %d, byPath %d, dirs %d", before, rt.Watches(), len(rt.byPath), len(rt.dirs))
	}
	if _, ok := rt.byPath[filepath.Join(home, "public_html", "axxxxx")]; !ok {
		t.Fatalf("new name not watched: %v", rt.byPath)
	}
}

// A2 F12: the files waiting for realtime scanning are bounded; past the
// cap a catch-up walk is asked for instead.
func TestRealtimePendingBounded(t *testing.T) {
	s := newScanner(t)
	home := t.TempDir()
	rt := &Realtime{S: s, Roots: func() []string { return []string{home} }}
	if err := rt.init([]string{home}); err != nil {
		t.Skip("inotify unavailable:", err)
	}
	old := MaxPending
	MaxPending = 3
	defer func() { MaxPending = old }()
	for i := 0; i < 10; i++ {
		rt.queue(filepath.Join(home, fmt.Sprint(i, ".php")))
	}
	rt.queue(filepath.Join(home, "0.php")) // already waiting: refreshed
	rt.mu.Lock()
	n := len(rt.pending)
	rt.mu.Unlock()
	rt.catchMu.Lock()
	asked := rt.catchTimer != nil || !rt.catchFrom.IsZero() || !rt.catchLast.IsZero()
	rt.catchMu.Unlock()
	if n != 3 || !asked {
		t.Fatalf("pending %d, catch-up asked %v", n, asked)
	}
}

// On a server with millions of folders, setting up the watches takes
// minutes; the scanner is active (and catches new files in the folders
// watched so far) from the start, not only when every watch is set.
func TestRealtimeActiveWhileSettingUp(t *testing.T) {
	s := newScanner(t)
	base := t.TempDir()
	var homes []string
	for u := 0; u < 40; u++ {
		h := filepath.Join(base, fmt.Sprint("user", u))
		for i := 0; i < 50; i++ {
			os.MkdirAll(filepath.Join(h, "public_html", "wp-content", "plugins", fmt.Sprint("p", i), "inc", "lib"), 0o755)
		}
		homes = append(homes, h)
	}
	rt := &Realtime{S: s, Roots: func() []string { return homes }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rt.session(ctx)
	deadline := time.Now().Add(2 * time.Second)
	for !rt.active.Load() && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if !rt.active.Load() {
		if e, _ := rt.lastErr.Load().(string); e != "" {
			t.Skip("inotify unavailable:", e)
		}
		t.Fatal("not active while setting up")
	}
	for setup := time.Now().Add(20 * time.Second); rt.SettingUp() && time.Now().Before(setup); {
		time.Sleep(20 * time.Millisecond)
	}
	// Per account: home, public_html, wp-content, plugins, 50 × (plugin, inc, lib).
	if rt.Watches() != 40*(4+50*3) {
		t.Fatalf("only %d watches", rt.Watches())
	}
	os.WriteFile(filepath.Join(homes[39], "public_html", "wp-content", "plugins", "p49", "inc", "lib", "x.php"), []byte(malicious["exec.php"]), 0o644)
	end := time.Now().Add(10 * time.Second)
	for time.Now().Before(end) {
		if _, n, _ := s.ListFindings(FindingFilter{Limit: 10}); n == 1 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("file not detected")
}

// Audit A2 F7: a whitelist entry without a folder does not exempt code
// files of that name on every account; a full path still does.
func TestWhitelistBareNameNotForCode(t *testing.T) {
	s := newScanner(t)
	root := writeTree(t, map[string]string{"shell.php": malicious["eicar.txt"], "eicar.txt": malicious["eicar.txt"]})
	cfg := s.Settings.Get().Scanner
	check := func(name string, wl []string, want bool) {
		t.Helper()
		p := filepath.Join(root, name)
		info, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		cfg.WhitelistPaths = wl
		d, _ := s.checkFile(p, info, cfg)
		if (d != nil) != want {
			t.Errorf("%s with whitelist %v: detected %v, want %v", name, wl, d != nil, want)
		}
	}
	check("shell.php", nil, true)
	check("shell.php", []string{"shell.php"}, true)
	check("shell.php", []string{filepath.Join(root, "shell.php")}, false)
	check("shell.php", []string{root}, false)
	check("eicar.txt", []string{"eicar.txt"}, false)
}

// Audit A2 F17: Recheck judges a quarantined copy the way a fresh scan
// judges the file: content the AI or an admin cleared is clean for both.
func TestRecheckSharesScanVerdict(t *testing.T) {
	s := newScanner(t)
	content := malicious["eval.php"]
	root := writeTree(t, map[string]string{"eval.php": content})
	p := filepath.Join(root, "eval.php")
	info, _ := os.Stat(p)
	cfg := s.Settings.Get().Scanner
	for _, cleared := range []bool{false, true} {
		s.Cleared = func(string) bool { return cleared }
		fresh, _ := s.checkFile(p, info, cfg)
		re := s.checkContent(p, ".php", []byte(content))
		if (fresh != nil) != (re != nil) || (re != nil) == cleared {
			t.Errorf("cleared=%v: scan %v, recheck %v", cleared, fresh, re)
		}
	}
}

// Owner, 2026-11-14: the watch limit follows the RAM (about 5% of it with
// the agent's share; 64 GB about 2.7 million, more on bigger servers),
// keeps a busy server's free memory, and the folders beyond it are swept
// at least every hour.
func TestWatchBudgetAndSweepGap(t *testing.T) {
	const gb = 1024 * 1024 // kB
	// As cPGuard: up to the kernel's 1 crore (minus room), never more than
	// 40% of the free memory, never under 500,000.
	for _, c := range []struct{ total, avail, min, max int }{
		{64 * gb, 40 * gb, 9_800_000, 9_800_000},
		{128 * gb, 80 * gb, 9_800_000, 9_800_000},
		{28 * gb, 20 * gb, 8_300_000, 8_400_000},
		{4 * gb, 3 * gb, 1_200_000, 1_300_000},
		{64 * gb, 6 * gb, 2_500_000, 2_600_000}, // busy server
		{8 * gb, 0, 1_600_000, 1_700_000},       // free memory unknown: half of it
		{0, 0, 500_000, 500_000},                // memory unknown
	} {
		if n := watchBudgetFor(c.total, c.avail); n < c.min || n > c.max {
			t.Errorf("total %d GB, free %d GB: %d", c.total/gb, c.avail/gb, n)
		}
	}
	rt := &Realtime{}
	rt.lastSweep = time.Now().Add(-61 * time.Minute)
	rt.sweepTook.Store(int64(1000 * time.Second)) // 20x = 5.5 hours before
	if !rt.sweepDue() {
		t.Error("a sweep of 1,000 s waits more than an hour")
	}
	rt.lastSweep = time.Now().Add(-30 * time.Minute)
	if rt.sweepDue() {
		t.Error("sweep due after 30 minutes")
	}
}

// A file whose shown date was set back is found by the sweep (by its
// change time).
func TestSweepFindsBackdatedFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.php")
	os.WriteFile(p, []byte("<?php echo 1;"), 0o644)
	old := time.Now().Add(-400 * 24 * time.Hour)
	os.Chtimes(p, old, old)
	info, _ := os.Stat(p)
	since := time.Now().Add(-time.Hour)
	if !info.ModTime().Before(since) || changeTime(info).Before(since) {
		t.Fatalf("mtime %v ctime %v", info.ModTime(), changeTime(info))
	}
}

// Owner, 2026-11-14: every folder in realtime. With the whole filesystem
// watched (fanotify), a file written or moved into a folder far beyond the
// inotify limit is caught at once, without the sweep; skipped folders stay
// skipped.
func TestRealtimeWholeFilesystem(t *testing.T) {
	s := newScanner(t)
	if _, err := s.Settings.Patch([]byte(`{"scanner":{"realtime":true}}`)); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(t.TempDir(), "acct")
	deep := filepath.Join(home, "public_html", "wp-content", "plugins", "a", "b", "c")
	os.MkdirAll(deep, 0o755)
	os.MkdirAll(filepath.Join(home, "public_html", "node_modules", "x"), 0o755)
	outside := t.TempDir()
	oldMax, oldSweep := MaxWatches, SweepEvery
	MaxWatches, SweepEvery = 2, time.Hour
	defer func() { MaxWatches, SweepEvery = oldMax, oldSweep }()
	rt := &Realtime{S: s, Roots: func() []string { return []string{home} }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rt.session(ctx)
	for i := 0; i < 100 && !rt.fanActive(); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if !rt.fanActive() {
		t.Skip("fanotify with names unavailable here")
	}
	time.Sleep(300 * time.Millisecond)
	count := func() int { _, n, _ := s.ListFindings(FindingFilter{Limit: 10}); return n }
	wait := func(want int, what string) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if count() >= want {
				return
			}
		}
		t.Fatalf("%s: %d findings, want %d", what, count(), want)
	}
	// Written by another process (the agent's own writes are ignored).
	put := func(src, dst string) {
		t.Helper()
		if out, err := exec.Command("cp", src, dst).CombinedOutput(); err != nil {
			t.Fatalf("cp: %v %s", err, out)
		}
	}
	a := filepath.Join(outside, "a.php")
	os.WriteFile(a, []byte(malicious["exec.php"]), 0o644)
	put(a, filepath.Join(deep, "w.php"))
	wait(1, "written deep")
	b := filepath.Join(outside, "m.php")
	os.WriteFile(b, []byte(malicious["eval.php"]), 0o644)
	staged := filepath.Join(home, "public_html", ".m.tmp")
	put(b, staged)
	time.Sleep(200 * time.Millisecond)
	if out, err := exec.Command("mv", staged, filepath.Join(deep, "m.php")).CombinedOutput(); err != nil {
		t.Fatalf("mv: %v %s", err, out)
	}
	wait(2, "moved in")
	// A skipped folder (node_modules) is not scanned in realtime.
	c := filepath.Join(outside, "n.php")
	os.WriteFile(c, []byte(malicious["exec.php"]+"\n// n"), 0o644)
	put(c, filepath.Join(home, "public_html", "node_modules", "x", "n.php"))
	time.Sleep(time.Second)
	if n := count(); n != 2 {
		t.Fatalf("skipped folder scanned: %d findings", n)
	}
	if st := rt.Stats(); !st.Fanotify || st.FanEvents == 0 || st.Unwatched != 0 {
		t.Fatalf("stats %+v", st)
	}
}

// Fleet, 2026-11-16/17: while a full scan ran for one or two days, new
// websites' scans and daily scans waited behind it (business100: a new
// website 33 hours, two daily scans queued). A one-folder scan runs beside
// a whole-server scan; only one daily/weekly scan waits at a time.
func TestNewSiteScanNotBehindFullScan(t *testing.T) {
	s := newScanner(t)
	s.sem <- struct{}{} // a whole-server scan is running
	released := false
	release := func() {
		if !released {
			released = true
			<-s.sem
		}
	}
	defer release()
	root := writeTree(t, map[string]string{"mal/exec.php": malicious["exec.php"]})
	id, err := s.Start("new", root, "new website (test)")
	if err != nil {
		t.Fatal(err)
	}
	if sc := waitScan(t, s, id); sc.Status != "completed" || sc.Infected != 1 {
		t.Fatalf("new website scan %+v", sc)
	}
	d1, err := s.Start("daily", "", "scheduler")
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := s.Start("daily", "", "scheduler")
	w, _ := s.Start("weekly", "", "scheduler")
	if d2 != d1 || w != d1 {
		t.Fatalf("second whole-server scan queued: %d %d %d", d1, d2, w)
	}
	_ = s.Stop(d1)
	release()
	if sc := waitScan(t, s, d1); sc.Status != "stopped" {
		t.Fatalf("daily %+v", sc)
	}
}

// An update restarts the agent: new websites' scans waiting then were only
// marked failed and never ran (business100: six waiting, 2026-11-17).
func TestNewSiteScansStartAgainAfterRestart(t *testing.T) {
	s := newScanner(t)
	root := writeTree(t, map[string]string{"mal/exec.php": malicious["exec.php"]})
	gone := filepath.Join(t.TempDir(), "deleted-site")
	for _, tg := range []string{root, gone} {
		s.DB.Exec(`INSERT INTO scans (kind, target, status, initiator, started_at) VALUES ('new', ?, 'queued', 'new website (u)', 1)`, tg)
	}
	s.DB.Exec(`INSERT INTO scans (kind, target, status, initiator, started_at) VALUES ('daily', 'x', 'queued', 'scheduler', 1)`)
	s2 := New(s.DB, s.Settings, s.Log)
	if n := s2.RestartNewSiteScans(); n != 1 {
		t.Fatalf("restarted %d", n)
	}
	if n := s2.RestartNewSiteScans(); n != 0 {
		t.Fatalf("restarted again %d", n)
	}
	scans, _ := s2.ListScans(10)
	var again Scan
	for _, sc := range scans {
		if sc.Kind == "new" && sc.Target == root && sc.ID > 3 {
			again = sc
		}
	}
	if again.ID == 0 {
		t.Fatalf("no new scan: %+v", scans)
	}
	if sc := waitScan(t, s2, again.ID); sc.Status != "completed" || sc.Infected != 1 {
		t.Fatalf("%+v", sc)
	}
}

// business100, 2026-12-04: the path scan of one infected account ran at
// ~20 files a second, one thread, pausing a minute at a time while the
// busy server's load stayed high. A scan someone waits on uses the fast
// thread count and does not pause (still at the lowest priority);
// scheduled scans keep pausing.
func TestManualScanDoesNotPause(t *testing.T) {
	if busyLimit(SpeedManual) < 1e9 {
		t.Fatalf("manual scans pause at load %v", busyLimit(SpeedManual))
	}
	if busyLimit("auto") != 1.0 || busyLimit("low") != 0.7 {
		t.Fatal("scheduled scans' pause limits changed")
	}
	if EngineCores(SpeedManual, 16) != 8 || maxWorkers(SpeedManual, 16) != 8 || EngineCores("auto", 16) != 4 {
		t.Fatalf("threads: manual %d/%d, auto %d", EngineCores(SpeedManual, 16), maxWorkers(SpeedManual, 16), EngineCores("auto", 16))
	}
	start := time.Now()
	waitForIdle(context.Background(), SpeedManual)
	if time.Since(start) > 100*time.Millisecond {
		t.Fatal("manual scan waited")
	}
}
