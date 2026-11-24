package scanner

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// business300, 2026-11-24: files rewritten with the same bytes were run
// through every rule each time (a whole core for ~95 files a second). The
// same path with the same bytes is checked once per cleanTTL; changed bytes
// (an infection) are always checked.
func TestCleanVerdictReusedOnlyForSameBytes(t *testing.T) {
	s := newScanner(t)
	cfg := s.Settings.Get().Scanner
	p := filepath.Join(t.TempDir(), "public_html", "wp-content", "cache", "min.php")
	os.MkdirAll(filepath.Dir(p), 0o755)
	clean := []byte("<?php echo 'cached page fragment';")
	os.WriteFile(p, clean, 0o644)
	info, _ := os.Stat(p)
	if d, err := s.checkFile(p, info, cfg); d != nil || err != nil {
		t.Fatalf("clean file: %v %v", d, err)
	}
	if !sameCleanContent(p, sha(clean)) {
		t.Fatal("clean verdict not remembered")
	}
	// Rewritten with malware: checked again and caught.
	os.WriteFile(p, []byte(malicious["exec.php"]), 0o644)
	info, _ = os.Stat(p)
	if d, _ := s.checkFile(p, info, cfg); d == nil {
		t.Fatal("changed bytes not checked again")
	}
	// Old verdicts expire.
	old := cleanTTL
	cleanTTL = time.Nanosecond
	defer func() { cleanTTL = old }()
	rememberClean(p, sha(clean))
	time.Sleep(time.Millisecond)
	if sameCleanContent(p, sha(clean)) {
		t.Fatal("expired verdict reused")
	}
}

func sha(b []byte) [32]byte { return sha256.Sum256(b) }

func TestTopHotFolders(t *testing.T) {
	var h hotFolders
	h.add("/home/u/site/wp-content/cache/min/a.js", 2*time.Second)
	before := h.snapshot()
	h.add("/home/u/site/wp-content/cache/min/b.js", 3*time.Second)
	h.add("/home/u/site/wp-content/cache/min/sub/deep/c.js", time.Second)
	h.add("/home/v/public_html/index.php", 10*time.Millisecond)
	top := TopHotFolders(before, h.snapshot(), 10)
	if len(top) != 2 || top[0].Folder != "/home/u/site/wp-content/cache/min" || top[0].Files != 2 || top[0].Seconds != 4 {
		t.Fatalf("%+v", top)
	}
}
