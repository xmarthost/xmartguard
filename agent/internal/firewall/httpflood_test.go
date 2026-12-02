package firewall

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// business100, 2026-12-03 (cullinanindustry.com): one address sent one URL
// with a random cache-busting parameter 42 times a second over one HTTP/2
// connection, ~500 addresses at once; the DoS limit (new connections) never
// fired. Lines in the shape of that log (inert: documentation addresses).
func floodLine(ip, uri, ua string) string {
	return fmt.Sprintf(`%s - - [03/Dec/2026:00:08:16 +0500] "GET %s HTTP/2" 403 787 "-" "%s"`, ip, uri, ua)
}

func TestHTTPFloodDetector(t *testing.T) {
	now := time.Now()
	d := newFloodDetector(now)
	var banned []string
	feed := func(host, line string) {
		if ip, reason := d.add(now, host, []byte(line)); ip != "" {
			banned = append(banned, ip+": "+reason)
		}
	}
	// The flood: one page, a random parameter, many times a second.
	for i := 0; i < 420; i++ {
		feed("shop.example", floodLine("203.0.113.10", "/product/socks/?page=3&tVCwbDeYpg=Q3E5f2upcd", "SonyEricssonT610/R201"))
	}
	// A real visitor: a page and its files, then a few more pages.
	feed("shop.example", floodLine("198.51.100.20", "/product/socks/", "Mozilla/5.0"))
	for i := 0; i < 60; i++ {
		feed("shop.example", floodLine("198.51.100.20", fmt.Sprintf("/wp-content/uploads/img%d.jpg", i), "Mozilla/5.0"))
		feed("shop.example", floodLine("198.51.100.20", "/wp-content/themes/x/style.css?ver=1.2", "Mozilla/5.0"))
	}
	for i := 0; i < 30; i++ {
		feed("shop.example", floodLine("198.51.100.20", fmt.Sprintf("/shop/page/%d/", i), "Mozilla/5.0"))
	}
	// A mobile carrier's shared address: many people open the home page.
	for i := 0; i < 150; i++ {
		feed("shop.example", floodLine("198.51.100.40", "/", "Mozilla/5.0"))
	}
	// An office behind one address polling a page now and then.
	for i := 0; i < 20; i++ {
		feed("shop.example", floodLine("198.51.100.30", "/wp-admin/admin-ajax.php?action=heartbeat", "Mozilla/5.0"))
	}
	// Many different random pages from one address: the rate limit.
	for i := 0; i < 700; i++ {
		feed("other.example", floodLine("203.0.113.11", fmt.Sprintf("/?%010d=%d", i, i), "axios/0.21.1"))
	}
	if len(banned) != 2 || !strings.HasPrefix(banned[0], "203.0.113.10: HTTP flood: the same page 40 times") ||
		!strings.HasPrefix(banned[1], "203.0.113.11: HTTP flood: 600 page requests") {
		t.Fatalf("bans: %q", banned)
	}
	// A new window starts the counts again.
	d.add(now.Add(floodWindow), "shop.example", []byte(floodLine("198.51.100.20", "/", "Mozilla/5.0")))
	if len(d.repeat) != 1 {
		t.Fatalf("window not reset: %d", len(d.repeat))
	}
}

func TestFloodLogHost(t *testing.T) {
	for name, want := range map[string]string{
		"cullinanindustry.com-ssl_log": "cullinanindustry.com", "cullinanindustry.com": "cullinanindustry.com",
		"cullinanindustry.com-bytes_log": "", "ftp.cullinanindustry.com-ftp_log": "", "ftpxferlog": "", "luxeurss": "", "x.com.gz": "",
	} {
		if got := floodLogHost(name); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

// The reader starts at the end of logs that exist, reads only what is
// added, keeps a half-written line for the next pass and follows a
// truncated log.
func TestReadFloodLog(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "shop.example-ssl_log")
	old := strings.Repeat(floodLine("203.0.113.40", "/old/?x=1", "a")+"\n", 500)
	os.WriteFile(p, []byte(old), 0o644)
	var bans []string
	defer func(f func(*Manager, string, string)) { floodBan = f }(floodBan)
	floodBan = func(_ *Manager, ip, reason string) { bans = append(bans, ip) }
	m := &Manager{}
	det := newFloodDetector(time.Now())
	off := map[string]int64{}
	buf := make([]byte, 4096) // small: lines cross reads
	m.readFloodLog(p, "shop.example", off, true, det, buf)
	if len(bans) != 0 || off[p] != int64(len(old)) {
		t.Fatalf("history judged: %v %d", bans, off[p])
	}
	f, _ := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	add := strings.Repeat(floodLine("203.0.113.41", "/product/socks/?a=bcdefghijk", "a")+"\n", 60)
	f.WriteString(add + `203.0.113.42 - - [03/Dec/2026`)
	f.Close()
	m.readFloodLog(p, "shop.example", off, false, det, buf)
	if strings.Join(bans, ",") != "203.0.113.41" || off[p] != int64(len(old)+len(add)) {
		t.Fatalf("bans %v, offset %d", bans, off[p])
	}
	os.WriteFile(p, []byte(strings.Repeat(floodLine("203.0.113.43", "/?q=1", "a")+"\n", 120)), 0o644)
	m.readFloodLog(p, "shop.example", off, false, det, buf)
	if strings.Join(bans, ",") != "203.0.113.41,203.0.113.43" {
		t.Fatalf("after truncation: %v", bans)
	}
}
