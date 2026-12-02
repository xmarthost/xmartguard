package firewall

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// HTTP request floods over few connections. business100, 2026-12-02/03:
// cullinanindustry.com got up to ~18,000 requests a second from ~500
// rotating home and mobile addresses, each sending one URL with a random
// cache-busting parameter dozens of times a second (42 times in one second
// from one address) over a single HTTP/2 connection. The DoS limit counts
// new TCP connections only, so it never fired; the WAF saw nothing it
// knew; every request still reached LiteSpeed, which spent cores on
// answering and logging them (a 35 GB access log in a day). The web
// server's access logs are read here and such an address is banned in the
// firewall, so the kernel drops it before the web server.

const (
	floodWindow = 10 * time.Second
	// floodRepeat: requests for the very same address with a query string
	// from one address to one site within the window. A browser asks for a
	// page once; polling scripts ask a few times a minute. The flood sent
	// one random-parameter address 42 times a second, so each of its ~500
	// addresses got 100 requests through before 0.24.93 (2026-12-03).
	floodRepeat = 40
	// floodRepeatPlain: the same for an address without a query (a home
	// page): a mobile carrier's shared address (CGNAT) carries many people
	// opening the same popular page.
	floodRepeatPlain = 200
	// floodRate: page requests (not images, styles, scripts or fonts) from
	// one address to one site within the window.
	floodRate = 600
	// floodPoll is how often the logs are read; floodRescan how often the
	// folder is listed again (new sites).
	floodPoll   = 2 * time.Second
	floodRescan = 30 * time.Second
	// floodMaxRead bounds what is read from one log per pass: a flood
	// writes megabytes a second, and the newest part is enough to judge.
	floodMaxRead = 16 << 20
)

// FloodLogDirs are the web servers' per-site access logs (cPanel, also
// with LiteSpeed). Tests change it.
var FloodLogDirs = []string{"/etc/apache2/logs/domlogs", "/usr/local/apache/domlogs"}

// floodBan bans a flooding address (tests replace it).
var floodBan = func(m *Manager, ip, reason string) { m.AutoBanFlood(ip, reason) }

// floodDetector counts requests per address and site in the current window.
type floodDetector struct {
	mu      sync.Mutex
	start   time.Time
	repeat  map[string]int // ip \x00 host \x00 uri
	rate    map[string]int // ip \x00 host
	flagged map[string]bool
}

func newFloodDetector(now time.Time) *floodDetector {
	return &floodDetector{start: now, repeat: map[string]int{}, rate: map[string]int{}, flagged: map[string]bool{}}
}

// floodStatic: files a page loads with it; the web server sends them
// without running the site's code.
var floodStatic = map[string]bool{".css": true, ".js": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".map": true,
	".mp4": true, ".webm": true, ".mp3": true}

// parseAccessLine reads the address and the requested address of a line in
// the combined log format.
func parseAccessLine(line []byte) (ip, uri string, ok bool) {
	sp := bytes.IndexByte(line, ' ')
	if sp <= 0 {
		return "", "", false
	}
	q := bytes.IndexByte(line, '"')
	if q < 0 {
		return "", "", false
	}
	req := line[q+1:]
	a := bytes.IndexByte(req, ' ')
	if a < 0 {
		return "", "", false
	}
	req = req[a+1:]
	b := bytes.IndexByte(req, ' ')
	if b <= 0 {
		return "", "", false
	}
	return string(line[:sp]), string(req[:b]), true
}

// add counts one request and returns a reason when the address now floods.
// An address is reported once per window.
func (d *floodDetector) add(now time.Time, host string, line []byte) (ip, reason string) {
	ip, uri, ok := parseAccessLine(line)
	if !ok || strings.HasPrefix(ip, "127.") || ip == "::1" {
		return "", ""
	}
	path := uri
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if floodStatic[strings.ToLower(filepath.Ext(path))] {
		return "", ""
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if now.Sub(d.start) >= floodWindow {
		d.start = now
		d.repeat, d.rate, d.flagged = map[string]int{}, map[string]int{}, map[string]bool{}
	}
	if d.flagged[ip] {
		return "", ""
	}
	site := ip + "\x00" + host
	d.rate[site]++
	key := site + "\x00" + uri
	d.repeat[key]++
	limit := floodRepeat
	if !strings.Contains(uri, "?") {
		limit = floodRepeatPlain
	}
	switch {
	case d.repeat[key] >= limit:
		reason = fmt.Sprintf("HTTP flood: the same page %d times in %d seconds on %s", d.repeat[key], int(floodWindow/time.Second), host)
	case d.rate[site] >= floodRate:
		reason = fmt.Sprintf("HTTP flood: %d page requests in %d seconds on %s", d.rate[site], int(floodWindow/time.Second), host)
	default:
		return "", ""
	}
	d.flagged[ip] = true
	return ip, reason
}

// floodLogHost is the site a cPanel access log belongs to, or "" for files
// that are not one (byte counts, FTP, archives).
func floodLogHost(name string) string {
	switch {
	case strings.HasSuffix(name, "-bytes_log"), strings.HasPrefix(name, "ftp."), name == "ftpxferlog",
		strings.HasSuffix(name, ".gz"), strings.HasSuffix(name, ".bkup"), strings.HasSuffix(name, ".offset"), strings.HasPrefix(name, "."):
		return ""
	}
	host := strings.TrimSuffix(name, "-ssl_log")
	if !strings.Contains(host, ".") {
		return ""
	}
	return host
}

// RunHTTPFlood reads the new part of every site's access log every few
// seconds and bans addresses that flood a site (DoS protection on).
func (m *Manager) RunHTTPFlood(ctx context.Context) {
	dir := ""
	for _, d := range FloodLogDirs {
		if r, err := filepath.EvalSymlinks(d); err == nil {
			if fi, err := os.Stat(r); err == nil && fi.IsDir() {
				dir = r
				break
			}
		}
	}
	if dir == "" {
		return
	}
	det := newFloodDetector(time.Now())
	offsets := map[string]int64{}
	var files []string
	var listed time.Time
	first := true
	buf := make([]byte, 256<<10)
	t := time.NewTicker(floodPoll)
	defer t.Stop()
	for {
		cfg := m.Settings.Get().Firewall
		if cfg.Enabled && cfg.DoS {
			if time.Since(listed) >= floodRescan {
				listed = time.Now()
				files = files[:0]
				ents, _ := os.ReadDir(dir)
				for _, e := range ents {
					if e.Type().IsRegular() && floodLogHost(e.Name()) != "" {
						files = append(files, e.Name())
					}
				}
			}
			for _, name := range files {
				m.readFloodLog(filepath.Join(dir, name), floodLogHost(name), offsets, first, det, buf)
			}
			first = false
		} else {
			first = true // the logs written while off are not judged
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// readFloodLog judges what was added to one log since the last pass. Logs
// seen for the first time start at their end.
func (m *Manager) readFloodLog(path, host string, offsets map[string]int64, first bool, det *floodDetector, buf []byte) {
	fi, err := os.Stat(path)
	if err != nil {
		delete(offsets, path)
		return
	}
	size := fi.Size()
	off, known := offsets[path]
	switch {
	case !known && first:
		offsets[path] = size
		return
	case size < off:
		off = 0 // truncated or rotated
	}
	if size == off {
		return
	}
	if size-off > floodMaxRead {
		off = size - floodMaxRead
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.Seek(off, io.SeekStart); err != nil {
		return
	}
	now := time.Now()
	var rest []byte
	read := int64(0)
	for read < size-off {
		n, err := f.Read(buf)
		if n > 0 {
			read += int64(n)
			chunk := append(rest, buf[:n]...)
			last := bytes.LastIndexByte(chunk, '\n')
			if last < 0 {
				rest = chunk
			} else {
				for _, line := range bytes.Split(chunk[:last], []byte{'\n'}) {
					if ip, reason := det.add(now, host, line); ip != "" {
						floodBan(m, ip, reason)
					}
				}
				rest = append(rest[:0:0], chunk[last+1:]...)
			}
		}
		if err != nil {
			break
		}
	}
	// A line still being written is read again next time.
	offsets[path] = off + read - int64(len(rest))
}
