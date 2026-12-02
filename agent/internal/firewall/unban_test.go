package firewall

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/captcha"
	"github.com/xmarthost/xmartguard/agent/internal/store"
)

// An unblocked address reaches the sites at once, even with DoS
// protection recording kernel bans and the CAPTCHA redirect on.
func TestUnbanIsImmediateOnKernel(t *testing.T) {
	if os.Getenv("XG_DESTRUCTIVE_TESTS") != "1" {
		t.Skip("set XG_DESTRUCTIVE_TESTS=1")
	}
	providers(t, func(t *testing.T, provider string) {
		m := newManager(t, provider)
		in := netns(t)
		web, err := net.Listen("tcp", "0.0.0.0:8081")
		if err != nil {
			t.Skip("port busy")
		}
		defer web.Close()
		go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "site") }))
		if _, err := m.Settings.Patch([]byte(`{"firewall":{"enabled":true,"dos":true,"captcha":true}}`)); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(); err != nil {
			t.Fatal(err)
		}
		get := func() string { o, _ := in("curl", "-s", "-m", "2", "http://10.99.0.1:8081/"); return string(o) }
		if g := get(); g != "site" {
			t.Fatalf("before ban: %q", g)
		}
		m.AutoBan("10.99.0.2", "test", "waf")
		if g := get(); g == "site" {
			t.Fatalf("not banned\n%s", kernelDump(m))
		}
		m.syncDoSBans()
		start := time.Now()
		if err := m.Unblock("10.99.0.2"); err != nil {
			t.Fatal(err)
		}
		t.Logf("unblock took %s", time.Since(start))
		// The kernel's copy of a ban being lifted is not recorded as a new DoS ban.
		if err := m.Backend().AddTempBan("10.99.0.2", 60); err != nil {
			t.Fatal(err)
		}
		m.syncDoSBans()
		if r, _ := m.rules(KindTempBan); len(r) != 0 {
			t.Fatalf("lifted ban recorded again: %+v", r)
		}
		if err := m.Apply(); err != nil {
			t.Fatal(err)
		}
		if g := get(); g != "site" {
			t.Fatalf("still blocked after unblock: %q\n%s", g, kernelDump(m))
		}
	})
}

const keepAliveClient = `
import http.client, sys
c = http.client.HTTPConnection("10.99.0.1", 80, timeout=3)
for line in sys.stdin:
    try:
        c.request("GET", "/")
        print(c.getresponse().read().decode(), flush=True)
    except Exception as e:
        print("ERR", e, flush=True)
        c = http.client.HTTPConnection("10.99.0.1", 80, timeout=3)
`

// A browser's kept-alive connection that was redirected to the CAPTCHA
// reaches the site right after the unblock.
func TestUnbanKeepAliveOnKernel(t *testing.T) {
	if os.Getenv("XG_DESTRUCTIVE_TESTS") != "1" {
		t.Skip("set XG_DESTRUCTIVE_TESTS=1")
	}
	providers(t, func(t *testing.T, provider string) {
		m := newManager(t, provider)
		_ = netns(t)
		cap, err := net.Listen("tcp", "0.0.0.0:7780")
		if err != nil {
			t.Skip("busy")
		}
		defer cap.Close()
		capSrv := captcha.HTTPServer(0, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "captcha-page") }))
		go capSrv.Serve(cap)
		web, err := net.Listen("tcp", "0.0.0.0:80")
		if err != nil {
			t.Skip("busy 80")
		}
		defer web.Close()
		go http.Serve(web, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "site") }))
		if _, err := m.Settings.Patch([]byte(`{"firewall":{"enabled":true,"captcha":true}}`)); err != nil {
			t.Fatal(err)
		}
		m.AutoBan("10.99.0.2", "test", "waf")
		cmd := exec.Command("ip", "netns", "exec", "xgtest", "python3", "-c", keepAliveClient)
		stdin, _ := cmd.StdinPipe()
		stdout, _ := cmd.StdoutPipe()
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer cmd.Process.Kill()
		r := bufio.NewReader(stdout)
		ask := func() string { io.WriteString(stdin, "x\n"); l, _ := r.ReadString('\n'); return strings.TrimSpace(l) }
		if g := ask(); g != "captcha-page" {
			t.Fatalf("banned: %q", g)
		}
		if err := m.Unblock("10.99.0.2"); err != nil {
			t.Fatal(err)
		}
		if g := ask(); g != "site" {
			t.Fatalf("same connection after unblock: %q", g)
		}
	})
}

// s1.cobuildhost, 2026-12-01: the kernel's copy of a temporary ban outlives
// the database row by up to a second (its timeout is rounded up), and the
// once-a-minute check ran right after the row was removed, so every ending
// ban was recorded as a new "DoS" ban for another hour, for ever (45
// addresses, each re-banned the second its previous ban ended). A ban that
// just ended is not recorded again; a real rate-limit ban still is.
func TestEndedBanNotRecordedAsDoS(t *testing.T) {
	providers(t, func(t *testing.T, provider string) {
		m := newManager(t, provider)
		if _, err := m.Settings.Patch([]byte(`{"firewall":{"enabled":true,"dos":true}}`)); err != nil {
			t.Fatal(err)
		}
		if err := m.Apply(); err != nil {
			t.Fatal(err)
		}
		m.AutoBan("203.0.113.71", "5 failed Mail (Dovecot) logins in 10 min", "bruteforce")
		// The ban ends now; its kernel entry is still there.
		now := store.Now()
		m.DB.Exec(`UPDATE fw_rules SET expires_at = ? WHERE cidr = '203.0.113.71'`, now)
		m.DB.Exec(`UPDATE fw_events SET expires_at = ? WHERE ip = '203.0.113.71'`, now)
		if err := m.Backend().AddTempBan("203.0.113.71", 30); err != nil {
			t.Fatal(err)
		}
		m.expire()
		// A flood from another address: the kernel banned it by itself.
		if err := m.Backend().AddTempBan("203.0.113.72", 3600); err != nil {
			t.Fatal(err)
		}
		m.syncDoSBans()
		r, _ := m.rules(KindTempBan)
		var got []string
		for _, x := range r {
			got = append(got, x.CIDR)
		}
		if strings.Join(got, ",") != "203.0.113.72" {
			t.Fatalf("temporary bans after the check: %v", got)
		}
	})
}

// business100, 2026-12-03: with Pakistan whitelisted, the Pakistani
// addresses of an HTTP flood were never banned (the whitelisted country
// is part of the exempt set, checked before every ban). A flood ban now
// holds for such an address; other bans still skip it, and allowed
// addresses are never banned.
func TestFloodBanHoldsInWhitelistedCountry(t *testing.T) {
	providers(t, func(t *testing.T, provider string) {
		m := newManager(t, provider)
		if _, err := m.Settings.Patch([]byte(`{"firewall":{"enabled":true,"dos":true,"captcha":true}}`)); err != nil {
			t.Fatal(err)
		}
		// The whitelisted country's network, as the exempt set holds it.
		if _, err := m.Add(KindIgnore, "203.0.113.0/25", "whitelisted country", 0); err != nil {
			t.Fatal(err)
		}
		m.Geo = nil
		if err := m.Apply(); err != nil {
			t.Fatal(err)
		}
		// An ignore rule is an administrator's choice: no ban at all.
		m.AutoBanFlood("203.0.113.5", "HTTP flood: test")
		if els, _ := m.Backend().TempBanned(); contains(els, "203.0.113.5") {
			t.Fatal("ignored address banned")
		}
		// The kernel order: a ban (as AutoBanFlood gives a whitelisted
		// country's address) is dropped before the exempt set lets it in.
		if err := m.Backend().AddTempBan("203.0.113.6", 60); err != nil {
			t.Fatal(err)
		}
		dump := kernelDump(m)
		line := func(parts ...string) int {
			for i, l := range strings.Split(dump, "\n") {
				all := true
				for _, p := range parts {
					all = all && strings.Contains(l, p)
				}
				if all {
					return i
				}
			}
			return -1
		}
		ban, exempt := line("-A XPGUARD ", "xg_tban4", "-j XPGUARD_TBAN"), line("-A XPGUARD ", "xg_exempt4", "-j XPGUARD_EXEMPT")
		if provider == ProviderNFTables {
			ban, exempt = line("ip saddr @tempban4", "jump drop_tempban"), line("ip saddr @exempt4 jump exempt")
		}
		if ban < 0 || exempt < 0 || ban > exempt {
			t.Fatalf("ban not before the exempt set (%d, %d):\n%s", ban, exempt, dump)
		}
	})
}
