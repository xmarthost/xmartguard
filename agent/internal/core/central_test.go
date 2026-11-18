package core

import (
	"context"
	"encoding/json"
	"github.com/xmarthost/xmartguard/agent/internal/captcha"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/store"
	"github.com/xmarthost/xmartguard/agent/internal/waf"
)

func TestHostedHere(t *testing.T) {
	d := map[string]string{"shop.example.com": "shop", "blog.example.org": "blog"}
	for host, want := range map[string]bool{
		"shop.example.com": true, "www.shop.example.com": true, "SHOP.example.com:443": true, "blog.example.org.": true,
		"evil.com": false, "shop.example.com@evil.com": false, "": false, "evil.com/shop.example.com": false,
	} {
		if got := hostedHere(host, d); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
	if hostedHere("any.example.net", nil) || hostedHere("a b", nil) {
		t.Error("without a domain list, no site is on the list")
	}
}

// Without cPanel's domain list a solved CAPTCHA is only accepted for a site
// the WAF sent the visitor from, or one that points at this server: the
// CAPTCHA domain must never send people on to any other site.
func TestSiteHereWithoutDomainList(t *testing.T) {
	a := newTestAgent(t, `{}`)
	old, oldLookup, oldLocal := UserDomainsPath, lookupIP, localAddrs
	UserDomainsPath = filepath.Join(t.TempDir(), "none")
	defer func() { UserDomainsPath, lookupIP, localAddrs = old, oldLookup, oldLocal }()
	localAddrs = func() []net.IP { return []net.IP{net.ParseIP("203.0.113.10"), net.ParseIP("127.0.0.1")} }
	lookupIP = func(_ context.Context, host string) ([]net.IP, error) {
		switch host {
		case "mine.example.com":
			return []net.IP{net.ParseIP("203.0.113.10")}, nil
		case "localhost.example.com":
			return []net.IP{net.ParseIP("127.0.0.1")}, nil
		}
		return []net.IP{net.ParseIP("198.51.100.99")}, nil
	}
	if !a.siteHere("192.0.2.5", "mine.example.com") {
		t.Error("a site that points at this server")
	}
	for _, h := range []string{"evil.com", "localhost.example.com", "203.0.113.10", "", "a b"} {
		if a.siteHere("192.0.2.5", h) {
			t.Errorf("%q accepted", h)
		}
	}
	// Behind a CDN (other address): accepted once the WAF sent the visitor.
	if a.siteHere("192.0.2.5", "cdn.example.com") {
		t.Fatal("cdn site accepted before a redirect")
	}
	waf.NoteCaptchaSent("192.0.2.5", "www.cdn.example.com", time.Now())
	if !a.siteHere("192.0.2.5", "cdn.example.com:443") || a.siteHere("192.0.2.6", "cdn.example.com") {
		t.Error("redirect record not matched to visitor and site")
	}
}

func TestCentralCaptchaAgent(t *testing.T) {
	a := newTestAgent(t, `{}`)
	a.Cfg.ServerID = "15d69a72-653a-47b6-90f6-fde737bce061"
	old := UserDomainsPath
	UserDomainsPath = filepath.Join(t.TempDir(), "userdomains")
	defer func() { UserDomainsPath = old }()
	os.WriteFile(UserDomainsPath, []byte("shop.example.com: shop\n*: nobody\n"), 0o644)
	h := a.Handlers()
	ctx := context.Background()

	if a.centralWAF() != nil {
		t.Fatal("central CAPTCHA on before the portal turned it on")
	}
	// Portal turns it on (Overview » CAPTCHA page).
	cfg, _ := json.Marshal(centralConfig{Version: 3, Enabled: true, URL: "https://captcha.xpguard.org/v", Minutes: 30})
	if _, err := h["captcha.central"](ctx, cfg); err != nil {
		t.Fatal(err)
	}
	c := a.Settings.Get().Captcha
	if !c.Central || c.CentralURL != "https://captcha.xpguard.org/v" || c.CentralMinutes != 30 || store.GetKV(a.DB, kvCentralVersion) != "3" {
		t.Fatalf("settings %+v", c)
	}
	// The IPDB CAPTCHA set for the fleet on the portal's CAPTCHA page; not
	// sent (older portals, "each server's own"): the server's stays.
	before := a.Settings.Get().IPDB.Captcha
	h["captcha.central"](ctx, cfg)
	if a.Settings.Get().IPDB.Captcha != before {
		t.Fatal("IPDB CAPTCHA changed without the portal's word")
	}
	for _, on := range []bool{!before, before} {
		v := on
		b, _ := json.Marshal(centralConfig{Version: 3, Enabled: true, URL: "https://captcha.xpguard.org/v", Minutes: 30, IPDBCaptcha: &v})
		if _, err := h["captcha.central"](ctx, b); err != nil || a.Settings.Get().IPDB.Captcha != on {
			t.Fatalf("IPDB CAPTCHA %v: %v %v", on, a.Settings.Get().IPDB.Captcha, err)
		}
	}
	bad, _ := json.Marshal(centralConfig{Version: 4, Enabled: true, URL: "javascript:alert(1)"})
	if _, err := h["captcha.central"](ctx, bad); err == nil {
		t.Fatal("bad CAPTCHA page address accepted")
	}

	// Suspects: banned here recently, or blocked by the WAF 3 times today.
	now := store.Now()
	a.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, status) VALUES ('198.51.100.7','x','bruteforce',?,'expired')`, now-3600)
	a.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, status) VALUES ('198.51.100.8','x','bruteforce',?,'expired')`, now-30*86400)
	for i := 0; i < 3; i++ {
		a.DB.Exec(`INSERT INTO waf_events (at, ip, rule_id, action) VALUES (?, '203.0.113.5', 7700601, 'Access denied with code 403')`, now-60)
		a.DB.Exec(`INSERT INTO waf_events (at, ip, rule_id, action) VALUES (?, '203.0.113.6', 7700904, 'Access denied with code 302')`, now-60)
	}
	a.DB.Exec(`INSERT INTO waf_events (at, ip, rule_id, action) VALUES (?, '203.0.113.9', 7700601, 'Access denied with code 403')`, now-60)
	w := a.centralWAF()
	if w == nil || w.ServerID != a.Cfg.ServerID {
		t.Fatalf("central %+v", w)
	}
	got := map[string]bool{}
	for _, ip := range w.Suspects {
		got[ip] = true
	}
	if !got["198.51.100.7"] || !got["203.0.113.5"] || got["198.51.100.8"] || got["203.0.113.6"] || got["203.0.113.9"] {
		t.Fatalf("suspects %v", w.Suspects)
	}

	// A pass for a site of this server; not for another site.
	pass := func(ip, host string) error {
		p, _ := json.Marshal(map[string]string{"ip": ip, "host": host})
		_, err := h["captcha.pass"](ctx, p)
		return err
	}
	if err := pass("198.51.100.7", "www.shop.example.com"); err != nil {
		t.Fatal(err)
	}
	if err := pass("198.51.100.7", "evil.com"); err == nil {
		t.Fatal("pass for a site that is not on this server")
	}
	if err := pass("not-an-ip", "shop.example.com"); err == nil {
		t.Fatal("pass for an invalid address")
	}
	if l := a.centralPassList(); len(l) != 1 || l[0] != "198.51.100.7" {
		t.Fatalf("pass list %v", l)
	}
	// Mobile networks: the address the check was solved from passes too.
	p, _ := json.Marshal(map[string]string{"ip": "198.51.100.7", "host": "shop.example.com", "also": "203.0.113.77"})
	if _, err := h["captcha.pass"](ctx, p); err != nil {
		t.Fatal(err)
	}
	if l := a.centralPassList(); len(l) != 2 || l[0] != "198.51.100.7" || l[1] != "203.0.113.77" {
		t.Fatalf("pass list with the solving address %v", l)
	}
	// A shorter pass when the portal asks for one (the proof-of-work
	// fallback); never longer than configured.
	p, _ = json.Marshal(map[string]any{"ip": "198.51.100.9", "host": "shop.example.com", "minutes": 10})
	r, err := h["captcha.pass"](ctx, p)
	if err != nil || r.(map[string]any)["minutes"] != 10 {
		t.Fatalf("short pass: %v %v", r, err)
	}
	if exp := a.centralPassMap()["198.51.100.9"]; exp > time.Now().Add(11*time.Minute).Unix() || exp < time.Now().Add(9*time.Minute).Unix() {
		t.Fatalf("short pass expires at %d", exp)
	}
	p, _ = json.Marshal(map[string]any{"ip": "198.51.100.10", "host": "shop.example.com", "minutes": 100000})
	if r, _ := h["captcha.pass"](ctx, p); r.(map[string]any)["minutes"] == 100000 {
		t.Fatal("pass longer than configured")
	}
	// Banned for attacking after a solved check (or blacklisted): solving
	// again lets it in nowhere (no login-page pass, no site ticket).
	a.DB.Exec(`INSERT INTO fw_rules (kind, cidr, comment, created_at, expires_at) VALUES ('tempban','198.51.100.66','5 failed SSH logins (after a solved CAPTCHA)',?,?)`, now, now+3600)
	if err := pass("198.51.100.66", "shop.example.com"); err == nil || !strings.Contains(err.Error(), "attacked after solving") {
		t.Fatalf("pass after an attack following a solved check: %v", err)
	}
	a.DB.Exec(`INSERT INTO fw_rules (kind, cidr, comment, created_at, expires_at) VALUES ('deny','198.51.100.67','',?,0)`, now)
	if err := pass("198.51.100.67", "shop.example.com"); err == nil {
		t.Fatal("pass for a blacklisted address")
	}
	// Expired passes drop out.
	store.SetKV(a.DB, kvCentralPass, `{"198.51.100.7":1}`)
	if l := a.centralPassList(); len(l) != 0 {
		t.Fatalf("expired pass kept: %v", l)
	}

	// The login-page CAPTCHA for everyone uses the portal's page too, for
	// every visitor, and the server's own gate is not rendered.
	h["settings.set"](ctx, []byte(`{"captcha":{"login_gate":true},"waf":{"enabled":true,"login_urls":["/wp-login.php"]}}`))
	if w := a.centralWAF(); w == nil || !w.All || len(w.Suspects) != 0 {
		t.Fatalf("login-page CAPTCHA for everyone: %+v", w)
	}
	if a.WAF.Gate() != nil {
		t.Fatal("the server's own login-page CAPTCHA is still used")
	}

	// A pass lifts a temporary ban (the firewall's CAPTCHA redirect), not a
	// permanent block.
	a.Firewall.AutoBan("198.51.100.7", "test", "waf")
	a.Firewall.Add("deny", "198.51.100.9", "manual", 0)
	pass("198.51.100.7", "shop.example.com")
	pass("198.51.100.9", "shop.example.com")
	check := func(ip string) string { r, _ := a.Firewall.Check(ip); return r.Status }
	if s := check("198.51.100.7"); s == "temp-blocked" {
		t.Fatalf("temporary ban kept after the CAPTCHA: %s", s)
	}
	if s := check("198.51.100.9"); s != "blocked" {
		t.Fatalf("permanent block lifted: %s", s)
	}
}

// The portal's check on the websites' own addresses: the portal's config
// turns it on per server, the WAF gets the cookie pass, and the portal's
// ticket reaches the CAPTCHA server (only for this server's websites).
func TestCentralCaptchaOnSite(t *testing.T) {
	a := newTestAgent(t, `{"waf":{"enabled":true,"login_urls":["/wp-login.php"]}}`)
	a.Cfg.ServerID = "15d69a72-653a-47b6-90f6-fde737bce061"
	old := UserDomainsPath
	UserDomainsPath = filepath.Join(t.TempDir(), "userdomains")
	defer func() { UserDomainsPath = old }()
	os.WriteFile(UserDomainsPath, []byte("shop.example.com: shop\n*: nobody\n"), 0o644)
	h := a.Handlers()
	ctx := context.Background()
	ticket := func(host string) error {
		p, _ := json.Marshal(map[string]string{"ip": "203.0.113.5", "host": host, "nonce": "0123456789abcdef0123456789abcdef"})
		_, err := h["captcha.ticket"](ctx, p)
		return err
	}
	cfg, _ := json.Marshal(centralConfig{Version: 3, Enabled: true, URL: "https://captcha.xpguard.org/v", Minutes: 30})
	if _, err := h["captcha.central"](ctx, cfg); err != nil {
		t.Fatal(err)
	}
	if w := a.centralWAF(); w == nil || w.Site {
		t.Fatalf("site mode without the portal asking for it: %+v", w)
	}
	if ticket("shop.example.com") == nil {
		t.Fatal("ticket taken on the portal's domain")
	}
	cfg, _ = json.Marshal(centralConfig{Version: 4, Enabled: true, URL: "https://captcha.xpguard.org/v", Minutes: 30, Mode: "site"})
	if _, err := h["captcha.central"](ctx, cfg); err != nil {
		t.Fatal(err)
	}
	w := a.centralWAF()
	if w == nil || !w.Site || w.HTTPSPort != 7743 || len(w.Slots) != captcha.SiteSlots || w.Slots[0][0] != a.sitePasses.Slots(time.Now())[0][0] {
		t.Fatalf("site mode %+v", w)
	}
	if err := ticket("shop.example.com"); err != nil {
		t.Fatal(err)
	}
	if ticket("evil.example") == nil {
		t.Fatal("ticket for a website that is not here")
	}
	// A pass cookie the WAF reports from an address it was not given to is
	// withdrawn: the WAF no longer gets that value.
	tok := a.sitePasses.Give("203.0.113.5", time.Now())
	slot := -1
	for i, sl := range a.centralWAF().Slots {
		if sl[0] == tok {
			slot = i
		}
	}
	a.onPassCookie("203.0.113.5", slot)
	if a.centralWAF().Slots[slot][0] != tok {
		t.Fatal("the visitor's own pass withdrawn")
	}
	a.onPassCookie("198.51.100.66", slot)
	if a.centralWAF().Slots[slot][0] == tok {
		t.Fatal("a pass shared with another address still accepted")
	}
	// Any other mode word is the portal's domain.
	cfg, _ = json.Marshal(centralConfig{Version: 5, Enabled: true, URL: "https://captcha.xpguard.org/v", Minutes: 30, Mode: "x"})
	h["captcha.central"](ctx, cfg)
	if a.Settings.Get().Captcha.CentralMode != "" {
		t.Fatal("unknown mode kept")
	}
}

// business500, 2026-11-18: cPanel, WHM and webmail ports of IPDB-listed
// visitors go to the CAPTCHA too; the check is for the server's own name
// (not in /etc/userdomains) or a hosted domain's cpanel./webmail. name.
func TestHostedHerePanelNames(t *testing.T) {
	old := serverHostname
	serverHostname = func() (string, error) { return "business500.example.net", nil }
	defer func() { serverHostname = old }()
	d := map[string]string{"shop.example.com": "shop"}
	for host, want := range map[string]bool{
		"business500.example.net": true, "BUSINESS500.example.net:2083": true, "cpanel.shop.example.com": true,
		"webmail.shop.example.com": true, "whm.shop.example.com": true, "cpanel.evil.com": false, "x.business500.example.net": false,
	} {
		if got := hostedHere(host, d); got != want {
			t.Errorf("%q: %v", host, got)
		}
	}
	if !hostedHere("business500.example.net", nil) || hostedHere("shop.example.com", nil) {
		t.Error("own name without a domain list")
	}
}
