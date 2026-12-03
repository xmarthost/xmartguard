package waf

import (
	"regexp"
	"strings"
	"testing"
)

// Search engine crawlers (trusted services) are never sent to the CAPTCHA
// page: a crawler redirected to another domain hurts the site in search
// results and fills the CAPTCHA domain with crawled links.
func TestSoftBlockSkipsTrustedServices(t *testing.T) {
	m := &Manager{RulesDir: t.TempDir(),
		Central: func() *Central {
			return &Central{URL: "https://captcha.example.org/v", ServerID: "15d69a72-653a-47b6-90f6-fde737bce061"}
		},
		TrustedIPs: func() []string { return []string{"66.249.64.0/19"} },
	}
	sb, ok := m.softBlock(CRSConfig{Enabled: true, Version: "4.29.0"}, 5)
	if !ok {
		t.Fatal("soft block off")
	}
	tf := m.RulesDir + "/" + FileTrustedIPs
	if !strings.Contains(sb.setup, "@ipMatchFromFile "+tf) || !strings.Contains(sb.setup, "id:7700038,") {
		t.Fatalf("no trusted-services rule:\n%s", sb.setup)
	}
	// Before the rule that marks clean visitors for the CAPTCHA.
	if strings.Index(sb.setup, "id:7700038,") > strings.Index(sb.setup, "id:7700034,") {
		t.Fatal("trusted rule after the soft-block flag")
	}
	if sb.files[tf] != "66.249.64.0/19\n" {
		t.Fatalf("trusted list file %q", sb.files[tf])
	}
	// No trusted list: no rule.
	m.TrustedIPs = nil
	sb, _ = m.softBlock(CRSConfig{Enabled: true, Version: "4.29.0"}, 5)
	if strings.Contains(sb.setup, "7700038") {
		t.Fatal("trusted rule without a list")
	}
}

// superfast, 2026-11-25: with the CAPTCHA set to the website's own address,
// a weak CRS signal still sent the visitor to the portal's CAPTCHA domain,
// and a visitor who solved it was sent again on the next page (only the
// pass list counted, which waits for a web server reload). The soft block
// now sends visitors where the setting shows the check and takes the pass
// cookie as solved.
func TestSoftBlockFollowsCaptchaMode(t *testing.T) {
	const id = "15d69a72-653a-47b6-90f6-fde737bce061"
	tok := strings.Repeat("ab", 16)
	for _, c := range []struct {
		name string
		ct   Central
		want string
	}{
		{"portal", Central{}, "redirect:https://captcha.example.org/v?s=" + id + "&ip="},
		{"site page", Central{SitePage: true, Slots: [][]string{{tok}}}, "redirect:https://%{REQUEST_HEADERS.Host}/xpguard-verify/?s=" + id + "&ip="},
		{"site port", Central{Site: true, HTTPSPort: 7743, Slots: [][]string{{tok}}}, "&g=7743&u="},
		{"hostname", Central{HostPage: "https://server1.example.com/xpguard-check/"}, "redirect:https://server1.example.com/xpguard-check/?s=" + id + "&ip="},
	} {
		ct := c.ct
		ct.URL, ct.ServerID = "https://captcha.example.org/v", id
		m := &Manager{RulesDir: t.TempDir(), Central: func() *Central { return &ct }}
		sb, ok := m.softBlock(CRSConfig{Enabled: true, Version: "4.30.0"}, 5)
		if !ok {
			t.Fatalf("%s: soft block off", c.name)
		}
		var line string
		for _, l := range strings.Split(sb.post, "\n") {
			if strings.Contains(l, "id:7700905,") {
				line = l
			}
		}
		if !strings.Contains(line, c.want) {
			t.Errorf("%s: redirect %q, want %q", c.name, line, c.want)
		}
		hasCookie := strings.Contains(sb.setup, "id:7700075,") && strings.Contains(sb.setup, GateCookie+"=(?:"+tok+")")
		if hasCookie != (len(ct.Slots) > 0) {
			t.Errorf("%s: pass cookie rule %v:\n%s", c.name, hasCookie, sb.setup)
		}
		// Verified by the cookie before the rule that marks clean
		// visitors for the CAPTCHA.
		if hasCookie && strings.Index(sb.setup, "id:7700075,") > strings.Index(sb.setup, "id:7700034,") {
			t.Errorf("%s: cookie rule after the soft-block flag", c.name)
		}
	}
}

// business900, 2026-11-25: 0.24.89's pass-cookie rule took id 7700048,
// which IDWPUser+2 (WordPress logged-in cookie) already had. LiteSpeed
// took both; Apache refused the whole configuration ("Found another rule
// with the same id"), so cPanel's rebuildhttpdconf failed. Every rule id
// in what the agent writes is unique.
func TestRuleIDsUnique(t *testing.T) {
	m := learnManager(t)
	tok := strings.Repeat("ab", 16)
	ct := &Central{URL: "https://captcha.example.org/v", ServerID: "15d69a72-653a-47b6-90f6-fde737bce061",
		SitePage: true, Slots: [][]string{{tok}}, Suspects: []string{"192.0.2.1"}, Sites: []string{"example.com"},
		SiteLoginURLs: []string{"/wp-login.php"}, Hosting: true, HostingNets: []string{"198.51.100.0/24"}}
	m.Central = func() *Central { return ct }
	m.RulesDir = t.TempDir()
	m.TrustedIPs = func() []string { return []string{"66.249.64.0/19"} }
	m.TrustedCountryIPs = func() []string { return []string{"39.32.0.0/11"} }
	c := m.Settings.Get().WAF
	all := Render(c, Options{Dir: m.RulesDir, Central: ct, Trusted: true})
	sb, ok := m.softBlock(CRSConfig{Enabled: true, Version: "4.30.0"}, 5)
	if !ok {
		t.Fatal("soft block off")
	}
	all += sb.setup + sb.post
	seen := map[string]int{}
	for _, m := range regexp.MustCompile(`\bid:(\d+)`).FindAllStringSubmatch(all, -1) {
		seen[m[1]]++
	}
	if len(seen) < 50 {
		t.Fatalf("only %d ids rendered", len(seen))
	}
	for id, n := range seen {
		if n > 1 {
			t.Errorf("rule id %s used %d times", id, n)
		}
	}
}

// business800, 2026-12-03: the login counting rules ("pass,log") put every
// login attempt in ModSecurity's audit log, whose entries hold the request
// body: XML-RPC and wp-login.php passwords in plain text. They log to the
// error log only (noauditlog), which is where the agent counts them.
func TestLoginRulesKeepPasswordsOutOfAuditLog(t *testing.T) {
	m := learnManager(t)
	c := m.Settings.Get().WAF
	ct := &Central{URL: "https://captcha.example.org/v", ServerID: "15d69a72-653a-47b6-90f6-fde737bce061", SitePage: true,
		Slots: [][]string{{strings.Repeat("ab", 16)}}, Suspects: []string{"192.0.2.1"}}
	out := Render(c, Options{Dir: "/r", Central: ct})
	n := 0
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, "xPGuard - Login attempt") || strings.Contains(l, "xPGuard - Failed login") || strings.Contains(l, "CAPTCHA pass cookie used") {
			n++
			if !strings.Contains(l, ",noauditlog,") {
				t.Errorf("rule writes its request (and password) to the audit log: %s", l)
			}
		}
	}
	if n < 4 {
		t.Fatalf("only %d login rules rendered", n)
	}
}
