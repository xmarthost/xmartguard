package waf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// 2026-11-24: the portal moved the fleet to OWASP CRS 4.31, whose rule
// 911100 compares "|GET|" with tx.allowed_methods; xPGuard still wrote the
// 4.30 form "GET HEAD …", so every request (GET of a stylesheet too) was
// refused, and visitors were banned right after solving the CAPTCHA. The
// list must hold every allowed method for both forms of the rule.
func TestAllowedMethodsBothCRSForms(t *testing.T) {
	// ModSecurity matches @within as a substring; LiteSpeed's engine as a
	// whole space-separated word. Both must accept every allowed method.
	within := func(v, list string) bool {
		word := false
		for _, w := range strings.Fields(list) {
			word = word || w == v
		}
		return strings.Contains(list, v) && word
	}
	for _, m := range []string{"GET", "HEAD", "POST", "OPTIONS", "PUT", "PATCH", "DELETE"} {
		if !within(m, AllowedMethods) { // CRS 4.30 and older: REQUEST_METHOD "!@within %{tx.allowed_methods}"
			t.Errorf("%s refused by the CRS 4.30 rule", m)
		}
		if !within("|"+m+"|", AllowedMethods) { // CRS 4.31: tx.request_method=|%{tx.0}|
			t.Errorf("%s refused by the CRS 4.31 rule", m)
		}
	}
	for _, m := range []string{"TRACE", "CONNECT", "PROPFIND", "TRACK"} {
		if strings.Contains(AllowedMethods, m) {
			t.Errorf("%s allowed", m)
		}
	}
	// The release itself, when a checkout is at hand: its default list is
	// in the "|METHOD|" form our list follows.
	if src := os.Getenv("XG_CRS_DIR"); src != "" {
		b, err := os.ReadFile(filepath.Join(src, "rules", "REQUEST-901-INITIALIZATION.conf"))
		if err == nil {
			m := regexp.MustCompile(`setvar:'tx\.allowed_methods=([^']*)'`).FindSubmatch(b)
			if m != nil && strings.Contains(string(m[1]), "|GET|") && !strings.Contains(AllowedMethods, "|GET|") {
				t.Fatalf("CRS default %q, ours %q", m[1], AllowedMethods)
			}
		}
	}
}

// What the broken method list taught must go, and the method policy is not
// learnt per page any more.
func TestMethodPolicyNotLearned(t *testing.T) {
	if learnable(911100) || !learnable(920420) || !learnable(942100) {
		t.Fatal("learnable")
	}
	m := learnManager(t)
	list := []AutoExclusion{
		{Key: "911100|a.example|/wp-content/x.js", Learned: 1795515828},
		{Key: "911100|b.example|/robots.txt", Learned: 1795515828, Accepted: true},
		{Key: "920420|c.example|/hit", Learned: 1795515828},
	}
	list[0].Rule, list[0].Domain, list[0].Path, list[0].State, list[0].IPs = 911100, "a.example", "/wp-content/x.js", "active", 9
	list[1].Rule, list[1].Domain, list[1].Path, list[1].State, list[1].IPs = 911100, "b.example", "/robots.txt", "active", 9
	list[2].Rule, list[2].Domain, list[2].Path, list[2].State, list[2].IPs = 920420, "c.example", "/hit", "suggested", 9
	m.saveAuto(list)
	if _, err := m.Learn(1795600000); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range m.AutoExclusions() {
		got[e.Key] = true
	}
	if got["911100|a.example|/wp-content/x.js"] || !got["911100|b.example|/robots.txt"] {
		t.Fatalf("learned list %v", got)
	}
}
