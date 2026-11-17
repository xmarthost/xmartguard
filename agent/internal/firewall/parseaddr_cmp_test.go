package firewall

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// ParseAddr reads addresses with netip (no allocation) and keeps the
// canonical text net.ParseIP gave, which the stored rules and lists use.
func TestParseAddrSameAsBefore(t *testing.T) {
	old := func(s string) (string, bool) {
		if ip := net.ParseIP(strings.TrimSpace(s)); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				return v4.String(), true
			}
			return ip.String(), true
		}
		return "", false
	}
	for _, s := range []string{"1.2.3.4", " 10.0.0.1 ", "::1", "2001:db8::1", "2001:0db8:0000::0001", "::ffff:1.2.3.4", "fe80::1%eth0", "1.2.3", "01.2.3.4", "::", "0.0.0.0", "2001:db8:0:0:1:0:0:1"} {
		want, ok := old(s)
		got, err := ParseAddr(s)
		if ok && (err != nil || got != want) {
			t.Errorf("%q: got %q %v want %q", s, got, err, want)
		}
		if !ok && err == nil {
			t.Errorf("%q: accepted as %q", s, got)
		}
	}
}

// Fleet, 2026-11-15: the CAPTCHA's suspects list checked every IPDB entry
// against every protected address, parsing both again each time: up to 1.6
// cores on s1 and s5. The matcher reads the protected addresses once and
// gives the same answers as Contains both ways.
func TestProtectedMatcherSameAnswersAndFast(t *testing.T) {
	prot := []string{"203.0.113.7", "198.51.100.0/24", "2001:db8::5", "::ffff:192.0.2.9", "10.0.0.0/8"}
	m := &Manager{Protected: func() []string { return prot }}
	match := m.ProtectedMatcher()
	slow := func(addr string) bool {
		for _, p := range prot {
			if Contains(addr, p) || Contains(p, addr) {
				return true
			}
		}
		return false
	}
	for _, a := range []string{"203.0.113.7", "203.0.113.8", "203.0.113.0/24", "198.51.100.9", "198.51.0.0/16", "198.51.101.1",
		"2001:db8::5", "2001:db8::/32", "2001:db9::1", "192.0.2.9", "192.0.2.0/24", "10.1.2.3", "11.0.0.1", "garbage", ""} {
		want := slow(a)
		if a == "198.51.0.0/16" {
			// A network holding a protected network: Contains missed it
			// (it reads only an address as its second argument); the IPDB
			// list already left such entries out (Overlaps).
			want = true
		}
		if got := match(a); got != want {
			t.Errorf("%q: matcher %v, Contains %v", a, got, want)
		}
	}
	if (&Manager{}).ProtectedMatcher()("1.2.3.4") {
		t.Fatal("no protected addresses")
	}
	// 300,000 entries against the protected list: well under a second.
	start := time.Now()
	for i := 0; i < 300000; i++ {
		match(fmt.Sprintf("%d.%d.%d.%d", 11+i>>16&0x3f, i>>8&255, i&255, 1))
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("300,000 checks took %s", d)
	}
}
