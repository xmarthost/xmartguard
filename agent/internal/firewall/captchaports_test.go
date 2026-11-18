package firewall

import (
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// business500, 2026-11-18: a customer's address (89.211.224.34) was on the
// IPDB; https://server:2083 only timed out and he never had the CAPTCHA to
// let himself in. cPanel, WHM and webmail ports go to the check like the
// websites' 80 and 443, plain ports to its HTTP port, TLS ones to HTTPS.
func TestPanelPortsGoToCaptcha(t *testing.T) {
	rs := Ruleset{
		TempBan: map[string]time.Duration{"198.51.100.9": time.Hour}, TempAllow: map[string]time.Duration{},
		CaptchaPass: map[string]time.Duration{}, IPDB: []string{"89.211.224.0/24", "2001:db8::/48"},
		Captcha: &CaptchaRedirect{HTTPPort: 7780, HTTPSPort: 7743, TempBan: true, IPDB: true},
	}
	script := rs.Render()
	for _, want := range []string{
		"tcp dport { 80, 2082, 2086, 2095 } ip saddr @ipdb4 redirect to :7780",
		"tcp dport { 443, 2083, 2087, 2096 } ip saddr @ipdb4 redirect to :7743",
		"tcp dport { 443, 2083, 2087, 2096 } ip6 saddr @ipdb6 redirect to :7743",
		"tcp dport { 443, 2083, 2087, 2096 } ip saddr @tempban4 redirect to :7743",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("nft: missing %q", want)
		}
	}
	if nft := FindNFT(); nft.Bin != "" && os.Geteuid() == 0 {
		cmd := exec.Command(nft.Bin, "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("nft rejected ruleset: %v\n%s", err, out)
		}
	}
	for _, v6 := range []bool{false, true} {
		sfx := map[bool]string{false: "4", true: "6"}[v6]
		nat := renderNAT(rs, v6)
		for _, want := range []string{
			"-p tcp -m multiport --dports 80,2082,2086,2095 -m set --match-set xg_ipdb" + sfx + " src -j REDIRECT --to-ports 7780",
			"-p tcp -m multiport --dports 443,2083,2087,2096 -m set --match-set xg_ipdb" + sfx + " src -j REDIRECT --to-ports 7743",
		} {
			if !strings.Contains(nat, want) {
				t.Errorf("iptables %s: missing %q\n%s", sfx, want, nat)
			}
		}
	}
	// iptables' multiport takes at most 15 ports.
	if len(captchaWebPorts()) > 15 {
		t.Fatal("too many ports for multiport")
	}
}
