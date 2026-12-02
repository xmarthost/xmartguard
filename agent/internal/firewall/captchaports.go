package firewall

import (
	"strconv"
	"strings"
)

// Ports whose new connections from IPDB-listed (or banned) addresses go to
// the CAPTCHA, as the websites' 80 and 443 do. cPanel, WHM and webmail
// (2082/2083, 2086/2087, 2095/2096) are opened in a browser too: a
// customer whose address was on the IPDB only saw "took too long to
// respond" on :2083 and never had the check to let himself in
// (business500, 89.211.224.34, 2026-11-18). The plain ports go to the
// CAPTCHA's HTTP port, the TLS ones to its HTTPS port.
var (
	CaptchaHTTPPorts  = []int{80, 2082, 2086, 2095}
	CaptchaHTTPSPorts = []int{443, 2083, 2087, 2096}
)

// captchaWebPorts are all ports sent to the CAPTCHA.
func captchaWebPorts() []int {
	return append(append([]int(nil), CaptchaHTTPPorts...), CaptchaHTTPSPorts...)
}

// nftPortSet is an nftables set of ports: "{ 80, 2082 }".
func nftPortSet(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return "{ " + strings.Join(s, ", ") + " }"
}

// iptPorts is an iptables multiport list: "80,2082" (at most 15 ports).
func iptPorts(ports []int) string {
	s := make([]string, len(ports))
	for i, p := range ports {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, ",")
}

// CaptchaConnPerMinute and CaptchaConnBurst: new connections an address
// may open to the CAPTCHA ports (also redirected ones). The CAPTCHA server
// closes its connection after every answer, so a person solving the check
// opens a handful; the rest is a bot reconnecting.
const (
	CaptchaConnPerMinute = 12
	CaptchaConnBurst     = 15
)
