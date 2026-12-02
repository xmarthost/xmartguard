// Package firewall manages xPGuard's own nftables table ("inet
// xpguard"). It never edits other tables, so it coexists with firewalld,
// CSF and cPanel's rules: our drops always apply, our accepts only exempt
// traffic from xPGuard's own blocks.
package firewall

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Table is the nftables table name owned by the agent.
const Table = "xpguard"

// legacyTable is the table of versions before the xPGuard name; it is
// deleted in the same transaction that loads the current one.
const legacyTable = "xmartguard"

var dropLegacy = fmt.Sprintf("add table inet %s\ndelete table inet %s\n", legacyTable, legacyTable)

// Ruleset is the desired state rendered into nft syntax.
type Ruleset struct {
	// IPs/CIDRs (both families). Allow (the whitelist, this server and
	// the portal) passes every rule; Ignore (ignore entries, trusted
	// services, whitelisted countries) is exempt from xPGuard's blocks
	// (IPDB, blacklist, bans, countries, DoS) but not from the port filter.
	Allow, Deny, Ignore []string
	// AllowRules are whitelist entries limited to a protocol, ports or
	// one direction (rendered one rule each).
	AllowRules         []Rule
	TempAllow, TempBan map[string]time.Duration
	// CaptchaPass: addresses whose visitor solved the CAPTCHA, let past the
	// IPDB block (drop and redirect) only (KindCaptchaPass).
	CaptchaPass                map[string]time.Duration
	CountryBlock, CountryAllow []string // IPs/CIDRs (both families)
	DoS                        bool
	DoSPerMinute               int
	DoSBanSeconds              int
	// ReflectGuard keeps reflected UDP (answers of DNS, NTP and similar
	// services to queries sent in this server's name) out of the kernel's
	// connection table: a reflection flood filled it (262,144 entries) and
	// every new packet, HTTP too, was dropped (server1.superfastcloudhosting,
	// 2026-11-10). Such packets are not tracked; the ones answering this
	// server's own lookups still reach it (the port filter lets untracked
	// packets from these source ports in, to the local port range only,
	// where the server's own queries leave from: a spoofed packet cannot
	// reach a service port this way). Off with CSF, which owns the rules
	// then.
	ReflectGuard bool
	// LocalPorts is the kernel's local port range ("32768-60999"), read
	// from /proc by Build; empty means the Linux default.
	LocalPorts string
	// IPDB is the shared blocklist from the portal (both families).
	IPDB []string
	// NoSetCounters disables per-element counters (old nftables versions).
	NoSetCounters bool
	// LogDrops writes rate-limited kernel log samples of dropped packets;
	// LogIPDB does the same for IPDB drops (the "IPDB log switch").
	LogDrops bool
	LogIPDB  bool
	// Ports restricts traffic to the listed ports when set.
	Ports *PortFilter
	// Captcha sends web traffic of banned addresses to the CAPTCHA page
	// instead of dropping it, when set.
	Captcha *CaptchaRedirect
}

// PortFilter lists the ports (e.g. "22", "20-21") open in each direction.
// Established connections and loopback traffic are always allowed.
type PortFilter struct {
	TCPIn, UDPIn, TCPOut, UDPOut []string
}

// CaptchaRedirect sends HTTP/HTTPS from banned addresses to the agent's
// CAPTCHA server, so a person behind a banned IP can unblock themselves.
type CaptchaRedirect struct {
	HTTPPort, HTTPSPort int  // local ports of the CAPTCHA server
	TempBan             bool // temporary bans (brute force, DoS, WAF)
	IPDB                bool // IPDB-listed addresses
}

// Kernel log prefixes of dropped-packet samples (read back from /dev/kmsg).
const (
	LogPrefixIPDB    = "XG-IPDB "
	LogPrefixDeny    = "XG-DENY "
	LogPrefixTempBan = "XG-TBAN "
	LogPrefixCountry = "XG-CTRY "
	// LogPrefixIPDBCaptcha samples IPDB web connections sent to the CAPTCHA.
	LogPrefixIPDBCaptcha = "XG-ICAP "
	// LogRate is the maximum number of samples per second per rule.
	LogRate = 10
)

func split(list []string) (v4, v6 []string) {
	for _, c := range list {
		if strings.Contains(c, ":") {
			v6 = append(v6, c)
		} else {
			v4 = append(v4, c)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return
}

func splitTimed(m map[string]time.Duration) (v4, v6 []string) {
	for ip, d := range m {
		secs := int(d.Seconds())
		if secs < 1 {
			continue
		}
		el := fmt.Sprintf("%s timeout %ds", ip, secs)
		if strings.Contains(ip, ":") {
			v6 = append(v6, el)
		} else {
			v4 = append(v4, el)
		}
	}
	sort.Strings(v4)
	sort.Strings(v6)
	return
}

func set(b *strings.Builder, name, typ, flags string, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n", name, typ)
	if flags != "" {
		fmt.Fprintf(b, "\t\tflags %s\n", flags)
		if strings.Contains(flags, "interval") {
			b.WriteString("\t\tauto-merge\n")
		}
	}
	if len(elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("\t}\n")
}

// counterSet declares an interval set whose elements count matched packets.
func counterSet(b *strings.Builder, name, typ string, counters bool, elems []string) {
	fmt.Fprintf(b, "\tset %s {\n\t\ttype %s\n\t\tflags interval\n", name, typ)
	if counters {
		b.WriteString("\t\tcounter\n")
	}
	if len(elems) > 0 {
		fmt.Fprintf(b, "\t\telements = { %s }\n", strings.Join(elems, ", "))
	}
	b.WriteString("\t}\n")
}

// Render produces an atomic nft script that replaces our table.
func (r Ruleset) Render() string {
	var b strings.Builder
	// "add" then "delete" guarantees the delete succeeds; the whole file is one transaction.
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\ntable inet %s {\n", Table, Table, Table)
	a4, a6 := split(r.Allow)
	d4, d6 := split(r.Deny)
	i4, i6 := split(r.Ignore)
	ta4, ta6 := splitTimed(r.TempAllow)
	tb4, tb6 := splitTimed(r.TempBan)
	cp4, cp6 := splitTimed(r.CaptchaPass)
	cb4, cb6 := split(r.CountryBlock)
	ca4, ca6 := split(r.CountryAllow)
	// Ignored countries can overlap user entries; interval sets reject overlaps.
	set(&b, "allow4", "ipv4_addr", "interval", Collapse(a4))
	set(&b, "allow6", "ipv6_addr", "interval", Collapse(a6))
	set(&b, "exempt4", "ipv4_addr", "interval", Collapse(i4))
	set(&b, "exempt6", "ipv6_addr", "interval", Collapse(i6))
	set(&b, "deny4", "ipv4_addr", "interval", d4)
	set(&b, "deny6", "ipv6_addr", "interval", d6)
	set(&b, "tempallow4", "ipv4_addr", "timeout", ta4)
	set(&b, "tempallow6", "ipv6_addr", "timeout", ta6)
	set(&b, "tempban4", "ipv4_addr", "timeout", tb4)
	set(&b, "tempban6", "ipv6_addr", "timeout", tb6)
	set(&b, "cpass4", "ipv4_addr", "timeout", cp4)
	set(&b, "cpass6", "ipv6_addr", "timeout", cp6)
	set(&b, "country_allow4", "ipv4_addr", "interval", ca4)
	set(&b, "country_block4", "ipv4_addr", "interval", cb4)
	set(&b, "country_allow6", "ipv6_addr", "interval", ca6)
	set(&b, "country_block6", "ipv6_addr", "interval", cb6)
	p4, p6 := split(Collapse(r.IPDB))
	counterSet(&b, "ipdb4", "ipv4_addr", !r.NoSetCounters, p4)
	counterSet(&b, "ipdb6", "ipv6_addr", !r.NoSetCounters, p6)
	if r.Captcha != nil {
		b.WriteString("\tset captcha4 {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n")
		b.WriteString("\tset captcha6 {\n\t\ttype ipv6_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n")
	}
	if r.DoS {
		b.WriteString("\tset dos4 {\n\t\ttype ipv4_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n")
		b.WriteString("\tset dos6 {\n\t\ttype ipv6_addr\n\t\tflags dynamic,timeout\n\t\ttimeout 1m\n\t}\n")
	}
	// Each drop kind has its own chain, so the set is matched once per
	// packet (per-element counters stay exact) and the jump rule counts it.
	chains := []struct {
		name, prefix string
		log          bool
	}{
		{"drop_ipdb", LogPrefixIPDB, r.LogIPDB}, {"drop_deny", LogPrefixDeny, r.LogDrops},
		{"drop_tempban", LogPrefixTempBan, r.LogDrops}, {"drop_country", LogPrefixCountry, r.LogDrops},
	}
	for _, c := range chains {
		fmt.Fprintf(&b, "\tchain %s {\n", c.name)
		if c.log {
			fmt.Fprintf(&b, "\t\tlimit rate %d/second burst %d packets log prefix \"%s\" level debug\n", LogRate, LogRate*2, c.prefix)
		}
		b.WriteString("\t\tdrop\n\t}\n")
	}
	// Exempt addresses skip the blocks but still meet the port filter.
	b.WriteString("\tchain exempt {\n")
	if pf := r.Ports; pf != nil {
		b.WriteString("\t\tct state established,related accept\n")
		if r.ReflectGuard {
			lo, hi := r.localPortRange()
			fmt.Fprintf(&b, "\t\tct state untracked udp sport { %s } udp dport %d-%d accept\n", reflectionPortList(", "), lo, hi)
		}
		nftPorts(&b, "tcp", pf.TCPIn)
		nftPorts(&b, "udp", pf.UDPIn)
		b.WriteString("\t\tmeta l4proto { tcp, udp } counter drop comment \"xg-port\"\n")
	}
	b.WriteString("\t\taccept\n\t}\n")
	if cp := r.Captcha; cp != nil && cp.IPDB {
		b.WriteString("\tchain captcha_ipdb {\n")
		if r.LogIPDB {
			fmt.Fprintf(&b, "\t\tlimit rate %d/second burst %d packets log prefix \"%s\" level debug\n", LogRate, LogRate*2, LogPrefixIPDBCaptcha)
		}
		b.WriteString("\t\taccept\n\t}\n")
	}
	if cp := r.Captcha; cp != nil {
		b.WriteString("\tchain captcha {\n\t\ttype nat hook prerouting priority dstnat - 5; policy accept;\n")
		// Allowed addresses (e.g. after solving the CAPTCHA) reach the site.
		b.WriteString("\t\tip saddr @allow4 return\n\t\tip6 saddr @allow6 return\n")
		b.WriteString("\t\tip saddr @tempallow4 return\n\t\tip6 saddr @tempallow6 return\n")
		// A ban before the exempt addresses (see the input chain).
		if cp.TempBan {
			for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
				fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr @tempban%s redirect to :%d\n", nftPortSet(CaptchaHTTPPorts), fam[0], fam[1], cp.HTTPPort)
				fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr @tempban%s redirect to :%d\n", nftPortSet(CaptchaHTTPSPorts), fam[0], fam[1], cp.HTTPSPort)
			}
		}
		b.WriteString("\t\tip saddr @exempt4 return\n\t\tip6 saddr @exempt6 return\n")
		for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
			var sets []string
			if cp.IPDB {
				sets = append(sets, "ipdb"+fam[1])
			}
			// The port first: a set lookup counts on the IPDB set's elements,
			// so other traffic must not reach it here.
			for _, st := range sets {
				// A solved CAPTCHA lets the address past the IPDB only: a
				// ban still sends it to the check (tempban comes first).
				if strings.HasPrefix(st, "ipdb") {
					fmt.Fprintf(&b, "\t\t%s saddr @cpass%s return\n", fam[0], fam[1])
				}
				fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr @%s redirect to :%d\n", nftPortSet(CaptchaHTTPPorts), fam[0], st, cp.HTTPPort)
				fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr @%s redirect to :%d\n", nftPortSet(CaptchaHTTPSPorts), fam[0], st, cp.HTTPSPort)
			}
		}
		b.WriteString("\t}\n")
	}
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority filter - 5; policy accept;\n")
	b.WriteString("\t\tiifname \"lo\" accept\n")
	// Answers to connections the server opened itself (a site calling a
	// third-party API, DNS, updates) are never dropped: cloud addresses of
	// API providers land on the IPDB and ban lists, and a dropped answer
	// hangs the request until the site's workers run out.
	b.WriteString("\t\tct direction reply accept\n")
	b.WriteString("\t\tip saddr @allow4 accept\n\t\tip6 saddr @allow6 accept\n")
	b.WriteString("\t\tip saddr @tempallow4 accept\n\t\tip6 saddr @tempallow6 accept\n")
	// Whitelist entries limited to a protocol or ports.
	for _, ar := range r.AllowRules {
		if ar.Inbound() {
			for _, m := range nftAllowMatches(ar) {
				fmt.Fprintf(&b, "\t\t%s saddr %s%s accept\n", nftFam(ar.CIDR), ar.CIDR, m)
			}
		}
	}
	if cp := r.Captcha; cp != nil {
		// New connections to the CAPTCHA ports, per address (also those
		// redirected there): a person needs a few; a banned botnet
		// reconnected at once after every answer, and ~950 banned flood
		// addresses kept the agent's CAPTCHA server at 1.6 cores of TLS
		// handshakes (business100, 2026-12-03).
		for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
			fmt.Fprintf(&b, "\t\tct state new tcp dport { %d, %d } tcp flags & (fin|syn|rst|ack) == syn update @captcha%s { %s saddr limit rate over %d/minute burst %d packets } counter drop comment \"xg-captcha\"\n",
				cp.HTTPPort, cp.HTTPSPort, fam[1], fam[0], CaptchaConnPerMinute, CaptchaConnBurst)
		}
		// IPDB web visitors sent to the CAPTCHA are blocked from the site:
		// count and sample their new connections like IPDB drops. Redirected
		// and not temporarily banned means IPDB-listed; looking the address up
		// in the IPDB set again would count its entries twice.
		if cp.IPDB {
			if cp.TempBan {
				for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
					fmt.Fprintf(&b, "\t\tct state new ct status dnat tcp dport { %d, %d } %s saddr != @tempban%s counter jump captcha_ipdb comment \"xg-ipdb\"\n", cp.HTTPPort, cp.HTTPSPort, fam[0], fam[1])
				}
			} else {
				fmt.Fprintf(&b, "\t\tct state new ct status dnat tcp dport { %d, %d } counter jump captcha_ipdb comment \"xg-ipdb\"\n", cp.HTTPPort, cp.HTTPSPort)
			}
		}
		// The CAPTCHA server's own ports, also from banned addresses: the
		// check page sends its pass there directly (captcha.passURL).
		fmt.Fprintf(&b, "\t\ttcp dport { %d, %d } accept\n", cp.HTTPPort, cp.HTTPSPort)
	}
	jump := func(match, chain, comment string) {
		fmt.Fprintf(&b, "\t\t%s counter jump %s comment \"%s\"\n", match, chain, comment)
	}
	// A temporary ban comes before the exempt addresses: only automatic
	// bans and an administrator put an address there, and those skip
	// allowed addresses and trusted services; a flood from a whitelisted
	// country is banned (AutoBanFlood) and must hold.
	if cp := r.Captcha; cp != nil && cp.TempBan {
		for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
			fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr @tempban%s counter reject with tcp reset comment \"xg-tempban\"\n", nftPortSet(captchaWebPorts()), fam[0], fam[1])
		}
	}
	jump("ip saddr @tempban4", "drop_tempban", "xg-tempban")
	jump("ip6 saddr @tempban6", "drop_tempban", "xg-tempban")
	b.WriteString("\t\tip saddr @exempt4 jump exempt\n\t\tip6 saddr @exempt6 jump exempt\n")
	// Web connections opened before the address was listed or banned are
	// reset, not dropped: a dropped keep-alive connection hangs the
	// browser until it gives up (seen: 403s, then a page that would not
	// load, then the check). A reset makes it reconnect at once, and the
	// new connection is sent to the CAPTCHA. New connections never get
	// here: they were redirected to the CAPTCHA ports.
	if cp := r.Captcha; cp != nil {
		for _, fam := range [][2]string{{"ip", "4"}, {"ip6", "6"}} {
			if cp.IPDB {
				fmt.Fprintf(&b, "\t\ttcp dport %s %s saddr != @cpass%s %s saddr @ipdb%s counter reject with tcp reset comment \"xg-ipdb\"\n", nftPortSet(captchaWebPorts()), fam[0], fam[1], fam[0], fam[1])
			}
		}
	}
	// A solved CAPTCHA (cpass) lets the address past the IPDB only; that
	// test first, as an IPDB lookup counts on the matched element.
	jump("ip saddr != @cpass4 ip saddr @ipdb4", "drop_ipdb", "xg-ipdb")
	jump("ip6 saddr != @cpass6 ip6 saddr @ipdb6", "drop_ipdb", "xg-ipdb")
	jump("ip saddr @deny4", "drop_deny", "xg-deny")
	jump("ip6 saddr @deny6", "drop_deny", "xg-deny")
	if len(cb4) > 0 {
		if len(ca4) > 0 {
			b.WriteString("\t\tip saddr @country_allow4 accept\n")
		}
		jump("ip saddr @country_block4", "drop_country", "xg-country")
	}
	if len(cb6) > 0 {
		if len(ca6) > 0 {
			b.WriteString("\t\tip6 saddr @country_allow6 accept\n")
		}
		jump("ip6 saddr @country_block6", "drop_country", "xg-country")
	}
	if r.DoS {
		ban := r.DoSBanSeconds
		if ban <= 0 {
			ban = 600
		}
		// Connection attempts only (SYN without ACK): the kernel also calls
		// "new" an unsolicited SYN-ACK, which a reflection attack makes
		// thousands of servers send here, and they were all banned (2.17
		// million DoS bans on one server; the ban set filled up and every
		// firewall apply failed, 2026-11-10).
		fmt.Fprintf(&b, "\t\tct state new tcp flags & (fin|syn|rst|ack) == syn update @dos4 { ip saddr limit rate over %d/minute burst %d packets } add @tempban4 { ip saddr timeout %ds } counter drop comment \"xg-dos\"\n", r.DoSPerMinute, r.DoSPerMinute/2+1, ban)
		fmt.Fprintf(&b, "\t\tct state new tcp flags & (fin|syn|rst|ack) == syn update @dos6 { ip6 saddr limit rate over %d/minute burst %d packets } add @tempban6 { ip6 saddr timeout %ds } counter drop comment \"xg-dos\"\n", r.DoSPerMinute, r.DoSPerMinute/2+1, ban)
	}
	if pf := r.Ports; pf != nil {
		b.WriteString("\t\tct state established,related accept\n")
		if r.ReflectGuard {
			lo, hi := r.localPortRange()
			fmt.Fprintf(&b, "\t\tct state untracked udp sport { %s } udp dport %d-%d accept\n", reflectionPortList(", "), lo, hi)
		}
		nftPorts(&b, "tcp", pf.TCPIn)
		nftPorts(&b, "udp", pf.UDPIn)
		b.WriteString("\t\tmeta l4proto { tcp, udp } counter drop comment \"xg-port\"\n")
	}
	b.WriteString("\t}\n")
	if r.ReflectGuard {
		// Before connection tracking (priority raw).
		lo, hi := r.localPortRange()
		fmt.Fprintf(&b, "\tchain reflect {\n\t\ttype filter hook prerouting priority raw; policy accept;\n\t\tiifname != \"lo\" udp sport { %s } udp dport %d-%d notrack\n\t}\n", reflectionPortList(", "), lo, hi)
	}
	if pf := r.Ports; pf != nil {
		b.WriteString("\tchain output {\n\t\ttype filter hook output priority filter - 5; policy accept;\n")
		b.WriteString("\t\toifname \"lo\" accept\n\t\tct state established,related accept\n")
		// Whitelisted addresses may be reached on any port; advanced
		// entries on their protocol and ports.
		for _, c := range r.Allow {
			fmt.Fprintf(&b, "\t\t%s daddr %s accept\n", nftFam(c), c)
		}
		for _, ar := range r.AllowRules {
			if ar.Dir != DirIn {
				for _, m := range nftAllowMatches(ar) {
					fmt.Fprintf(&b, "\t\t%s daddr %s%s accept\n", nftFam(ar.CIDR), ar.CIDR, m)
				}
			}
		}
		nftPorts(&b, "tcp", pf.TCPOut)
		nftPorts(&b, "udp", pf.UDPOut)
		b.WriteString("\t\tmeta l4proto { tcp, udp } counter drop comment \"xg-port-out\"\n\t}\n")
	}
	b.WriteString("}\n")
	return b.String()
}

// ReflectionPorts are the UDP source ports of services abused for
// reflection and amplification (DNS, NTP, chargen, SNMP, CLDAP, SSDP,
// Apple Remote Desktop, RDP, WS-Discovery, mDNS, Ubiquiti discovery,
// memcached, DVR).
var ReflectionPorts = []int{19, 53, 123, 161, 389, 1900, 3283, 3389, 3702, 5353, 10001, 11211, 37810}

// localPortRange returns the local (ephemeral) port range as two numbers.
func (r Ruleset) localPortRange() (int, int) {
	var lo, hi int
	if n, _ := fmt.Sscanf(strings.ReplaceAll(r.LocalPorts, "-", " "), "%d %d", &lo, &hi); n == 2 && lo >= 1024 && hi >= lo && hi <= 65535 {
		return lo, hi
	}
	return 32768, 60999
}

// ReadLocalPorts reads the kernel's local port range ("" when unknown).
func ReadLocalPorts() string {
	b, err := os.ReadFile("/proc/sys/net/ipv4/ip_local_port_range")
	if err != nil {
		return ""
	}
	f := strings.Fields(string(b))
	if len(f) != 2 {
		return ""
	}
	return f[0] + "-" + f[1]
}

func reflectionPortList(sep string) string {
	s := make([]string, len(ReflectionPorts))
	for i, p := range ReflectionPorts {
		s[i] = strconv.Itoa(p)
	}
	return strings.Join(s, sep)
}

func nftFam(cidr string) string {
	if strings.Contains(cidr, ":") {
		return "ip6"
	}
	return "ip"
}

// nftAllowMatches are the protocol/port matches of an advanced allow rule.
func nftAllowMatches(r Rule) []string {
	ports, _ := ParsePorts(r.Ports)
	switch {
	case r.Proto == "" && len(ports) == 0:
		return []string{""}
	case len(ports) == 0:
		return []string{" meta l4proto " + r.Proto}
	case r.Proto == "":
		return []string{" meta l4proto { tcp, udp } th dport { " + strings.Join(ports, ", ") + " }"}
	}
	return []string{" " + r.Proto + " dport { " + strings.Join(ports, ", ") + " }"}
}

func nftPorts(b *strings.Builder, proto string, ports []string) {
	if len(ports) > 0 {
		fmt.Fprintf(b, "\t\t%s dport { %s } accept\n", proto, strings.Join(ports, ", "))
	}
}

// NFT runs the nft binary.
type NFT struct{ Bin string }

// FindNFT locates nft; empty Bin means unavailable.
func FindNFT() NFT {
	for _, p := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"} {
		if _, err := exec.LookPath(p); err == nil {
			return NFT{Bin: p}
		}
	}
	return NFT{}
}

func (n NFT) run(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	if n.Bin == "" {
		return nil, fmt.Errorf("nftables (nft) is not installed")
	}
	cmd := exec.CommandContext(ctx, n.Bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return out, fmt.Errorf("nft %s: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// Apply validates then loads the ruleset atomically.
func (n NFT) Apply(r Ruleset) error {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	script := dropLegacy + r.Render()
	if _, err := n.run(ctx, script, "-c", "-f", "-"); err != nil {
		// Old nftables cannot count per set element, and some kernels lack
		// the log expression: fall back step by step.
		ok := false
		for _, fix := range []func(){
			func() { r.NoSetCounters = true },
			func() { r.Captcha = nil }, // inet nat needs Linux 5.2+
			func() { r.LogDrops, r.LogIPDB = false, false },
		} {
			fix()
			script = dropLegacy + r.Render()
			if _, err2 := n.run(ctx, script, "-c", "-f", "-"); err2 == nil {
				ok = true
				break
			}
		}
		if !ok {
			return err
		}
	}
	_, err := n.run(ctx, script, "-f", "-")
	return err
}

// Remove deletes our table (used when the firewall is disabled).
func (n NFT) Remove() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := n.run(ctx, dropLegacy+fmt.Sprintf("add table inet %s\ndelete table inet %s\n", Table, Table), "-f", "-")
	return err
}

// AddElement inserts into a set without rebuilding the table.
func (n NFT) AddElement(setName, elem string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := n.run(ctx, "", "add", "element", "inet", Table, setName, "{ "+elem+" }")
	return err
}

// SetElements lists the addresses currently in a set (timeouts stripped).
func (n NFT) SetElements(setName string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := n.run(ctx, "", "-j", "list", "set", "inet", Table, setName)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return nil, err
	}
	var res []string
	for _, item := range doc.Nftables {
		raw, ok := item["set"]
		if !ok {
			continue
		}
		var s struct {
			Elem []json.RawMessage `json:"elem"`
		}
		_ = json.Unmarshal(raw, &s)
		for _, e := range s.Elem {
			var plain string
			if json.Unmarshal(e, &plain) == nil {
				res = append(res, plain)
				continue
			}
			var wrapped struct {
				Elem struct {
					Val json.RawMessage `json:"val"`
				} `json:"elem"`
			}
			if json.Unmarshal(e, &wrapped) == nil && json.Unmarshal(wrapped.Elem.Val, &plain) == nil {
				res = append(res, plain)
			}
		}
	}
	return res, nil
}

// IPDBCounters returns packets matched per IPDB set element.
func (n NFT) IPDBCounters() map[string]uint64 {
	out := map[string]uint64{}
	for _, name := range []string{"ipdb4", "ipdb6"} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		raw, err := n.run(ctx, "", "-j", "list", "set", "inet", Table, name)
		cancel()
		if err == nil {
			parseNFTSetCounters(raw, out)
		}
	}
	return out
}

func parseNFTSetCounters(raw []byte, out map[string]uint64) {
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return
	}
	for _, item := range doc.Nftables {
		rs, ok := item["set"]
		if !ok {
			continue
		}
		var s struct {
			Elem []json.RawMessage `json:"elem"`
		}
		_ = json.Unmarshal(rs, &s)
		for _, e := range s.Elem {
			var w struct {
				Elem struct {
					Val     json.RawMessage `json:"val"`
					Counter struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if json.Unmarshal(e, &w) != nil || w.Elem.Counter.Packets == 0 {
				continue
			}
			if key := nftValue(w.Elem.Val); key != "" {
				out[key] = w.Elem.Counter.Packets
			}
		}
	}
}

// nftValue renders an element value ("1.2.3.4", prefix or range) as text.
func nftValue(v json.RawMessage) string {
	var plain string
	if json.Unmarshal(v, &plain) == nil {
		return plain
	}
	var p struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Range []string `json:"range"`
	}
	if json.Unmarshal(v, &p) != nil {
		return ""
	}
	if p.Prefix != nil {
		return fmt.Sprintf("%s/%d", p.Prefix.Addr, p.Prefix.Len)
	}
	if len(p.Range) == 2 {
		return p.Range[0] + "-" + p.Range[1]
	}
	return ""
}

// Counters returns packets dropped per rule comment (xg-deny, xg-tempban, ...).
func (n NFT) Counters() map[string]uint64 {
	out := map[string]uint64{}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	for _, chain := range []string{"input", "exempt"} {
		raw, err := n.run(ctx, "", "-j", "list", "chain", "inet", Table, chain)
		if err == nil {
			var d struct {
				Nftables []map[string]json.RawMessage `json:"nftables"`
			}
			if json.Unmarshal(raw, &d) == nil {
				doc.Nftables = append(doc.Nftables, d.Nftables...)
			}
		}
	}
	for _, item := range doc.Nftables {
		r, ok := item["rule"]
		if !ok {
			continue
		}
		var rule struct {
			Comment string                       `json:"comment"`
			Expr    []map[string]json.RawMessage `json:"expr"`
		}
		if json.Unmarshal(r, &rule) != nil || rule.Comment == "" {
			continue
		}
		for _, e := range rule.Expr {
			if c, ok := e["counter"]; ok {
				var cnt struct {
					Packets uint64 `json:"packets"`
				}
				_ = json.Unmarshal(c, &cnt)
				out[rule.Comment] += cnt.Packets
			}
		}
	}
	return out
}

// ParseAddr validates an IP or CIDR and returns its canonical form.
func ParseAddr(s string) (string, error) {
	s = strings.TrimSpace(s)
	// netip parses without allocating (the portal's IPDB list of 100,000s
	// of entries goes through here on every update).
	if strings.IndexByte(s, '/') < 0 {
		if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			return a.Unmap().String(), nil
		}
	}
	p, err := ParseCIDR(s)
	if err != nil {
		return "", err
	}
	if TooLarge(p) {
		return "", fmt.Errorf("CIDR %s is too large", s)
	}
	if p.IsSingleIP() {
		return p.Addr().String(), nil
	}
	return p.String(), nil
}

// ParseCIDR parses a network in canonical (masked) form. An IPv4-mapped
// IPv6 range ("::ffff:a.b.c.d/n") is its IPv4 range (n-96 bits): read as
// IPv6 its size was checked against the IPv6 limit while its text became
// IPv4, so "::ffff:0:0/96" turned into 0.0.0.0/0.
func ParseCIDR(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid IP address or CIDR: %q", s)
	}
	if a := p.Addr(); a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("CIDR %s is too large", s)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// TooLarge reports networks wider than /8 (IPv4) or /16 (IPv6).
func TooLarge(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 8
	}
	return p.Bits() < 16
}

// Contains reports whether ip falls inside addr (IP or CIDR).
func Contains(addr, ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	if _, n, err := net.ParseCIDR(addr); err == nil {
		return n.Contains(p)
	}
	a := net.ParseIP(addr)
	return a != nil && a.Equal(p)
}
