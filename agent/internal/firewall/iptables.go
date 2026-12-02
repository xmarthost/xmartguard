package firewall

import (
	"bufio"
	"context"
	"fmt"
	"os/exec"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Backend is a packet-filtering provider.
type Backend interface {
	Name() string
	Available() error
	Apply(Ruleset) error
	Remove() error
	AddTempBan(ip string, seconds int) error
	// PassTemp lets ip past the IPDB block for seconds and lifts its
	// temporary ban, without rebuilding the ruleset (a solved CAPTCHA).
	PassTemp(ip string, seconds int) error
	// EndPass ends that (the address is banned again).
	EndPass(ip string) error
	TempBanned() ([]string, error)
	Counters() map[string]uint64
	// IPDBCounters returns packets dropped per IPDB list entry.
	IPDBCounters() map[string]uint64
	// Healthy reports whether our rules are still loaded (CSF/firewalld
	// restarts can flush them).
	Healthy() bool
}

// Provider names.
const (
	ProviderIPTables = "iptables"
	ProviderNFTables = "nftables"
)

// ---------------------------------------------------------------- nftables adapter

func (n NFT) Name() string { return ProviderNFTables }

func (n NFT) Available() error {
	if n.Bin == "" {
		return fmt.Errorf("nftables (nft) is not installed")
	}
	return nil
}

func (n NFT) AddTempBan(ip string, seconds int) error {
	set := "tempban4"
	if strings.Contains(ip, ":") {
		set = "tempban6"
	}
	return n.AddElement(set, fmt.Sprintf("%s timeout %ds", ip, seconds))
}

func (n NFT) PassTemp(ip string, seconds int) error {
	fam := "4"
	if strings.Contains(ip, ":") {
		fam = "6"
	}
	if err := n.AddElement("cpass"+fam, fmt.Sprintf("%s timeout %ds", ip, seconds)); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	// Not banned: nothing to delete (nft reports that as an error).
	if els, err := n.SetElements("tempban" + fam); err == nil && slices.Contains(els, ip) {
		_, err = n.run(ctx, "", "delete", "element", "inet", Table, "tempban"+fam, "{ "+ip+" }")
		return err
	}
	return nil
}

func (n NFT) EndPass(ip string) error {
	fam := "4"
	if strings.Contains(ip, ":") {
		fam = "6"
	}
	els, err := n.SetElements("cpass" + fam)
	if err != nil || !slices.Contains(els, ip) {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err = n.run(ctx, "", "delete", "element", "inet", Table, "cpass"+fam, "{ "+ip+" }")
	return err
}

func (n NFT) TempBanned() ([]string, error) {
	a, err := n.SetElements("tempban4")
	if err != nil {
		return nil, err
	}
	b, _ := n.SetElements("tempban6")
	return append(a, b...), nil
}

func (n NFT) Healthy() bool {
	if n.Bin == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := n.run(ctx, "", "list", "chain", "inet", Table, "input")
	return err == nil
}

// ---------------------------------------------------------------- iptables + ipset

// Chain names and ipset names used by the iptables provider.
const (
	ChainMain = "XPGUARD"
	ChainDoS  = "XPGUARD_DOS"
)

type ipset struct {
	name, typ, family string
	timeout, counters bool
}

func ipsets() []ipset {
	return []ipset{
		{"xg_allow4", "hash:net", "inet", false, false}, {"xg_allow6", "hash:net", "inet6", false, false},
		{"xg_exempt4", "hash:net", "inet", false, false}, {"xg_exempt6", "hash:net", "inet6", false, false},
		{"xg_deny4", "hash:net", "inet", false, false}, {"xg_deny6", "hash:net", "inet6", false, false},
		{"xg_tallow4", "hash:ip", "inet", true, false}, {"xg_tallow6", "hash:ip", "inet6", true, false},
		{"xg_tban4", "hash:ip", "inet", true, false}, {"xg_tban6", "hash:ip", "inet6", true, false},
		{"xg_cpass4", "hash:ip", "inet", true, false}, {"xg_cpass6", "hash:ip", "inet6", true, false},
		{"xg_cblock4", "hash:net", "inet", false, false}, {"xg_callow4", "hash:net", "inet", false, false},
		{"xg_cblock6", "hash:net", "inet6", false, false}, {"xg_callow6", "hash:net", "inet6", false, false},
		{"xg_ipdb4", "hash:net", "inet", false, true}, {"xg_ipdb6", "hash:net", "inet6", false, true},
	}
}

// IPTables drives iptables/ip6tables with ipset. It owns only the
// XPGUARD chains (jumped to from the top of INPUT) and the xg_* sets.
type IPTables struct {
	IPT, IP6T, Restore, Restore6, IPSet string
}

// FindIPTables locates the binaries.
func FindIPTables() IPTables {
	look := func(names ...string) string {
		for _, n := range names {
			if p, err := exec.LookPath(n); err == nil {
				return p
			}
		}
		return ""
	}
	return IPTables{
		IPT: look("iptables"), IP6T: look("ip6tables"),
		Restore: look("iptables-restore"), Restore6: look("ip6tables-restore"),
		IPSet: look("ipset"),
	}
}

func (t IPTables) Name() string { return ProviderIPTables }

func (t IPTables) Available() error {
	switch {
	case t.IPT == "" || t.Restore == "":
		return fmt.Errorf("iptables is not installed")
	case t.IPSet == "":
		return fmt.Errorf("ipset is not installed (dnf install ipset)")
	}
	return nil
}

func run(ctx context.Context, stdin, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", bin, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func ctx60() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 60*time.Second)
}

// ipsetMu serialises this agent's ipset commands: the kernel refuses to
// swap or destroy a set while it is being listed ("Device or resource
// busy"), and the IPDB counters list the large IPDB sets every minute.
var ipsetMu sync.Mutex

// runIPSet runs an ipset command under ipsetMu.
func runIPSet(ctx context.Context, stdin, bin string, args ...string) ([]byte, error) {
	ipsetMu.Lock()
	defer ipsetMu.Unlock()
	return run(ctx, stdin, bin, args...)
}

// ipsetBusyWait is how long a busy set is waited for between tries (tests set 0).
var ipsetBusyWait = time.Second

// restoreIPSet loads the sets, trying again while a set is busy (another
// program, such as a monitoring tool or CSF, is listing it). The script can
// be run again safely: it starts each temporary set from empty.
func restoreIPSet(ctx context.Context, bin, script string) error {
	var err error
	for try := 1; try <= 5; try++ {
		if _, err = runIPSet(ctx, script, bin, "restore"); err == nil || !strings.Contains(err.Error(), "resource busy") {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(time.Duration(try) * ipsetBusyWait):
		}
	}
	return err
}

// renderIPSet builds an `ipset restore` script that swaps fresh contents in.
// ipsetMaxElem is the size of each address set.
const ipsetMaxElem = 1048576

func renderIPSet(r Ruleset) string {
	a4, a6 := split(r.Allow)
	i4, i6 := split(r.Ignore)
	d4, d6 := split(r.Deny)
	cb4, cb6 := split(r.CountryBlock)
	ca4, ca6 := split(r.CountryAllow)
	p4, p6 := split(r.IPDB)
	timed := func(m map[string]time.Duration, v6 bool) []string {
		var out []string
		for ip, d := range m {
			if strings.Contains(ip, ":") != v6 || d < time.Second {
				continue
			}
			out = append(out, fmt.Sprintf("%s timeout %d", ip, int(d.Seconds())))
		}
		sort.Strings(out)
		return out
	}
	content := map[string][]string{
		"xg_allow4": a4, "xg_allow6": a6, "xg_exempt4": i4, "xg_exempt6": i6, "xg_deny4": d4, "xg_deny6": d6,
		"xg_tallow4": timed(r.TempAllow, false), "xg_tallow6": timed(r.TempAllow, true),
		"xg_tban4": timed(r.TempBan, false), "xg_tban6": timed(r.TempBan, true),
		"xg_cpass4": timed(r.CaptchaPass, false), "xg_cpass6": timed(r.CaptchaPass, true),
		"xg_cblock4": cb4, "xg_callow4": ca4, "xg_cblock6": cb6, "xg_callow6": ca6, "xg_ipdb4": p4, "xg_ipdb6": p6,
	}
	var b strings.Builder
	for _, s := range ipsets() {
		opts := fmt.Sprintf("%s family %s maxelem %d", s.typ, s.family, ipsetMaxElem)
		if s.timeout {
			opts += " timeout 0"
		}
		if s.counters {
			opts += " counters"
		}
		fmt.Fprintf(&b, "create %s %s -exist\n", s.name, opts)
		tmp := s.name + "_n"
		fmt.Fprintf(&b, "create %s %s -exist\nflush %s\n", tmp, opts, tmp)
		for _, e := range content[s.name] {
			fmt.Fprintf(&b, "add %s %s -exist\n", tmp, e)
		}
		fmt.Fprintf(&b, "swap %s %s\ndestroy %s\n", tmp, s.name, tmp)
	}
	return b.String()
}

// Drop sub-chains, one per kind: the main chain matches a set once and
// jumps (its rule counter counts the packet); the sub-chain logs a
// rate-limited sample and drops.
const (
	ChainIPDB    = "XPGUARD_IPDB"
	ChainDeny    = "XPGUARD_DENY"
	ChainTempBan = "XPGUARD_TBAN"
	ChainCountry = "XPGUARD_CTRY"
	ChainIPDBCap = "XPGUARD_ICAP"   // IPDB web visitors sent to the CAPTCHA: sample and accept
	ChainExempt  = "XPGUARD_EXEMPT" // exempt addresses: the port filter only
	ChainOut     = "XPGUARD_OUT"
	ChainCaptcha = "XPGUARD_CAPTCHA" // nat table
	ChainRaw     = "XPGUARD_RAW"     // raw table: reflected UDP not tracked (Ruleset.ReflectGuard)
)

func allChains() []string {
	return []string{ChainMain, ChainDoS, ChainIPDB, ChainIPDBCap, ChainDeny, ChainTempBan, ChainCountry, ChainExempt, ChainOut}
}

// Chains of versions before the xPGuard name (XMARTGUARD*): removed once
// the current chains are in place.
func legacyChains() []string {
	out := []string{}
	for _, c := range allChains() {
		out = append(out, "XMARTGUARD"+strings.TrimPrefix(c, "XPGUARD"))
	}
	return out
}

// removeChains unhooks and deletes chains (filter table) and the CAPTCHA
// redirect chain (nat table).
func removeChains(ctx context.Context, ipt string, chains []string, nat string) {
	main, out := chains[0], chains[len(chains)-1]
	ensureJump(ctx, ipt, "INPUT", main, false)
	ensureJump(ctx, ipt, "OUTPUT", out, false)
	ensureJumpArgs(ctx, []string{ipt, "-t", "nat"}, "PREROUTING", nat, false)
	_, _ = run(ctx, "", ipt, "-w", "-t", "nat", "-F", nat)
	_, _ = run(ctx, "", ipt, "-w", "-t", "nat", "-X", nat)
	for _, c := range chains {
		_, _ = run(ctx, "", ipt, "-w", "-F", c)
	}
	for _, c := range chains {
		_, _ = run(ctx, "", ipt, "-w", "-X", c)
	}
}

// multiport splits a port list into chunks iptables accepts (15 ports per
// rule, a range counting as two) in iptables syntax ("20:22").
func multiport(ports []string) []string {
	var out []string
	var cur []string
	n := 0
	for _, p := range ports {
		w := 1
		if strings.Contains(p, "-") {
			w = 2
		}
		if n+w > 15 {
			out = append(out, strings.Join(cur, ","))
			cur, n = nil, 0
		}
		cur = append(cur, strings.ReplaceAll(p, "-", ":"))
		n += w
	}
	if len(cur) > 0 {
		out = append(out, strings.Join(cur, ","))
	}
	return out
}

// renderRules builds an iptables-restore --noflush script for one family.
func renderRules(r Ruleset, v6 bool) string {
	sfx := "4"
	if v6 {
		sfx = "6"
	}
	var b strings.Builder
	b.WriteString("*filter\n")
	for _, c := range allChains() {
		fmt.Fprintf(&b, ":%s - [0:0]\n", c)
	}
	add := func(rule string) { fmt.Fprintf(&b, "-A %s %s\n", ChainMain, rule) }
	sub := func(chain, prefix string, log bool) {
		if log {
			fmt.Fprintf(&b, "-A %s -m limit --limit %d/sec --limit-burst %d -j LOG --log-prefix \"%s\" --log-level 7\n", chain, LogRate, LogRate*2, prefix)
		}
		fmt.Fprintf(&b, "-A %s -j DROP\n", chain)
	}
	sub(ChainIPDB, LogPrefixIPDB, r.LogIPDB)
	sub(ChainDeny, LogPrefixDeny, r.LogDrops)
	sub(ChainTempBan, LogPrefixTempBan, r.LogDrops)
	sub(ChainCountry, LogPrefixCountry, r.LogDrops)
	jump := func(match, comment, chain string) {
		add(fmt.Sprintf(`%s -m comment --comment "%s" -j %s`, match, comment, chain))
	}
	add("-i lo -j RETURN")
	// Answers to connections the server opened (third-party APIs) pass.
	add("-m conntrack --ctdir REPLY -j RETURN")
	add("-m set --match-set xg_allow" + sfx + " src -j RETURN")
	add("-m set --match-set xg_tallow" + sfx + " src -j RETURN")
	// Whitelist entries limited to a protocol or ports.
	for _, ar := range r.AllowRules {
		if ar.Inbound() && strings.Contains(ar.CIDR, ":") == v6 {
			for _, m := range iptAllowMatches(ar, "--dports") {
				add("-s " + ar.CIDR + m + " -j RETURN")
			}
		}
	}
	// Exempt addresses skip the blocks below but still meet the port
	// filter (in their own chain; what passes it returns).
	if pf := r.Ports; pf != nil {
		ex := func(rule string) { fmt.Fprintf(&b, "-A %s %s\n", ChainExempt, rule) }
		ex("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
		if r.ReflectGuard {
			ex(untrackedReturn(r))
		}
		for _, c := range multiport(pf.TCPIn) {
			ex("-p tcp -m multiport --dports " + c + " -j RETURN")
		}
		for _, c := range multiport(pf.UDPIn) {
			ex("-p udp -m multiport --dports " + c + " -j RETURN")
		}
		ex(`-p tcp -m comment --comment "xg-port" -j DROP`)
		ex(`-p udp -m comment --comment "xg-port" -j DROP`)
	}
	if r.LogIPDB {
		fmt.Fprintf(&b, "-A %s -m limit --limit %d/sec --limit-burst %d -j LOG --log-prefix \"%s\" --log-level 7\n", ChainIPDBCap, LogRate, LogRate*2, LogPrefixIPDBCaptcha)
	}
	fmt.Fprintf(&b, "-A %s -j ACCEPT\n", ChainIPDBCap)
	if cp := r.Captcha; cp != nil {
		// New connections to the CAPTCHA ports per address (see the
		// nftables rules): a banned botnet reconnecting at once kept the
		// CAPTCHA server busy with TLS handshakes.
		jump(fmt.Sprintf("-p tcp -m multiport --dports %d,%d --syn -m conntrack --ctstate NEW -m hashlimit --hashlimit-above %d/minute --hashlimit-burst %d --hashlimit-mode srcip --hashlimit-name xgcap%s",
			cp.HTTPPort, cp.HTTPSPort, CaptchaConnPerMinute, CaptchaConnBurst, sfx), "xg-captcha", "DROP")
		// IPDB web visitors sent to the CAPTCHA are blocked from the site:
		// count and sample their new connections like IPDB drops. Redirected
		// and not temporarily banned means IPDB-listed; matching the IPDB set
		// again would count its entries twice.
		if cp.IPDB && len(r.IPDB) > 0 {
			notBanned := ""
			if cp.TempBan {
				notBanned = " -m set ! --match-set xg_tban" + sfx + " src"
			}
			jump(fmt.Sprintf("-p tcp -m multiport --dports %d,%d -m conntrack --ctstate NEW -m conntrack --ctstate DNAT%s", cp.HTTPPort, cp.HTTPSPort, notBanned), "xg-ipdb", ChainIPDBCap)
		}
		// The CAPTCHA server's own ports, also from banned addresses: the
		// check page sends its pass there directly (captcha.passURL), not
		// over the browser's older connection to the website.
		add(fmt.Sprintf("-p tcp -m multiport --dports %d,%d -j ACCEPT", cp.HTTPPort, cp.HTTPSPort))
	}
	// Web connections opened before the address was listed or banned are
	// reset, not dropped, so the browser reconnects at once and is sent to
	// the CAPTCHA (see the nftables rules). A temporary ban comes before
	// the exempt addresses (see the nftables rules: AutoBanFlood).
	if cp := r.Captcha; cp != nil && cp.TempBan {
		jump("-p tcp -m multiport --dports "+iptPorts(captchaWebPorts())+" -m set --match-set xg_tban"+sfx+" src", "xg-tempban", "REJECT --reject-with tcp-reset")
	}
	jump("-m set --match-set xg_tban"+sfx+" src", "xg-tempban", ChainTempBan)
	add("-m set --match-set xg_exempt" + sfx + " src -j " + ChainExempt)
	add("-m set --match-set xg_exempt" + sfx + " src -j RETURN")
	if cp := r.Captcha; cp != nil {
		if cp.IPDB && len(r.IPDB) > 0 {
			jump("-p tcp -m multiport --dports "+iptPorts(captchaWebPorts())+" -m set ! --match-set xg_cpass"+sfx+" src -m set --match-set xg_ipdb"+sfx+" src", "xg-ipdb", "REJECT --reject-with tcp-reset")
		}
	}
	if len(r.IPDB) > 0 {
		// A solved CAPTCHA (xg_cpass) lets the address past the IPDB only;
		// that test first, as the IPDB set counts its matched entries.
		jump("-m set ! --match-set xg_cpass"+sfx+" src -m set --match-set xg_ipdb"+sfx+" src", "xg-ipdb", ChainIPDB)
	}
	jump("-m set --match-set xg_deny"+sfx+" src", "xg-deny", ChainDeny)
	// Country lists hold both families (the portal's GeoIP lists have
	// IPv6 networks; ipdeny's are IPv4 only).
	family := func(list []string) bool {
		for _, c := range list {
			if strings.Contains(c, ":") == v6 {
				return true
			}
		}
		return false
	}
	if family(r.CountryBlock) {
		if family(r.CountryAllow) {
			add("-m set --match-set xg_callow" + sfx + " src -j RETURN")
		}
		jump("-m set --match-set xg_cblock"+sfx+" src", "xg-country", ChainCountry)
	}
	if r.DoS {
		ban := r.DoSBanSeconds
		if ban <= 0 {
			ban = 600
		}
		// Connection attempts only (SYN without ACK, see the nftables rule):
		// reflected SYN-ACKs were banned by the million.
		add(fmt.Sprintf("-p tcp --syn -m conntrack --ctstate NEW -m hashlimit --hashlimit-above %d/minute --hashlimit-burst %d --hashlimit-mode srcip --hashlimit-name xgdos%s -j %s",
			r.DoSPerMinute, r.DoSPerMinute/2+1, sfx, ChainDoS))
		fmt.Fprintf(&b, "-A %s -j SET --add-set xg_tban%s src --exist --timeout %d\n", ChainDoS, sfx, ban)
		fmt.Fprintf(&b, "-A %s -m comment --comment \"xg-dos\" -j DROP\n", ChainDoS)
	}
	if pf := r.Ports; pf != nil {
		add("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
		if r.ReflectGuard {
			// Reflected UDP is not tracked (renderRaw); answers to this
			// server's own lookups (DNS, NTP) still come in.
			add(untrackedReturn(r))
		}
		for _, c := range multiport(pf.TCPIn) {
			add("-p tcp -m multiport --dports " + c + " -j RETURN")
		}
		for _, c := range multiport(pf.UDPIn) {
			add("-p udp -m multiport --dports " + c + " -j RETURN")
		}
		add(`-p tcp -m comment --comment "xg-port" -j DROP`)
		add(`-p udp -m comment --comment "xg-port" -j DROP`)
		out := func(rule string) { fmt.Fprintf(&b, "-A %s %s\n", ChainOut, rule) }
		out("-o lo -j RETURN")
		out("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
		// Whitelisted addresses may be reached on any port; advanced
		// entries on their protocol and ports.
		for _, c := range r.Allow {
			if strings.Contains(c, ":") == v6 {
				out("-d " + c + " -j RETURN")
			}
		}
		for _, ar := range r.AllowRules {
			if ar.Dir != DirIn && strings.Contains(ar.CIDR, ":") == v6 {
				for _, m := range iptAllowMatches(ar, "--dports") {
					out("-d " + ar.CIDR + m + " -j RETURN")
				}
			}
		}
		for _, c := range multiport(pf.TCPOut) {
			out("-p tcp -m multiport --dports " + c + " -j RETURN")
		}
		for _, c := range multiport(pf.UDPOut) {
			out("-p udp -m multiport --dports " + c + " -j RETURN")
		}
		out(`-p tcp -m comment --comment "xg-port-out" -j DROP`)
		out(`-p udp -m comment --comment "xg-port-out" -j DROP`)
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// iptAllowMatches are the protocol/port matches of an advanced allow
// rule ("" for any traffic), one per protocol and port chunk.
func iptAllowMatches(r Rule, flag string) []string {
	protos := []string{r.Proto}
	if r.Proto == "" {
		if r.Ports == "" {
			return []string{""}
		}
		protos = []string{"tcp", "udp"}
	}
	ports, _ := ParsePorts(r.Ports)
	var out []string
	for _, p := range protos {
		if len(ports) == 0 {
			out = append(out, " -p "+p)
			continue
		}
		for _, c := range multiport(ports) {
			out = append(out, " -p "+p+" -m multiport "+flag+" "+c)
		}
	}
	return out
}

// untrackedReturn lets in the untracked answers to this server's own
// lookups (renderRaw), to the local port range only.
func untrackedReturn(r Ruleset) string {
	lo, hi := r.localPortRange()
	return fmt.Sprintf("-p udp --dport %d:%d -m conntrack --ctstate UNTRACKED -m multiport --sports %s -j RETURN", lo, hi, reflectionPortList(","))
}

// renderRaw builds the raw-table script: reflected UDP skips connection
// tracking (Ruleset.ReflectGuard), so a reflection flood cannot fill the
// kernel's connection table.
func renderRaw(r Ruleset) string {
	var b strings.Builder
	fmt.Fprintf(&b, "*raw\n:%s - [0:0]\n", ChainRaw)
	if r.ReflectGuard {
		lo, hi := r.localPortRange()
		fmt.Fprintf(&b, "-A %s ! -i lo -p udp --dport %d:%d -m multiport --sports %s -j CT --notrack\n", ChainRaw, lo, hi, reflectionPortList(","))
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

// renderNAT builds the nat-table script for the CAPTCHA redirect.
func renderNAT(r Ruleset, v6 bool) string {
	sfx := "4"
	if v6 {
		sfx = "6"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "*nat\n:%s - [0:0]\n", ChainCaptcha)
	if cp := r.Captcha; cp != nil {
		var sets []string
		if cp.TempBan {
			sets = append(sets, "xg_tban"+sfx)
		}
		if cp.IPDB && len(r.IPDB) > 0 {
			sets = append(sets, "xg_ipdb"+sfx)
		}
		for _, st := range sets {
			// Allowed addresses never reach the CAPTCHA; exempt ones only
			// with a ban (see the filter rules).
			fmt.Fprintf(&b, "-A %s -m set --match-set xg_allow%s src -j RETURN\n", ChainCaptcha, sfx)
			fmt.Fprintf(&b, "-A %s -m set --match-set xg_tallow%s src -j RETURN\n", ChainCaptcha, sfx)
			if !strings.HasPrefix(st, "xg_tban") {
				fmt.Fprintf(&b, "-A %s -m set --match-set xg_exempt%s src -j RETURN\n", ChainCaptcha, sfx)
			}
			// A solved CAPTCHA lets the address past the IPDB only: a ban
			// still sends it to the check (the ban set comes first).
			if strings.HasPrefix(st, "xg_ipdb") {
				fmt.Fprintf(&b, "-A %s -m set --match-set xg_cpass%s src -j RETURN\n", ChainCaptcha, sfx)
			}
			fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports %s -m set --match-set %s src -j REDIRECT --to-ports %d\n", ChainCaptcha, iptPorts(CaptchaHTTPPorts), st, cp.HTTPPort)
			fmt.Fprintf(&b, "-A %s -p tcp -m multiport --dports %s -m set --match-set %s src -j REDIRECT --to-ports %d\n", ChainCaptcha, iptPorts(CaptchaHTTPSPorts), st, cp.HTTPSPort)
		}
	}
	b.WriteString("COMMIT\n")
	return b.String()
}

func (t IPTables) families() []struct {
	ipt, restore string
	v6           bool
} {
	out := []struct {
		ipt, restore string
		v6           bool
	}{{t.IPT, t.Restore, false}}
	if t.IP6T != "" && t.Restore6 != "" {
		out = append(out, struct {
			ipt, restore string
			v6           bool
		}{t.IP6T, t.Restore6, true})
	}
	return out
}

func (t IPTables) Apply(r Ruleset) error {
	if err := t.Available(); err != nil {
		return err
	}
	ctx, cancel := ctx60()
	defer cancel()
	if err := restoreIPSet(ctx, t.IPSet, renderIPSet(r)); err != nil {
		return err
	}
	for _, f := range t.families() {
		if err := restoreRules(ctx, f.restore, renderRules(r, f.v6)); err != nil {
			// Another program held the xtables lock: report it, keeping LOG.
			if (!r.LogDrops && !r.LogIPDB) || xtablesLocked(err) {
				return err
			}
			// The LOG target is unavailable (some containers): load without it.
			r.LogDrops, r.LogIPDB = false, false
			if err2 := restoreRules(ctx, f.restore, renderRules(r, f.v6)); err2 != nil {
				return err
			}
		}
		ensureJump(ctx, f.ipt, "INPUT", ChainMain, true)
		ensureJump(ctx, f.ipt, "OUTPUT", ChainOut, r.Ports != nil)
		// CAPTCHA redirect (nat table). Failure only disables the redirect:
		// banned addresses are then dropped like before.
		if err := restoreRules(ctx, f.restore, renderNAT(r, f.v6)); err == nil {
			natIPT := []string{f.ipt, "-t", "nat"}
			ensureJumpArgs(ctx, natIPT, "PREROUTING", ChainCaptcha, r.Captcha != nil)
		}
		// Reflected UDP untracked (raw table). Failure leaves it tracked,
		// as before.
		if err := restoreRules(ctx, f.restore, renderRaw(r)); err == nil {
			ensureJumpArgs(ctx, []string{f.ipt, "-t", "raw"}, "PREROUTING", ChainRaw, r.ReflectGuard)
		}
		dropLegacyChains(ctx, f.ipt)
	}
	return nil
}

// restoreRules loads a script with `iptables-restore --noflush`, waiting
// for the xtables lock (-w) so it does not fail while CSF or another
// restore holds it. iptables before 1.6.2 (CentOS 7) has no -w for
// restore: it is loaded again without it.
func restoreRules(ctx context.Context, bin, script string) error {
	if _, err := run(ctx, script, bin, "--noflush", "-w"); err == nil {
		return nil
	}
	_, err := run(ctx, script, bin, "--noflush")
	return err
}

// xtablesLocked reports a failure because another program held the
// xtables lock.
func xtablesLocked(err error) bool {
	s := err.Error()
	return strings.Contains(s, "xtables lock") || strings.Contains(s, "Another app is currently holding")
}

// dropLegacyChains removes the chains of versions before the xPGuard name,
// when present.
func dropLegacyChains(ctx context.Context, ipt string) {
	old := legacyChains()
	if _, err := run(ctx, "", ipt, "-w", "-n", "-L", old[0]); err != nil {
		return
	}
	removeChains(ctx, ipt, old, "XMARTGUARD_CAPTCHA")
}

// ensureJump makes sure chain `from` jumps to `to` exactly when want is set.
func ensureJump(ctx context.Context, ipt, from, to string, want bool) {
	ensureJumpArgs(ctx, []string{ipt}, from, to, want)
}

func ensureJumpArgs(ctx context.Context, base []string, from, to string, want bool) {
	cmd := func(args ...string) error {
		_, err := run(ctx, "", base[0], append(append(append([]string{}, base[1:]...), "-w"), args...)...)
		return err
	}
	if want {
		if cmd("-C", from, "-j", to) != nil {
			_ = cmd("-I", from, "1", "-j", to)
		}
		return
	}
	for i := 0; i < 10 && cmd("-D", from, "-j", to) == nil; i++ {
	}
}

func (t IPTables) Remove() error {
	if t.IPT == "" {
		return nil
	}
	ctx, cancel := ctx60()
	defer cancel()
	for _, f := range t.families() {
		removeChains(ctx, f.ipt, allChains(), ChainCaptcha)
		dropLegacyChains(ctx, f.ipt)
		ensureJumpArgs(ctx, []string{f.ipt, "-t", "raw"}, "PREROUTING", ChainRaw, false)
		_, _ = run(ctx, "", f.ipt, "-w", "-t", "raw", "-F", ChainRaw)
		_, _ = run(ctx, "", f.ipt, "-w", "-t", "raw", "-X", ChainRaw)
	}
	if t.IPSet != "" {
		for _, s := range ipsets() {
			_, _ = runIPSet(ctx, "", t.IPSet, "destroy", s.name)
			_, _ = runIPSet(ctx, "", t.IPSet, "destroy", s.name+"_n")
		}
	}
	return nil
}

func (t IPTables) AddTempBan(ip string, seconds int) error {
	set := "xg_tban4"
	if strings.Contains(ip, ":") {
		set = "xg_tban6"
	}
	ctx, cancel := ctx60()
	defer cancel()
	_, err := runIPSet(ctx, "", t.IPSet, "add", set, ip, "timeout", strconv.Itoa(seconds), "-exist")
	return err
}

func (t IPTables) PassTemp(ip string, seconds int) error {
	fam := "4"
	if strings.Contains(ip, ":") {
		fam = "6"
	}
	ctx, cancel := ctx60()
	defer cancel()
	if _, err := runIPSet(ctx, "", t.IPSet, "add", "xg_cpass"+fam, ip, "timeout", strconv.Itoa(seconds), "-exist"); err != nil {
		return err
	}
	_, err := runIPSet(ctx, "", t.IPSet, "del", "xg_tban"+fam, ip, "-exist")
	return err
}

func (t IPTables) EndPass(ip string) error {
	fam := "4"
	if strings.Contains(ip, ":") {
		fam = "6"
	}
	ctx, cancel := ctx60()
	defer cancel()
	_, err := runIPSet(ctx, "", t.IPSet, "del", "xg_cpass"+fam, ip, "-exist")
	return err
}

func (t IPTables) setMembers(name string) ([]string, error) {
	ctx, cancel := ctx60()
	defer cancel()
	out, err := runIPSet(ctx, "", t.IPSet, "list", name)
	if err != nil {
		return nil, err
	}
	var res []string
	members := false
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "Members:" {
			members = true
			continue
		}
		if members && line != "" {
			res = append(res, strings.Clone(strings.Fields(line)[0]))
		}
	}
	return res, nil
}

// IPDBCounters parses `ipset list` member lines: "1.2.3.0/24 packets 5 bytes 300".
func (t IPTables) IPDBCounters() map[string]uint64 {
	out := map[string]uint64{}
	if t.IPSet == "" {
		return out
	}
	ctx, cancel := ctx60()
	defer cancel()
	for _, name := range []string{"xg_ipdb4", "xg_ipdb6"} {
		raw, err := runIPSet(ctx, "", t.IPSet, "list", name)
		if err != nil {
			continue
		}
		parseIPSetCounters(string(raw), out)
	}
	return out
}

func parseIPSetCounters(raw string, out map[string]uint64) {
	members := false
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "Members:" {
			members = true
			continue
		}
		f := strings.Fields(line)
		if !members || len(f) < 3 {
			continue
		}
		for i := 1; i+1 < len(f); i++ {
			if f[i] == "packets" {
				if n, err := strconv.ParseUint(f[i+1], 10, 64); err == nil && n > 0 {
					// A copy: the key would otherwise keep the whole
					// `ipset list` output (megabytes) alive for as long as
					// the entry is remembered (3 GB on a busy server).
					out[strings.Clone(f[0])] = n
				}
			}
		}
	}
}

func (t IPTables) TempBanned() ([]string, error) {
	a, err := t.setMembers("xg_tban4")
	if err != nil {
		return nil, err
	}
	b, _ := t.setMembers("xg_tban6")
	return append(a, b...), nil
}

func (t IPTables) Counters() map[string]uint64 {
	out := map[string]uint64{}
	ctx, cancel := ctx60()
	defer cancel()
	for _, f := range t.families() {
		for _, chain := range []string{ChainMain, ChainDoS, ChainExempt} {
			raw, err := run(ctx, "", f.ipt, "-w", "-L", chain, "-v", "-n", "-x")
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(raw), "\n") {
				i := strings.Index(line, "/* xg-")
				if i < 0 {
					continue
				}
				name := strings.TrimSuffix(strings.Fields(line[i+3:])[0], "*/")
				fields := strings.Fields(line)
				if len(fields) > 0 {
					n, _ := strconv.ParseUint(fields[0], 10, 64)
					out[strings.TrimSpace(name)] += n
				}
			}
		}
	}
	return out
}

func (t IPTables) Healthy() bool {
	if t.Available() != nil {
		return false
	}
	ctx, cancel := ctx60()
	defer cancel()
	if _, err := run(ctx, "", t.IPT, "-w", "-C", "INPUT", "-j", ChainMain); err != nil {
		return false
	}
	_, err := runIPSet(ctx, "", t.IPSet, "list", "-n", "xg_tban4")
	return err == nil
}
