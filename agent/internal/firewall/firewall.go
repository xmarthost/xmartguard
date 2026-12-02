package firewall

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/settings"
	"github.com/xmarthost/xmartguard/agent/internal/store"
)

// Kinds of stored rules.
const (
	KindAllow     = "allow"
	KindDeny      = "deny"
	KindTempBan   = "tempban"
	KindTempAllow = "tempallow"
	KindIgnore    = "ignore"
	// KindCaptchaPass: a visitor behind the address solved the CAPTCHA. It
	// only lets the address past the IPDB block (and its redirect to the
	// check) for a while: unlike a temporary allow it opens no closed port,
	// skips no DoS limit and protects from no new ban (shared servers: an
	// attacker can pay to have a CAPTCHA solved).
	KindCaptchaPass = "captchapass"
)

// MaxCaptchaPass is the longest a solved CAPTCHA lets an address past the
// IPDB block.
const MaxCaptchaPass = 24 * time.Hour

// afterCaptcha marks a ban of an address that held a CAPTCHA pass: it
// attacked after a solved check, so the check does not lift this ban.
const afterCaptcha = " (after a solved CAPTCHA)"

// Rule is one stored firewall entry.
type Rule struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	CIDR      string `json:"cidr"`
	Comment   string `json:"comment"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	// Advanced whitelist options ("" = any): tcp | udp, a port list
	// ("22,8080,1000-2000"), in | out.
	Proto string `json:"proto,omitempty"`
	Ports string `json:"ports,omitempty"`
	Dir   string `json:"dir,omitempty"`
}

// Advanced reports whether an allow rule is limited to a protocol, ports
// or one direction (it is then not part of the plain allow set).
func (r Rule) Advanced() bool { return r.Proto != "" || r.Ports != "" || r.Dir != "" }

// Scope describes an advanced rule's traffic ("TCP port 22,2087 IN").
func (r Rule) Scope() string {
	p := "any protocol"
	if r.Proto != "" {
		p = strings.ToUpper(r.Proto)
	}
	if r.Ports != "" {
		p += " port " + r.Ports
	}
	switch r.Dir {
	case DirIn:
		p += " IN"
	case DirOut:
		p += " OUT"
	default:
		p += " IN/OUT"
	}
	return p
}

// Inbound reports whether the rule applies to incoming traffic.
func (r Rule) Inbound() bool { return r.Dir != DirOut }

// Directions of an advanced allow rule ("" = in and out).
const (
	DirIn  = "in"
	DirOut = "out"
)

// AllowOpts are the advanced options of a whitelist entry.
type AllowOpts struct {
	Proto string `json:"proto"`
	Ports string `json:"ports"`
	Dir   string `json:"dir"`
}

// clean validates and normalizes the options.
func (o AllowOpts) clean() (AllowOpts, error) {
	o.Proto, o.Dir = strings.ToLower(strings.TrimSpace(o.Proto)), strings.ToLower(strings.TrimSpace(o.Dir))
	switch o.Proto {
	case "", "any":
		o.Proto = ""
	case "tcp", "udp":
	default:
		return o, fmt.Errorf("invalid protocol %q (tcp, udp or any)", o.Proto)
	}
	switch o.Dir {
	case "", "both", "inout":
		o.Dir = ""
	case DirIn, DirOut:
	default:
		return o, fmt.Errorf("invalid direction %q (in, out or both)", o.Dir)
	}
	ports, err := ParsePorts(o.Ports)
	if err != nil {
		return o, err
	}
	o.Ports = strings.Join(ports, ",")
	return o, nil
}

// ParsePorts checks a port list ("22, 80,1000-2000"); at most 30 entries.
func ParsePorts(s string) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		lo, hi, rng := strings.Cut(f, "-")
		if !rng {
			hi = lo
		}
		a, e1 := strconv.Atoi(lo)
		b, e2 := strconv.Atoi(hi)
		if e1 != nil || e2 != nil || a < 1 || b > 65535 || a > b {
			return nil, fmt.Errorf("invalid port %q (1-65535, or a range like 1000-2000)", f)
		}
		p := strconv.Itoa(a)
		if a != b {
			p += "-" + strconv.Itoa(b)
		}
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	if len(out) > 30 {
		return nil, errors.New("at most 30 ports per entry")
	}
	return out, nil
}

// Event is a block event shown in Firewall Logs.
type Event struct {
	ID        int64  `json:"id"`
	IP        string `json:"ip"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
	Status    string `json:"status"`
}

// Manager keeps the database and the kernel ruleset in sync.
type Manager struct {
	DB       *sql.DB
	Settings *settings.Store
	Log      *slog.Logger
	NFT      NFT
	IPT      IPTables
	Geo      *Geo
	IPDB     *IPDB
	// Protected returns IPs that must never be blocked (server + portal IPs).
	Protected func() []string
	// Trusted returns the addresses of trusted services (search engine
	// crawlers, uptime monitors, CDN, payment callbacks): never blocked.
	Trusted func() []string
	// TrustedMatch names the trusted service an address belongs to ("" = none).
	TrustedMatch func(ip string) string
	// FleetName names the xPGuard server of this account an address
	// belongs to ("" = none); those are never blocked.
	FleetName func(ip string) string
	// OnBan is called for automatic bans (notifications).
	OnBan func(Event)
	// OnAllowChange is called after the whitelist changed (the agent keeps
	// whitelisted addresses allowed in cPHulk, CSF and other firewalls).
	OnAllowChange func()
	// EssentialTCPOut are outgoing TCP ports the agent itself needs (the
	// portal); the port filter always allows them.
	EssentialTCPOut []int
	// Lookup resolves DDNS hostnames (overridable in tests).
	Lookup func(ctx context.Context, host string) ([]string, error)

	ddnsMu sync.Mutex
	ddns   map[string][]string // hostname -> resolved addresses

	// ipdbMu guards the IPDB list minus protected addresses, built once per
	// list version and protected set (see ipdbEntries).
	ipdbMu   sync.Mutex
	ipdbKey  string
	ipdbList []string
	// ipdbNets: the networks of ipdbList, parsed (for ipdbMatch).
	ipdbNets    []netip.Prefix
	ipdbNetText []string

	// applyMu serialises Apply (build and load): an older snapshot built
	// during a slow apply must never be loaded after a newer one.
	applyMu sync.Mutex

	mu        sync.Mutex
	lastError string
	stats     dropStats
	// lifted holds addresses unblocked in the last minutes, so the DoS
	// sync does not record the kernel's copy of a ban being removed.
	lifted map[string]time.Time
}

// Backend returns the provider selected in settings.
func (m *Manager) Backend() Backend {
	if m.Settings.Get().Firewall.Provider == ProviderNFTables {
		return m.NFT
	}
	return m.IPT
}

func (m *Manager) other() Backend {
	if m.Backend().Name() == ProviderNFTables {
		return m.IPT
	}
	return m.NFT
}

// Status describes the firewall for the portal.
type Status struct {
	Available bool              `json:"available"`
	Enabled   bool              `json:"enabled"`
	Provider  string            `json:"provider"`
	Providers map[string]string `json:"providers"` // name -> "" (ok) or why unavailable
	Healthy   bool              `json:"healthy"`
	Error     string            `json:"error"`
}

func (m *Manager) Status() Status {
	b := m.Backend()
	avail := map[string]string{}
	for _, x := range []Backend{m.IPT, m.NFT} {
		if err := x.Available(); err != nil {
			avail[x.Name()] = err.Error()
		} else {
			avail[x.Name()] = ""
		}
	}
	enabled := m.Settings.Get().Firewall.Enabled
	healthy := enabled && b.Available() == nil && b.Healthy()
	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{Available: b.Available() == nil, Enabled: enabled, Provider: b.Name(), Providers: avail, Healthy: healthy, Error: m.lastError}
}

func (m *Manager) rules(kind string) ([]Rule, error) {
	q := `SELECT id, kind, cidr, comment, created_at, expires_at, proto, ports, dir FROM fw_rules WHERE (expires_at = 0 OR expires_at > ?)`
	args := []any{store.Now()}
	if kind != "" {
		q += ` AND kind = ?`
		args = append(args, kind)
	}
	rows, err := m.DB.Query(q+` ORDER BY id DESC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Rule{}
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Kind, &r.CIDR, &r.Comment, &r.CreatedAt, &r.ExpiresAt, &r.Proto, &r.Ports, &r.Dir); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// List returns active rules of a kind ("" = all).
func (m *Manager) List(kind string) ([]Rule, error) { return m.rules(kind) }

// Build renders the desired ruleset from the database and settings.
func (m *Manager) Build() (Ruleset, error) {
	cfg := m.Settings.Get().Firewall
	all, err := m.rules("")
	if err != nil {
		return Ruleset{}, err
	}
	rs := Ruleset{TempAllow: map[string]time.Duration{}, TempBan: map[string]time.Duration{}, CaptchaPass: map[string]time.Duration{}, DoS: cfg.DoS, DoSPerMinute: cfg.DoSThreshold, DoSBanSeconds: cfg.BanMinutes * 60,
		LogDrops: cfg.LogBlocked}
	now := time.Now().Unix()
	for _, r := range all {
		switch r.Kind {
		case KindAllow:
			if r.Advanced() {
				rs.AllowRules = append(rs.AllowRules, r)
			} else {
				rs.Allow = append(rs.Allow, r.CIDR)
			}
		case KindIgnore:
			rs.Ignore = append(rs.Ignore, r.CIDR)
		case KindDeny:
			rs.Deny = append(rs.Deny, r.CIDR)
		case KindTempAllow:
			rs.TempAllow[r.CIDR] = time.Duration(r.ExpiresAt-now) * time.Second
		case KindTempBan:
			rs.TempBan[r.CIDR] = time.Duration(r.ExpiresAt-now) * time.Second
		case KindCaptchaPass:
			rs.CaptchaPass[r.CIDR] = time.Duration(r.ExpiresAt-now) * time.Second
		}
	}
	// Protected addresses (this server, the portal) pass every rule. The
	// rest below is only exempt from blocks: whitelisting a country or a
	// CDN does not open the ports the port filter closes.
	if m.Protected != nil {
		rs.Allow = append(rs.Allow, m.Protected()...)
	}
	if m.Trusted != nil {
		rs.Ignore = append(rs.Ignore, m.Trusted()...)
	}
	// With CSF active, what CSF allows or ignores is exempt here too, and
	// CSF keeps the port filter.
	csf := DetectCSF()
	if csf.Enabled {
		rs.Ignore = append(rs.Ignore, CSFExempt()...)
	}
	// Reflected UDP out of the connection table stays off: another
	// firewall on the server (firewalld, an INPUT chain that accepts only
	// established packets) drops the untracked answers to the server's own
	// DNS lookups, and the server resolved no names any more (cloud2,
	// 0.24.48: no mail, no hCaptcha, agent offline). It needs a way to let
	// them through every firewall before it can be on.
	rs.ReflectGuard = false
	rs.LocalPorts = ReadLocalPorts()
	// The kernel's ban set holds at most ipsetMaxElem addresses: more made
	// every firewall apply fail ("Hash is full") and no ban was set at all
	// (2026-11-10). The newest bans (the longest left) are kept.
	if dropped := capTempBans(rs.TempBan, maxTempBans); dropped > 0 {
		m.Log.Warn("too many temporary bans: the oldest are not loaded", "kept", maxTempBans, "left_out", dropped)
	}
	if m.Geo != nil {
		rs.CountryBlock = m.Geo.CIDRs(cfg.BlockedCountries)
		rs.CountryAllow = m.Geo.CIDRs(cfg.AllowedCountries)
		rs.Ignore = append(rs.Ignore, m.Geo.CIDRs(cfg.IgnoredCountries)...)
	}
	rs.Allow = append(rs.Allow, m.ddnsAddrs()...)
	all2 := m.Settings.Get()
	if m.IPDB != nil && all2.IPDB.Enabled {
		rs.IPDB = m.ipdbEntries()
		rs.LogIPDB = cfg.LogBlocked && all2.IPDB.Log
	}
	if cfg.PortFilter && !csf.Enabled {
		rs.Ports = m.portFilter(cfg)
	}
	// The login-page CAPTCHA is reached directly on the CAPTCHA ports.
	if gate := gatePorts(all2); rs.Ports != nil && len(gate) > 0 {
		for _, p := range gate {
			rs.Ports.TCPIn = append(rs.Ports.TCPIn, strconv.Itoa(p))
		}
	}
	if cfg.Captcha || (all2.IPDB.Enabled && all2.IPDB.Captcha) {
		rs.Captcha = &CaptchaRedirect{HTTPPort: all2.Captcha.HTTPPort, HTTPSPort: all2.Captcha.HTTPSPort,
			TempBan: cfg.Captcha, IPDB: all2.IPDB.Enabled && all2.IPDB.Captcha}
	}
	return rs, nil
}

// gatePorts are the CAPTCHA server ports visitors reach directly while the
// login-page CAPTCHA is on.
func gatePorts(st settings.Settings) []int {
	if !st.Captcha.LoginGate || !st.WAF.Enabled || len(st.WAF.LoginURLs) == 0 {
		return nil
	}
	return []int{st.Captcha.HTTPPort, st.Captcha.HTTPSPort}
}

// Apply rebuilds the kernel ruleset (or removes it when disabled).
func (m *Manager) Apply() error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	var err error
	// Only one provider may hold rules at a time.
	if o := m.other(); o.Available() == nil {
		_ = o.Remove()
	}
	b := m.Backend()
	if !m.Settings.Get().Firewall.Enabled {
		if b.Available() == nil {
			err = b.Remove()
		}
	} else {
		// Bans the kernel made itself (DoS) are kept in the database only
		// once a minute: record them first, or this rebuild drops them
		// (audit A4 F9).
		if m.Settings.Get().Firewall.DoS && b.Available() == nil && b.Healthy() {
			m.syncDoSBans()
		}
		var rs Ruleset
		rs, err = m.Build()
		if err == nil {
			err = b.Apply(rs)
		}
		if DetectCSF().Enabled {
			if herr := EnsureCSFHook(); herr != nil {
				m.Log.Warn("could not add the csfpost.sh hook", "err", herr)
			}
		}
	}
	if DetectCSF().Enabled {
		syncCSFGatePorts(gatePorts(m.Settings.Get()))
	}
	m.mu.Lock()
	m.lastError = ""
	if err != nil {
		m.lastError = err.Error()
	}
	m.mu.Unlock()
	if err != nil {
		m.Log.Error("firewall apply failed", "err", err)
	}
	return err
}

// IsProtected reports addresses that must never be blocked (this server,
// the portal).
func (m *Manager) IsProtected(addr string) bool { return m.isProtected(addr) }

func (m *Manager) isProtected(addr string) bool { return m.ProtectedMatcher()(addr) }

// ProtectedMatcher reads the protected addresses once and returns a check
// for many addresses: an address or network that covers a protected
// address, or lies inside a protected network. Checking each of the
// CAPTCHA's suspects with IsProtected parsed every protected address again
// for every one of 100,000s of IPDB entries: up to 1.6 cores of the agent
// (s1, s5, websoul, server100; 2026-11-15).
func (m *Manager) ProtectedMatcher() func(addr string) bool {
	var prot []netip.Prefix
	if m.Protected != nil {
		for _, p := range m.Protected() {
			if pp, ok := addrPrefix(p); ok {
				prot = append(prot, pp)
			}
		}
	}
	return func(addr string) bool {
		if len(prot) == 0 {
			return false
		}
		a, ok := addrPrefix(addr)
		if !ok {
			return false
		}
		for _, p := range prot {
			if p.Overlaps(a) {
				return true
			}
		}
		return false
	}
}

// addrPrefix reads an address ("1.2.3.4", "::1") or network ("1.2.3.0/24")
// as a network; an IPv4-mapped IPv6 address is its IPv4 address.
func addrPrefix(s string) (netip.Prefix, bool) {
	s = strings.TrimSpace(s)
	if strings.IndexByte(s, '/') >= 0 {
		p, err := ParseCIDR(s)
		return p, err == nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// ValidAddr reports an IP address or network (CIDR).
func ValidAddr(s string) bool {
	_, ok := addrPrefix(s)
	return ok
}

func (m *Manager) trustedService(addr string) string {
	if m.TrustedMatch == nil || strings.Contains(addr, "/") {
		return ""
	}
	return m.TrustedMatch(addr)
}

// Add stores a rule and applies it. ttl is used for temp kinds.
func (m *Manager) Add(kind, addr, comment string, ttl time.Duration) (Rule, error) {
	return m.add(kind, addr, comment, ttl, AllowOpts{})
}

// AddAllow whitelists an address, optionally only for a protocol, ports
// or one direction (the "Advanced Options" of the whitelist).
func (m *Manager) AddAllow(addr, comment string, o AllowOpts) (Rule, error) {
	o, err := o.clean()
	if err != nil {
		return Rule{}, err
	}
	return m.add(KindAllow, addr, comment, 0, o)
}

func (m *Manager) add(kind, addr, comment string, ttl time.Duration, o AllowOpts) (Rule, error) {
	r, err := m.store(kind, addr, comment, ttl, o)
	if err != nil {
		return Rule{}, err
	}
	if m.Settings.Get().Firewall.Enabled {
		if err := m.Apply(); err != nil {
			return Rule{}, err
		}
	}
	m.allowed(kind, []Rule{r})
	return r, nil
}

// fullAllow is a whitelist entry for all incoming traffic.
func fullAllow(kind string, o AllowOpts) bool {
	return kind == KindAllow && o.Dir != DirOut && o.Proto == "" && o.Ports == ""
}

// allowed finishes whitelisting: connections the CAPTCHA redirect caught
// before are forgotten (they would keep going to the CAPTCHA), and the
// other firewalls on the server are told.
func (m *Manager) allowed(kind string, rs []Rule) {
	if kind != KindAllow && kind != KindIgnore {
		return
	}
	for _, r := range rs {
		if r.CIDR != "" && !strings.Contains(r.CIDR, "/") {
			forgetRedirects(r.CIDR)
		}
	}
	if kind == KindAllow && m.OnAllowChange != nil {
		m.OnAllowChange()
	}
}

// store saves one rule without reloading the firewall.
func (m *Manager) store(kind, addr, comment string, ttl time.Duration, o AllowOpts) (Rule, error) {
	c, err := ParseAddr(addr)
	if err != nil {
		return Rule{}, err
	}
	switch kind {
	case KindAllow, KindIgnore:
	case KindDeny, KindTempBan:
		if m.isProtected(c) {
			return Rule{}, fmt.Errorf("%s belongs to this server, the xPGuard portal or another xPGuard server of this account and cannot be blocked", c)
		}
		if svc := m.trustedService(c); svc != "" {
			return Rule{}, fmt.Errorf("%s belongs to %s, a trusted service that is never blocked (turn it off under Firewall » Trusted services to block it)", c, svc)
		}
	case KindTempAllow, KindCaptchaPass:
	default:
		return Rule{}, fmt.Errorf("unknown rule kind %q", kind)
	}
	temp := kind == KindTempBan || kind == KindTempAllow || kind == KindCaptchaPass
	if temp && strings.Contains(c, "/") {
		return Rule{}, errors.New("temporary rules take a single IP address, not a CIDR")
	}
	var expires int64
	if temp {
		if ttl < time.Minute || ttl > 30*24*time.Hour {
			return Rule{}, errors.New("duration must be between 1 minute and 30 days")
		}
		expires = store.Now() + int64(ttl.Seconds())
	}
	comment = strings.TrimSpace(comment)
	if len(comment) > 200 {
		comment = comment[:200]
	}
	now := store.Now()
	_, err = m.DB.Exec(`INSERT INTO fw_rules (kind, cidr, comment, created_at, expires_at, proto, ports, dir) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT(kind, cidr) DO UPDATE SET comment = excluded.comment, created_at = excluded.created_at, expires_at = excluded.expires_at,
		proto = excluded.proto, ports = excluded.ports, dir = excluded.dir`,
		kind, c, comment, now, expires, o.Proto, o.Ports, o.Dir)
	if err != nil {
		return Rule{}, err
	}
	// Allowing an address (for incoming traffic on every port) lifts any
	// block on it.
	if fullAllow(kind, o) || kind == KindTempAllow || kind == KindIgnore {
		_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind IN ('deny','tempban') AND cidr = ?`, c)
	}
	// Whitelisted for good: a temporary allow (a solved CAPTCHA) is no
	// longer needed, and its blocks are over.
	if fullAllow(kind, o) {
		_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind IN ('tempallow','captchapass') AND cidr = ?`, c)
		_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status IN ('blocked','captcha')`, c)
	}
	if kind == KindDeny || kind == KindTempBan {
		_, _ = m.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?,?,?,?,?,?)`,
			c, orDefault(comment, "manually blocked"), "manual", now, expires, "blocked")
	}
	return Rule{Kind: kind, CIDR: c, Comment: comment, CreatedAt: now, ExpiresAt: expires, Proto: o.Proto, Ports: o.Ports, Dir: o.Dir}, nil
}

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// Remove deletes a rule.
func (m *Manager) Remove(kind, addr string) error {
	c, err := ParseAddr(addr)
	if err != nil {
		return err
	}
	res, err := m.DB.Exec(`DELETE FROM fw_rules WHERE kind = ? AND cidr = ?`, kind, c)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%s is not in the %s list", c, kind)
	}
	lifted := kind == KindDeny || kind == KindTempBan
	if lifted {
		m.lift(c)
		_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status = 'blocked'`, c)
	}
	if kind == KindAllow && m.OnAllowChange != nil {
		defer m.OnAllowChange()
	}
	if m.Settings.Get().Firewall.Enabled {
		err := m.Apply()
		if lifted {
			forgetRedirects(c)
		}
		return err
	}
	return nil
}

// BatchResult is one address of a batch change.
type BatchResult struct {
	Addr  string `json:"addr"`
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// AddMany adds the same kind of rule for many addresses with one firewall
// reload (allow, deny or ignore; the whitelist without advanced options).
func (m *Manager) AddMany(kind string, addrs []string, comment string) ([]BatchResult, error) {
	if kind != KindAllow && kind != KindDeny && kind != KindIgnore {
		return nil, fmt.Errorf("unsupported rule kind %q for a batch", kind)
	}
	out := make([]BatchResult, 0, len(addrs))
	var added []Rule
	for _, a := range addrs {
		r, err := m.store(kind, a, comment, 0, AllowOpts{})
		if err != nil {
			out = append(out, BatchResult{Addr: a, Error: err.Error()})
			continue
		}
		added = append(added, r)
		out = append(out, BatchResult{Addr: a, OK: true})
	}
	var err error
	if len(added) > 0 && m.Settings.Get().Firewall.Enabled {
		err = m.Apply()
	}
	if len(added) > 0 {
		m.allowed(kind, added)
	}
	return out, err
}

// RemoveMany deletes rules of one kind for many addresses (kind "unblock":
// every block of each address), with one firewall reload.
func (m *Manager) RemoveMany(kind string, addrs []string) ([]BatchResult, error) {
	out := make([]BatchResult, 0, len(addrs))
	var lifted []string
	for _, a := range addrs {
		c, err := ParseAddr(a)
		if err != nil {
			out = append(out, BatchResult{Addr: a, Error: err.Error()})
			continue
		}
		if kind == "unblock" {
			m.lift(c)
			_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind IN ('deny','tempban') AND cidr = ?`, c)
			_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status = 'blocked'`, c)
			lifted = append(lifted, c)
			out = append(out, BatchResult{Addr: a, OK: true})
			continue
		}
		res, err := m.DB.Exec(`DELETE FROM fw_rules WHERE kind = ? AND cidr = ?`, kind, c)
		if err != nil {
			out = append(out, BatchResult{Addr: a, Error: err.Error()})
			continue
		}
		if n, _ := res.RowsAffected(); n == 0 {
			out = append(out, BatchResult{Addr: a, Error: fmt.Sprintf("%s is not in the %s list", c, kind)})
			continue
		}
		if kind == KindDeny || kind == KindTempBan {
			m.lift(c)
			_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status = 'blocked'`, c)
			lifted = append(lifted, c)
		}
		out = append(out, BatchResult{Addr: a, OK: true})
	}
	if kind == KindAllow && m.OnAllowChange != nil {
		defer m.OnAllowChange()
	}
	if m.Settings.Get().Firewall.Enabled {
		err := m.Apply()
		for _, c := range lifted {
			forgetRedirects(c)
		}
		return out, err
	}
	return out, nil
}

// Unblock removes every block (deny and temp ban) for an address.
func (m *Manager) Unblock(addr string) error {
	c, err := ParseAddr(addr)
	if err != nil {
		return err
	}
	m.lift(c)
	_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind IN ('deny','tempban') AND cidr = ?`, c)
	_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status = 'blocked'`, c)
	if m.Settings.Get().Firewall.Enabled {
		err := m.Apply()
		forgetRedirects(c)
		return err
	}
	return nil
}

// lift notes that a ban on addr is being removed.
func (m *Manager) lift(addr string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifted == nil {
		m.lifted = map[string]time.Time{}
	}
	now := time.Now()
	for a, t := range m.lifted {
		if now.Sub(t) > 2*time.Minute {
			delete(m.lifted, a)
		}
	}
	m.lifted[addr] = now
}

func (m *Manager) recentlyLifted(addr string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.lifted[addr]
	return ok && time.Since(t) < 2*time.Minute
}

// forgetRedirects drops the kernel's NAT state of connections from addr
// that were redirected to the CAPTCHA, so they do not outlive the ban
// (best effort: needs the conntrack tool; the CAPTCHA server also closes
// every connection after one response).
var forgetRedirects = func(addr string) {
	bin, err := exec.LookPath("conntrack")
	if err != nil || strings.Contains(addr, "/") {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	fam := "ipv4"
	if strings.Contains(addr, ":") {
		fam = "ipv6"
	}
	_ = exec.CommandContext(ctx, bin, "-D", "-f", fam, "-p", "tcp", "-s", addr, "--dst-nat").Run()
}

// CaptchaSolved lifts the temporary ban on ip and lets it past the IPDB
// block for the given time (at most MaxCaptchaPass), after its visitor
// solved the CAPTCHA. It is not a whitelist: the port filter, the DoS limit,
// the WAF and new bans still apply, and a new ban ends the pass. Permanent
// (manual) blocks stay, and so does a ban earned after an earlier solved
// check (afterCaptcha): one paid-for solve does not buy a second chance.
func (m *Manager) CaptchaSolved(ip string, allow time.Duration) error {
	c, err := ParseAddr(ip)
	if err != nil || strings.Contains(c, "/") {
		return fmt.Errorf("invalid address %q", ip)
	}
	if err := m.PassRefused(c); err != nil {
		return err
	}
	whitelisted := false
	for _, r := range mustRules(m) {
		if r.Kind == KindAllow && !r.Advanced() && Contains(r.CIDR, c) {
			whitelisted = true
		}
	}
	m.lift(c)
	// A person behind an IPDB-listed address: the portal takes it off the
	// shared list on its next sync (a new attack report lists it again).
	if m.IPDB != nil {
		if entry, _ := m.IPDB.Lookup(c); entry != "" {
			_, _ = m.DB.Exec(`INSERT INTO ipdb_solved (ip, at) VALUES (?, ?) ON CONFLICT(ip) DO UPDATE SET at = excluded.at`, c, store.Now())
		}
	}
	_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind = 'tempban' AND cidr = ?`, c)
	_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'captcha' WHERE ip = ? AND status = 'blocked'`, c)
	if whitelisted {
		// Already allowed for good: no temporary entry next to it.
		if m.Settings.Get().Firewall.Enabled {
			return m.Apply()
		}
		return nil
	}
	if allow < time.Minute {
		allow = time.Hour
	}
	allow = min(allow, MaxCaptchaPass)
	if _, err := m.store(KindCaptchaPass, c, "solved CAPTCHA", allow, AllowOpts{}); err != nil {
		return err
	}
	if !m.Settings.Get().Firewall.Enabled {
		return nil
	}
	// Only this address changes: no rebuild of the whole ruleset (with the
	// IPDB and country lists) for every visitor who solves (audit A4 F9).
	if err := m.Backend().PassTemp(c, int(allow.Seconds())); err != nil {
		return m.Apply()
	}
	forgetRedirects(c)
	return nil
}

// PassRefused says why a solved CAPTCHA does not let ip in: blacklisted for
// good, or banned for attacking after an earlier solved check.
func (m *Manager) PassRefused(ip string) error {
	c, err := ParseAddr(ip)
	if err != nil {
		return err
	}
	for _, r := range mustRules(m) {
		if r.Kind == KindDeny && Contains(r.CIDR, c) {
			return fmt.Errorf("%s is blocked permanently", c)
		}
		if r.Kind == KindTempBan && r.CIDR == c && strings.HasSuffix(r.Comment, afterCaptcha) {
			return fmt.Errorf("%s attacked after solving the CAPTCHA and stays banned until %s", c, time.Unix(r.ExpiresAt, 0).UTC().Format("15:04 UTC"))
		}
	}
	return nil
}

// passesFromTempAllows turns the temporary allows that solved CAPTCHAs made
// before 0.23.15 (a full temporary whitelist) into CAPTCHA passes, at most
// MaxCaptchaPass from now.
func (m *Manager) passesFromTempAllows() {
	_, _ = m.DB.Exec(`UPDATE OR IGNORE fw_rules SET kind = 'captchapass', expires_at = min(expires_at, ?) WHERE kind = 'tempallow' AND comment = 'solved CAPTCHA'`,
		store.Now()+int64(MaxCaptchaPass.Seconds()))
	_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind = 'tempallow' AND comment = 'solved CAPTCHA'`)
}

// endPass ends the CAPTCHA pass of an address that is being banned; it
// reports whether there was one.
func (m *Manager) endPass(c string) bool {
	res, err := m.DB.Exec(`DELETE FROM fw_rules WHERE kind = 'captchapass' AND cidr = ?`, c)
	if err != nil {
		return false
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return false
	}
	if m.Settings.Get().Firewall.Enabled {
		if err := m.Backend().EndPass(c); err != nil {
			_ = m.Apply()
		}
	}
	m.Log.Info("CAPTCHA pass ended: the address was banned", "ip", c)
	return true
}

// CheckResult explains how the firewall treats an address.
type CheckResult struct {
	IP        string  `json:"ip"`
	Status    string  `json:"status"` // allowed | blocked | temp-blocked | ignored | ipdb-blocked | country-blocked | none
	Matches   []Rule  `json:"matches"`
	Events    []Event `json:"events"`
	Protected bool    `json:"protected"`
	// Found names every list the address is in, like cPGuard's
	// "Found in": WHITELIST, WHITELIST-COUNTRY, BLACKLIST, TEMP-BAN, ...
	Found []string `json:"found"`
	// Country is the whitelisted or blocked country the address is in
	// (the portal looks up any other country).
	Country string `json:"country,omitempty"`
	// Trusted names the trusted service the address belongs to.
	Trusted string `json:"trusted,omitempty"`
	// Server names the xPGuard server of this account it belongs to.
	Server string `json:"server,omitempty"`
	// CountryLists are the whitelisted and blocked countries with the
	// number of networks cached for each (0 = not downloaded) and where
	// the list came from.
	CountryLists []CountryList `json:"country_lists,omitempty"`
}

// CountryList is one country's cached network list.
type CountryList struct {
	CC       string `json:"cc"`
	Kind     string `json:"kind"` // whitelist | block
	Networks int    `json:"networks"`
	Source   string `json:"source"`
}

// Check looks an IP up in all lists.
func (m *Manager) Check(addr string) (CheckResult, error) {
	ip := net.ParseIP(strings.TrimSpace(addr))
	if ip == nil {
		return CheckResult{}, fmt.Errorf("invalid IP address: %q", addr)
	}
	res := CheckResult{IP: ip.String(), Status: "none", Matches: []Rule{}, Events: []Event{}, Found: []string{}, Protected: m.isProtected(ip.String())}
	all, err := m.rules("")
	if err != nil {
		return res, err
	}
	found := func(l string) {
		for _, f := range res.Found {
			if f == l {
				return
			}
		}
		res.Found = append(res.Found, l)
	}
	if name := ""; m.FleetName != nil {
		if name = m.FleetName(res.IP); name != "" {
			res.Server = name
			found("XPGUARD-SERVER")
		}
	}
	if res.Protected && res.Server == "" {
		found("SERVER-OR-PORTAL")
	}
	if svc := m.trustedService(res.IP); svc != "" {
		res.Trusted = svc
		found("TRUSTED-SERVICE")
	}
	label := map[string]string{KindAllow: "WHITELIST", KindTempAllow: "TEMP-ALLOW", KindIgnore: "IGNORE", KindDeny: "BLACKLIST", KindTempBan: "TEMP-BAN", KindCaptchaPass: "CAPTCHA-PASS"}
	pass := false
	prio := map[string]int{KindAllow: 5, KindTempAllow: 4, KindIgnore: 3, KindDeny: 2, KindTempBan: 1}
	best, partial := 0, ""
	for _, r := range all {
		if Contains(r.CIDR, res.IP) {
			res.Matches = append(res.Matches, r)
			found(label[r.Kind])
			// An entry limited to ports or outgoing traffic does not let
			// every connection in.
			if r.Kind == KindAllow && r.Advanced() && !(r.Inbound() && r.Proto == "" && r.Ports == "") {
				if partial == "" {
					partial = "allowed only for " + r.Scope()
				}
				continue
			}
			if r.Kind == KindCaptchaPass {
				pass = true
				continue
			}
			if prio[r.Kind] > best {
				best = prio[r.Kind]
				res.Status = map[string]string{KindAllow: "allowed", KindTempAllow: "allowed", KindIgnore: "ignored", KindDeny: "blocked", KindTempBan: "temp-blocked"}[r.Kind]
			}
		}
	}
	cfg := m.Settings.Get().Firewall
	if m.Geo != nil {
		for _, l := range []struct {
			kind  string
			codes []string
		}{{"whitelist", cfg.IgnoredCountries}, {"block", cfg.BlockedCountries}} {
			for _, cc := range l.codes {
				res.CountryLists = append(res.CountryLists, CountryList{CC: cc, Kind: l.kind, Networks: m.Geo.Loaded(cc), Source: m.Geo.Source(cc)})
			}
		}
		// A whitelisted country is in the kernel's exempt set: it wins over
		// blocks, like a whitelisted address.
		if cc := m.Geo.Lookup(res.IP, cfg.IgnoredCountries); cc != "" {
			res.Country = cc
			found("WHITELIST-COUNTRY")
			if best < prio[KindIgnore] {
				best = prio[KindIgnore]
				res.Status = "allowed"
			}
		}
	}
	if m.IPDB != nil && m.Settings.Get().IPDB.Enabled {
		if e, ok := m.ipdbMatch(res.IP); ok {
			found("IPDB")
			if best == 0 && pass {
				res.Status = "ipdb-listed, let past by a solved CAPTCHA (" + e + ")"
				best = -1
			} else if best == 0 {
				res.Status = "ipdb-blocked (" + e + ")"
				best = -1
			}
		}
	}
	if m.Geo != nil {
		if cc := m.Geo.Lookup(res.IP, cfg.BlockedCountries); cc != "" {
			res.Country = cc
			found("BLOCKED-COUNTRY")
			if best == 0 {
				res.Status = "country-blocked (" + cc + ")"
			}
		}
	}
	if res.Status == "none" && partial != "" {
		res.Status = partial
	}
	// This server, the portal and the account's servers are in the
	// kernel's allow set.
	if res.Protected && best <= 0 {
		res.Status = "allowed"
	}
	// So are the trusted services: the IPDB and country lists never block
	// them (the WAF's IPDB POST rule exempts them too).
	if res.Trusted != "" && best <= 0 {
		res.Status = "allowed"
	}
	// This address's own events (indexed), not a text search of every event.
	evs, _, _ := m.Events(EventFilter{IP: res.IP, Limit: 20})
	res.Events = evs
	return res, nil
}

// EventFilter narrows Events.
type EventFilter struct {
	Query  string `json:"q"`
	IP     string `json:"ip"` // exactly this address
	Status string `json:"status"`
	Limit  int    `json:"limit"`
	Offset int    `json:"offset"`
}

// Events lists block events, newest first.
func (m *Manager) Events(f EventFilter) ([]Event, int, error) {
	m.expire()
	where, args := []string{"1=1"}, []any{}
	if q := strings.TrimSpace(f.Query); q != "" {
		if c, err := ParseAddr(q); err == nil && !strings.Contains(c, "/") {
			// A whole address: its events by the index, not a text scan of
			// every event (the reason does not name other addresses).
			where, args = append(where, "ip = ?"), append(args, c)
		} else {
			where, args = append(where, "(ip LIKE ? OR reason LIKE ?)"), append(args, "%"+q+"%", "%"+q+"%")
		}
	}
	if f.IP != "" {
		where, args = append(where, "ip = ?"), append(args, f.IP)
	}
	if f.Status != "" {
		where, args = append(where, "status = ?"), append(args, f.Status)
	}
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 50
	}
	cond := strings.Join(where, " AND ")
	var total int
	if err := m.DB.QueryRow(`SELECT count(*) FROM fw_events WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	rows, err := m.DB.Query(`SELECT id, ip, reason, source, created_at, expires_at, status FROM fw_events WHERE `+cond+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, f.Limit, f.Offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []Event{}
	for rows.Next() {
		var e Event
		if err := rows.Scan(&e.ID, &e.IP, &e.Reason, &e.Source, &e.CreatedAt, &e.ExpiresAt, &e.Status); err != nil {
			return nil, 0, err
		}
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// DeleteEvent removes a log entry and, when it is still an active ban,
// lifts that ban (the delete button on Firewall Logs).
func (m *Manager) DeleteEvent(id int64) error {
	var ip, status, source string
	var expires int64
	if err := m.DB.QueryRow(`SELECT ip, status, source, expires_at FROM fw_events WHERE id = ?`, id).Scan(&ip, &status, &source, &expires); err != nil {
		return fmt.Errorf("log entry %d not found", id)
	}
	if status == "blocked" {
		// Lift only the block this entry stands for: a permanent blacklist
		// entry for the same address stays when an old automatic ban's
		// entry is deleted.
		kind := KindTempBan
		if source == "manual" && expires == 0 {
			kind = KindDeny
		}
		c, err := ParseAddr(ip)
		if err != nil {
			return err
		}
		m.lift(c)
		_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind = ? AND cidr = ?`, kind, c)
		_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'unblocked' WHERE ip = ? AND status = 'blocked' AND (source = 'manual' AND expires_at = 0) = ?`, c, kind == KindDeny)
		if m.Settings.Get().Firewall.Enabled {
			err := m.Apply()
			forgetRedirects(c)
			if err != nil {
				return err
			}
		}
	}
	_, err := m.DB.Exec(`DELETE FROM fw_events WHERE id = ?`, id)
	return err
}

// expire marks finished temp bans and drops expired rules.
func (m *Manager) expire() {
	now := store.Now()
	_, _ = m.DB.Exec(`UPDATE fw_events SET status = 'expired' WHERE status = 'blocked' AND expires_at > 0 AND expires_at <= ?`, now)
	_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE expires_at > 0 AND expires_at <= ?`, now)
	// A temporary allow next to a full whitelist entry for the same address
	// (a CAPTCHA solved before it was whitelisted) is redundant.
	_, _ = m.DB.Exec(`DELETE FROM fw_rules WHERE kind IN ('tempallow','captchapass') AND cidr IN (SELECT cidr FROM fw_rules WHERE kind = 'allow'
		AND coalesce(proto,'') = '' AND coalesce(ports,'') = '' AND coalesce(dir,'') <> 'out')`)
}

// AutoBan is used by brute-force and DoS detection.
func (m *Manager) AutoBan(ip, reason, source string) { m.autoBan(ip, reason, source, false) }

// AutoBanFlood bans an address that floods a site with requests, also in a
// whitelisted country: the country whitelist spares people who mistype a
// password, not a botnet's home and mobile addresses there (business100,
// 2026-12-03: Pakistani addresses of the cullinanindustry.com flood, each
// ~100 requests a second, were never banned with Pakistan whitelisted).
// The kernel checks such a ban before the whitelist.
func (m *Manager) AutoBanFlood(ip, reason string) { m.autoBan(ip, reason, "dos", true) }

func (m *Manager) autoBan(ip, reason, source string, inWhitelistedCountry bool) {
	// With the firewall off nothing would be blocked: no ban is recorded,
	// notified or reported to the IPDB.
	if !m.Settings.Get().Firewall.Enabled {
		return
	}
	c, err := ParseAddr(ip)
	if err != nil || m.isProtected(c) {
		return
	}
	if svc := m.trustedService(c); svc != "" {
		m.Log.Debug("automatic ban skipped: trusted service", "ip", c, "service", svc, "reason", reason)
		return
	}
	// A CAPTCHA pass is no protection: an address that attacks after a
	// solved check is banned like any other (see CaptchaSolved).
	for _, r := range mustRules(m) {
		if (r.Kind == KindAllow || r.Kind == KindIgnore || r.Kind == KindTempAllow) && r.Inbound() && Contains(r.CIDR, c) {
			return
		}
		if (r.Kind == KindTempBan || r.Kind == KindDeny) && r.CIDR == c {
			return // already blocked
		}
	}
	// Nor addresses in CSF's allow and ignore lists: the kernel checks a
	// ban before the exempt addresses now (see AutoBanFlood).
	for _, e := range CSFExempt() {
		if Contains(e, c) {
			return
		}
	}
	cfg := m.Settings.Get().Firewall
	// Whitelisted countries are never banned (the kernel lets them in anyway).
	if !inWhitelistedCountry && m.Geo != nil && m.Geo.Lookup(c, cfg.IgnoredCountries) != "" {
		m.Log.Debug("automatic ban skipped: whitelisted country", "ip", c, "reason", reason)
		return
	}
	if m.endPass(c) {
		reason += afterCaptcha
	}
	ttl := time.Duration(cfg.BanMinutes) * time.Minute
	now := store.Now()
	exp := now + int64(ttl.Seconds())
	_, _ = m.DB.Exec(`INSERT INTO fw_rules (kind, cidr, comment, created_at, expires_at) VALUES ('tempban',?,?,?,?)
		ON CONFLICT(kind, cidr) DO UPDATE SET expires_at = excluded.expires_at, comment = excluded.comment`, c, reason, now, exp)
	ev := Event{IP: c, Reason: reason, Source: source, CreatedAt: now, ExpiresAt: exp, Status: "blocked"}
	res, err := m.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?,?,?,?,?,?)`, c, reason, source, now, exp, "blocked")
	if err == nil {
		ev.ID, _ = res.LastInsertId()
	}
	if cfg.Enabled {
		if err := m.Backend().AddTempBan(c, int(ttl.Seconds())); err != nil {
			_ = m.Apply()
		}
	}
	m.Log.Info("auto-ban", "ip", c, "reason", reason)
	if m.OnBan != nil {
		m.OnBan(ev)
	}
}

func mustRules(m *Manager) []Rule {
	r, _ := m.rules("")
	return r
}

// Stats summarises firewall activity for dashboards.
type Stats struct {
	ActiveBlocks   int               `json:"active_blocks"`
	Blocks30d      int               `json:"blocks_30d"`
	BlocksTotal    int               `json:"blocks_total"`
	DroppedPackets map[string]uint64 `json:"dropped_packets"`
}

func (m *Manager) Stats() Stats {
	m.expire()
	var s Stats
	_ = m.DB.QueryRow(`SELECT count(*) FROM fw_rules WHERE kind IN ('deny','tempban')`).Scan(&s.ActiveBlocks)
	_ = m.DB.QueryRow(`SELECT count(*) FROM fw_events WHERE created_at >= ?`, store.Now()-30*86400).Scan(&s.Blocks30d)
	_ = m.DB.QueryRow(`SELECT count(*) FROM fw_events`).Scan(&s.BlocksTotal)
	if m.Settings.Get().Firewall.Enabled {
		s.DroppedPackets = m.Backend().Counters()
	}
	return s
}

// Run applies the ruleset at start and then keeps it maintained: expiring
// rules, recording DoS auto-bans made inside nftables, and refreshing
// country lists daily.
func (m *Manager) Run(ctx context.Context) {
	if len(m.Settings.Get().Firewall.DDNS) > 0 {
		m.RefreshDDNS(ctx)
	}
	m.passesFromTempAllows()
	_ = m.Apply()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	lastGeo := time.Now()
	lastDDNS := time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m.expire()
		cfg := m.Settings.Get().Firewall
		// Country lists are downloaded here, never while a ruleset is
		// built: new countries within a minute, all of them daily (the
		// WAF uses the whitelisted ones with the firewall off too).
		if codes := append(append(append([]string{}, cfg.BlockedCountries...), cfg.AllowedCountries...), cfg.IgnoredCountries...); m.Geo != nil && len(codes) > 0 {
			daily := time.Since(lastGeo) > 24*time.Hour
			if daily {
				lastGeo = time.Now()
			}
			if m.Geo.Refresh(codes, daily) && cfg.Enabled {
				_ = m.Apply()
			}
		}
		if !cfg.Enabled {
			continue
		}
		if len(cfg.DDNS) > 0 && time.Since(lastDDNS) > 5*time.Minute {
			lastDDNS = time.Now()
			if m.RefreshDDNS(ctx) {
				_ = m.Apply()
			}
		}
		m.stats.record(m.DB, m.Backend().Counters(), store.Now())
		// Another firewall (e.g. `csf -r`) may have flushed our rules: reload them.
		if !m.Backend().Healthy() {
			m.Log.Warn("firewall rules missing; reloading", "provider", m.Backend().Name())
			_ = m.Apply()
		}
		if cfg.DoS {
			m.syncDoSBans()
		}
		if m.Settings.Get().IPDB.Enabled {
			m.pollIPDBHits()
		}
	}
}

// banLeftover is how long after one of our temporary bans ended its kernel
// set entry may still be there: the kernel's timeout is rounded up to the
// second, so it outlives the database row that expire() removes.
const banLeftover = 5 * time.Minute

// justExpired reports whether a temporary ban of addr ended within
// banLeftover. Its kernel entry is the leftover of that ban, not a new
// rate-limit violation: recorded as one, it banned the address for another
// hour, and again at the end of that one, for ever (s1.cobuildhost: 45
// addresses re-banned every hour as "DoS", each the second its previous ban
// ended, 2026-12-01; one Dovecot password ban would have kept a mail user
// out for good). A real flood after the ban is still dropped by the kernel
// and recorded once the leftover window has passed.
func (m *Manager) justExpired(addr string) bool {
	now := store.Now()
	var n int
	_ = m.DB.QueryRow(`SELECT count(*) FROM fw_events WHERE ip = ? AND expires_at > ? AND expires_at <= ?`,
		addr, now-int64(banLeftover/time.Second), now).Scan(&n)
	return n > 0
}

// syncDoSBans records bans nftables added itself for rate-limit violations.
func (m *Manager) syncDoSBans() {
	known := map[string]bool{}
	for _, r := range mustRules(m) {
		if r.Kind == KindTempBan {
			known[r.CIDR] = true
		}
	}
	cfg := m.Settings.Get().Firewall
	ips, err := m.Backend().TempBanned()
	if err != nil {
		return
	}
	{
		for _, ip := range ips {
			if known[ip] || m.recentlyLifted(ip) || m.justExpired(ip) {
				continue
			}
			now := store.Now()
			exp := now + int64(cfg.BanMinutes*60)
			reason := fmt.Sprintf("DoS: more than %d new connections per minute", cfg.DoSThreshold)
			if m.endPass(ip) {
				reason += afterCaptcha
			}
			_, _ = m.DB.Exec(`INSERT OR IGNORE INTO fw_rules (kind, cidr, comment, created_at, expires_at) VALUES ('tempban',?,?,?,?)`, ip, reason, now, exp)
			res, err := m.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?,?,?,?,?,'blocked')`, ip, reason, "dos", now, exp)
			ev := Event{IP: ip, Reason: reason, Source: "dos", CreatedAt: now, ExpiresAt: exp, Status: "blocked"}
			if err == nil {
				ev.ID, _ = res.LastInsertId()
			}
			if m.OnBan != nil {
				m.OnBan(ev)
			}
		}
	}
}

// portFilter builds the port lists, always keeping SSH reachable and the
// portal reachable from the agent, so the filter cannot lock anyone out.
func (m *Manager) portFilter(cfg settings.Firewall) *PortFilter {
	pf := &PortFilter{
		TCPIn: settings.SplitPorts(cfg.TCPIn), UDPIn: settings.SplitPorts(cfg.UDPIn),
		TCPOut: settings.SplitPorts(cfg.TCPOut), UDPOut: settings.SplitPorts(cfg.UDPOut),
	}
	for _, p := range SSHPorts() {
		if !settings.PortListed(cfg.TCPIn, p) {
			pf.TCPIn = append(pf.TCPIn, strconv.Itoa(p))
		}
	}
	for _, p := range m.EssentialTCPOut {
		if p > 0 && !settings.PortListed(strings.Join(pf.TCPOut, ","), p) {
			pf.TCPOut = append(pf.TCPOut, strconv.Itoa(p))
		}
	}
	if cfg.Captcha || m.Settings.Get().IPDB.Captcha {
		c := m.Settings.Get().Captcha
		pf.TCPIn = append(pf.TCPIn, strconv.Itoa(c.HTTPPort), strconv.Itoa(c.HTTPSPort))
	}
	return pf
}

func (m *Manager) ddnsAddrs() []string {
	m.ddnsMu.Lock()
	defer m.ddnsMu.Unlock()
	var out []string
	for _, h := range m.Settings.Get().Firewall.DDNS {
		out = append(out, m.ddns[h]...)
	}
	return out
}

// DDNSStatus lists each DDNS hostname with the addresses it resolved to.
func (m *Manager) DDNSStatus() map[string][]string {
	m.ddnsMu.Lock()
	defer m.ddnsMu.Unlock()
	out := map[string][]string{}
	for _, h := range m.Settings.Get().Firewall.DDNS {
		out[h] = append([]string{}, m.ddns[h]...)
	}
	return out
}

// RefreshDDNS resolves the DDNS hostnames and reports whether any changed.
func (m *Manager) RefreshDDNS(ctx context.Context) bool {
	lookup := m.Lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupHost
	}
	next := map[string][]string{}
	for _, h := range m.Settings.Get().Firewall.DDNS {
		c, cancel := context.WithTimeout(ctx, 10*time.Second)
		addrs, err := lookup(c, h)
		cancel()
		if err != nil {
			m.ddnsMu.Lock()
			next[h] = m.ddns[h] // keep the last good answer on DNS errors
			m.ddnsMu.Unlock()
			continue
		}
		var ok []string
		for _, a := range addrs {
			if ip := net.ParseIP(a); ip != nil && !ip.IsLoopback() && !ip.IsUnspecified() {
				ok = append(ok, ip.String())
			}
		}
		sort.Strings(ok)
		next[h] = ok
	}
	m.ddnsMu.Lock()
	defer m.ddnsMu.Unlock()
	changed := len(next) != len(m.ddns)
	for h, v := range next {
		if strings.Join(v, ",") != strings.Join(m.ddns[h], ",") {
			changed = true
		}
	}
	m.ddns = next
	return changed
}

// maxTempBans is how many temporary bans are loaded at most (the kernel's
// set holds 1,048,576; room is left for the bans the kernel adds itself).
var maxTempBans = 500_000

// capTempBans keeps the n bans with the longest time left and reports how
// many were left out.
func capTempBans(m map[string]time.Duration, n int) int {
	if len(m) <= n {
		return 0
	}
	type ban struct {
		ip   string
		left time.Duration
	}
	all := make([]ban, 0, len(m))
	for ip, d := range m {
		all = append(all, ban{ip, d})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].left > all[j].left })
	for _, b := range all[n:] {
		delete(m, b.ip)
	}
	return len(all) - n
}
