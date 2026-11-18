package firewall

import (
	"bufio"
	"bytes"
	"database/sql"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/store"
)

// IPDB holds the shared blocklist distributed by the portal. Entries are kept
// in <state>/ipdb.txt so protection survives restarts and portal outages.
type IPDB struct {
	mu      sync.RWMutex
	loaded  bool
	version string
	entries []string          // canonical IPs/CIDRs
	country map[string]string // entry -> ISO country code
	last    map[string]uint64 // last kernel counter per entry
	exact   map[netip.Addr]string
	nets    []netip.Prefix // sorted, most specific first
}

func (l *IPDB) index() {
	l.exact = map[netip.Addr]string{}
	l.nets = nil
	for _, e := range l.entries {
		if p, err := netip.ParsePrefix(e); err == nil {
			l.nets = append(l.nets, p.Masked())
		} else if a, err := netip.ParseAddr(e); err == nil {
			l.exact[a] = e
		}
	}
	sort.Slice(l.nets, func(i, j int) bool { return l.nets[i].Bits() > l.nets[j].Bits() })
}

// Lookup returns the list entry covering ip and its country ("" if none).
func (l *IPDB) Lookup(ip string) (entry, country string) {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", ""
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	if l.exact == nil {
		l.index()
	}
	if e, ok := l.exact[a]; ok {
		return e, l.country[e]
	}
	for _, p := range l.nets {
		if p.Contains(a) {
			return p.String(), l.country[p.String()]
		}
	}
	return "", ""
}

// IPDBPath is the on-disk copy of the list.
func IPDBPath() string { return filepath.Join(store.StateDir(), "ipdb.txt") }

func (l *IPDB) load() {
	if l.loaded {
		return
	}
	l.loaded = true
	l.country = map[string]string{}
	f, err := os.Open(IPDBPath())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "# version "); ok {
			l.version = strings.TrimSpace(v)
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		c, err := ParseAddr(f[0])
		if err != nil {
			continue
		}
		l.entries = append(l.entries, c)
		if len(f) > 1 {
			l.country[c] = strings.ToUpper(f[1])
		}
	}
}

// Snapshot returns the version and a copy of the entries.
func (l *IPDB) Snapshot() (string, []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	return l.version, append([]string(nil), l.entries...)
}

// Country returns the country recorded for an entry.
func (l *IPDB) Country(entry string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.load()
	return l.country[entry]
}

// Replace stores a new list. Each item is "IP-or-CIDR [CC]". Invalid or
// too-broad entries are skipped. Returns the number of entries kept.
func (l *IPDB) Replace(version string, items []string) (int, error) {
	seen := map[string]bool{}
	entries := make([]string, 0, len(items))
	country := map[string]string{}
	var b strings.Builder
	fmt.Fprintf(&b, "# xPGuard IPDB list (managed by the portal; do not edit)\n# version %s\n", version)
	for _, it := range items {
		f := strings.Fields(it)
		if len(f) == 0 {
			continue
		}
		c, err := ParseAddr(f[0])
		if err != nil || seen[c] {
			continue
		}
		seen[c] = true
		entries = append(entries, c)
		cc := ""
		if len(f) > 1 && len(f[1]) == 2 {
			cc = strings.ToUpper(f[1])
			country[c] = cc
		}
		fmt.Fprintf(&b, "%s %s\n", c, cc)
	}
	if err := os.MkdirAll(store.StateDir(), 0o700); err != nil {
		return 0, err
	}
	tmp := IPDBPath() + ".tmp"
	if err := os.WriteFile(tmp, []byte(b.String()), 0o600); err != nil {
		return 0, err
	}
	if err := os.Rename(tmp, IPDBPath()); err != nil {
		return 0, err
	}
	l.mu.Lock()
	l.loaded, l.version, l.entries, l.country = true, version, entries, country
	l.exact = nil
	l.mu.Unlock()
	return len(entries), nil
}

// recordHits turns kernel per-entry counters into hit deltas and stores them.
func (l *IPDB) recordHits(db *sql.DB, counters map[string]uint64) int {
	l.mu.Lock()
	l.load()
	// The first reading after the agent starts is only the baseline: the
	// kernel counters still hold what was already counted before the
	// restart (counting them again doubled the day's hits on every
	// restart). Entries that appear later are new and count in full.
	baseline := l.last == nil
	if baseline {
		l.last = map[string]uint64{}
	}
	type hit struct {
		entry, cc string
		n         uint64
	}
	var hits []hit
	prevAll := l.last
	// Only the entries counted now are kept: one that left the list (or
	// whose counter was reset) counts in full when it is seen again.
	// An empty reading (ipset busy, a failed list) changes nothing.
	if len(counters) > 0 {
		l.last = counters
	}
	for entry, cur := range counters {
		prev, seen := prevAll[entry]
		if baseline {
			continue
		}
		d := cur
		if seen && cur >= prev {
			d = cur - prev
		}
		if d > 0 {
			hits = append(hits, hit{entry, l.country[entry], d})
		}
	}
	l.mu.Unlock()
	if len(hits) == 0 {
		return 0
	}
	now := store.Now()
	day := time.Unix(now, 0).UTC().Format("2006-01-02")
	tx, err := db.Begin()
	if err != nil {
		return 0
	}
	defer tx.Rollback() //nolint:errcheck
	for _, h := range hits {
		_, _ = tx.Exec(`INSERT INTO ipdb_hits (entry, country, hits, pending, first_seen, last_seen) VALUES (?,?,?,?,?,?)
			ON CONFLICT(entry) DO UPDATE SET hits = hits + excluded.hits, pending = pending + excluded.pending,
			last_seen = excluded.last_seen, country = CASE WHEN excluded.country <> '' THEN excluded.country ELSE country END`,
			h.entry, h.cc, h.n, h.n, now, now)
		_, _ = tx.Exec(`INSERT INTO ipdb_country (day, country, hits) VALUES (?,?,?)
			ON CONFLICT(day, country) DO UPDATE SET hits = hits + excluded.hits`, day, h.cc, h.n)
	}
	_ = tx.Commit()
	return len(hits)
}

// IPDBHit is one list entry that dropped traffic on this server.
type IPDBHit struct {
	Entry     string `json:"entry"`
	Country   string `json:"country"`
	Hits      int64  `json:"hits"`
	FirstSeen int64  `json:"first_seen"`
	LastSeen  int64  `json:"last_seen"`
}

// IPDBReport is an automatic ban shared with the portal.
type IPDBReport struct {
	ID     int64  `json:"id"`
	IP     string `json:"ip"`
	Source string `json:"source"`
	Reason string `json:"reason"`
	At     int64  `json:"at"`
}

// IPDBReports returns automatic bans with id > since (oldest first).
func (m *Manager) IPDBReports(since int64, limit int) ([]IPDBReport, error) {
	rows, err := m.DB.Query(`SELECT id, ip, source, reason, created_at FROM fw_events
		WHERE id > ? AND source IN ('bruteforce','waf','scanner') ORDER BY id LIMIT ?`, since, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []IPDBReport{}
	for rows.Next() {
		var r IPDBReport
		if err := rows.Scan(&r.ID, &r.IP, &r.Source, &r.Reason, &r.At); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TakePendingHits returns hits not yet sent to the portal and marks them sent.
func (m *Manager) TakePendingHits(limit int) ([]IPDBHit, error) {
	rows, err := m.DB.Query(`SELECT entry, country, pending, first_seen, last_seen FROM ipdb_hits WHERE pending > 0 ORDER BY last_seen DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	out := []IPDBHit{}
	for rows.Next() {
		var h IPDBHit
		if err := rows.Scan(&h.Entry, &h.Country, &h.Hits, &h.FirstSeen, &h.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, h)
	}
	rows.Close()
	for _, h := range out {
		_, _ = m.DB.Exec(`UPDATE ipdb_hits SET pending = max(pending - ?, 0) WHERE entry = ?`, h.Hits, h.Entry)
	}
	return out, nil
}

// IPDBSolved is an IPDB-listed address whose visitor solved the CAPTCHA.
type IPDBSolved struct {
	IP string `json:"ip"`
	At int64  `json:"at"`
}

// TakeSolved returns the addresses that solved the CAPTCHA since the last
// sync and forgets them.
func (m *Manager) TakeSolved(limit int) ([]IPDBSolved, error) {
	rows, err := m.DB.Query(`SELECT ip, at FROM ipdb_solved ORDER BY at LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	out := []IPDBSolved{}
	for rows.Next() {
		var s IPDBSolved
		if err := rows.Scan(&s.IP, &s.At); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, s)
	}
	rows.Close()
	for _, s := range out {
		_, _ = m.DB.Exec(`DELETE FROM ipdb_solved WHERE ip = ? AND at = ?`, s.IP, s.At)
	}
	return out, nil
}

// IPDBStatus summarises the IPDB for dashboards and the panel plugins.
type IPDBStatus struct {
	Enabled   bool             `json:"enabled"`
	Report    bool             `json:"report"`
	Version   string           `json:"version"`
	Entries   int              `json:"entries"`
	HitsToday int64            `json:"hits_today"`
	HitsTotal int64            `json:"hits_total"`
	Top       []IPDBHit        `json:"top"`
	Recent    []IPDBHit        `json:"recent"`
	Countries map[string]int64 `json:"countries"` // last 30 days
}

func (m *Manager) IPDBStatus() IPDBStatus {
	cfg := m.Settings.Get().IPDB
	v, entries := m.IPDB.Snapshot()
	s := IPDBStatus{Enabled: cfg.Enabled, Report: cfg.Report, Version: v, Entries: len(entries), Countries: map[string]int64{}}
	today := time.Unix(store.Now(), 0).UTC().Format("2006-01-02")
	_ = m.DB.QueryRow(`SELECT coalesce(sum(hits),0) FROM ipdb_country WHERE day = ?`, today).Scan(&s.HitsToday)
	_ = m.DB.QueryRow(`SELECT coalesce(sum(hits),0) FROM ipdb_hits`).Scan(&s.HitsTotal)
	from := time.Unix(store.Now()-30*86400, 0).UTC().Format("2006-01-02")
	if rows, err := m.DB.Query(`SELECT country, sum(hits) FROM ipdb_country WHERE day >= ? GROUP BY country`, from); err == nil {
		for rows.Next() {
			var cc string
			var n int64
			if rows.Scan(&cc, &n) == nil {
				s.Countries[cc] = n
			}
		}
		rows.Close()
	}
	s.Top = m.hitList(`ORDER BY hits DESC LIMIT 20`)
	s.Recent = m.hitList(`ORDER BY last_seen DESC LIMIT 50`)
	return s
}

func (m *Manager) hitList(order string) []IPDBHit {
	out := []IPDBHit{}
	rows, err := m.DB.Query(`SELECT entry, country, hits, first_seen, last_seen FROM ipdb_hits ` + order)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var h IPDBHit
		if rows.Scan(&h.Entry, &h.Country, &h.Hits, &h.FirstSeen, &h.LastSeen) == nil {
			out = append(out, h)
		}
	}
	return out
}

// ApplyIPDB stores a list from the portal and reloads the firewall if needed.
func (m *Manager) ApplyIPDB(version string, items []string) (int, error) {
	n, err := m.IPDB.Replace(version, items)
	if err != nil {
		return 0, err
	}
	cfg := m.Settings.Get()
	if cfg.Firewall.Enabled && cfg.IPDB.Enabled {
		return n, m.Apply()
	}
	return n, nil
}

// ipdbEntries returns the list minus anything covering a protected address.
// BlockedAddrs lists every address the firewall blocks (deny list,
// temporary bans, IPDB). The WAF uses it to recognise the same visitors
// behind a CDN, where the firewall only sees the CDN's address.
func (m *Manager) BlockedAddrs() []string {
	var out []string
	if rules, err := m.rules(""); err == nil {
		for _, r := range rules {
			if r.Kind == KindDeny || r.Kind == KindTempBan {
				out = append(out, r.CIDR)
			}
		}
	}
	if m.IPDB != nil && m.Settings.Get().IPDB.Enabled {
		out = append(out, m.ipdbEntries()...)
	}
	return out
}

// IPDBEntries is the IPDB list minus anything covering a protected address.
func (m *Manager) IPDBEntries() []string {
	if m.IPDB == nil {
		return nil
	}
	return m.ipdbEntries()
}

func (m *Manager) ipdbEntries() []string {
	return slices.Clone(m.ipdbView())
}

// ipdbMatch finds the IPDB entry holding an address (canonical text): the
// single addresses by binary search in the sorted list, the networks one by
// one. Check IP (the Firewall page's search) went through all 570,000
// entries with Contains, parsing each again: seconds per search
// (server100, 2026-11-18).
func (m *Manager) ipdbMatch(ip string) (string, bool) {
	list := m.ipdbView()
	if i := sort.SearchStrings(list, ip); i < len(list) && list[i] == ip {
		return ip, true
	}
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "", false
	}
	a = a.Unmap()
	m.ipdbMu.Lock()
	nets, texts := m.ipdbNets, m.ipdbNetText
	m.ipdbMu.Unlock()
	for i, n := range nets {
		if n.Contains(a) {
			return texts[i], true
		}
	}
	return "", false
}

// ipdbView is the cached list (not to be changed by the caller).
func (m *Manager) ipdbView() []string {
	if m.IPDB == nil {
		return nil
	}
	version, entries := m.IPDB.Snapshot()
	if len(entries) == 0 {
		return nil
	}
	var prot []string
	if m.Protected != nil {
		prot = m.Protected()
	}
	// The list is rebuilt only when it or the protected addresses change:
	// comparing 250,000 entries with every protected address on each call
	// took a fifth of a core (business200, server1).
	key := version + "|" + strconv.Itoa(len(entries)) + "|" + strings.Join(prot, ",")
	m.ipdbMu.Lock()
	defer m.ipdbMu.Unlock()
	if key == m.ipdbKey && m.ipdbList != nil {
		return m.ipdbList
	}
	var protected []netip.Prefix
	for _, p := range prot {
		if pf, ok := parseEntry(p); ok {
			protected = append(protected, pf)
		}
	}
	out := make([]string, 0, len(entries))
next:
	for _, e := range entries {
		if pf, ok := parseEntry(e); ok {
			for _, p := range protected {
				if pf.Overlaps(p) {
					continue next
				}
			}
		}
		out = append(out, e)
	}
	sort.Strings(out)
	var nets []netip.Prefix
	var texts []string
	for _, e := range out {
		if strings.Contains(e, "/") {
			if pf, err := ParseCIDR(e); err == nil {
				nets = append(nets, pf)
				texts = append(texts, e)
			}
		}
	}
	m.ipdbKey, m.ipdbList, m.ipdbNets, m.ipdbNetText = key, out, nets, texts
	return out
}

// parseEntry reads an address or a CIDR as a prefix.
func parseEntry(s string) (netip.Prefix, bool) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err == nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}

// pollIPDBHits reads the kernel's per-entry counters.
func (m *Manager) pollIPDBHits() {
	if m.IPDB == nil {
		return
	}
	// Also an empty reading: the first one is the baseline.
	m.IPDB.recordHits(m.DB, m.Backend().IPDBCounters())
}

// Collapse drops entries already covered by a broader entry in the list, so
// nftables interval sets never see overlapping elements.
func Collapse(list []string) []string {
	type pfx struct {
		p   netip.Prefix
		raw string
	}
	var ps []pfx
	for _, s := range list {
		var p netip.Prefix
		var err error
		if strings.Contains(s, "/") {
			p, err = netip.ParsePrefix(s)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(s); err == nil {
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err == nil {
			ps = append(ps, pfx{p.Masked(), s})
		}
	}
	// Broadest first, then by address: a prefix can only be covered by an
	// earlier (shorter or equal) one.
	sort.Slice(ps, func(i, j int) bool {
		if ps[i].p.Bits() != ps[j].p.Bits() {
			return ps[i].p.Bits() < ps[j].p.Bits()
		}
		return ps[i].p.Addr().Less(ps[j].p.Addr())
	})
	kept := map[int][]netip.Prefix{} // bits -> kept prefixes
	var bitsSeen []int
	out := make([]string, 0, len(ps))
next:
	for _, x := range ps {
		for _, b := range bitsSeen {
			if b > x.p.Bits() {
				break
			}
			if parent, err := x.p.Addr().Prefix(b); err == nil {
				if _, ok := index(kept[b], parent); ok {
					continue next
				}
			}
		}
		if len(bitsSeen) == 0 || bitsSeen[len(bitsSeen)-1] != x.p.Bits() {
			bitsSeen = append(bitsSeen, x.p.Bits())
		}
		kept[x.p.Bits()] = append(kept[x.p.Bits()], x.p)
		out = append(out, x.raw)
	}
	sort.Strings(out)
	return out
}

// index finds p in a slice sorted by address (as produced by Collapse).
func index(list []netip.Prefix, p netip.Prefix) (int, bool) {
	i := sort.Search(len(list), func(i int) bool { return !list[i].Addr().Less(p.Addr()) })
	return i, i < len(list) && list[i] == p
}

// IPDBLive is the per-server IPDB monitor: sampled connections and timelines.
type IPDBLive struct {
	Events    []ConnEvent      `json:"events"`
	Minutes   []TimePoint      `json:"minutes"`   // last 10 minutes
	Hourly    []TimePoint      `json:"hourly"`    // last 24 hours
	Countries map[string]int64 `json:"countries"` // last 7 days
	Logging   bool             `json:"logging"`
	// Packets is the running total of packets the IPDB rule dropped, read
	// from the firewall counters now; the live chart plots its growth.
	Packets uint64 `json:"packets"`
	Now     int64  `json:"now"`
}

func (m *Manager) IPDBLive(sinceID int64) IPDBLive {
	now := store.Now()
	ev, _, _ := m.ConnEvents(ConnFilter{Kind: "ipdb", Since: sinceID, Limit: 60})
	out := IPDBLive{
		Events:    ev,
		Minutes:   m.DropTimeline("ipdb", now-10*60, 60),
		Hourly:    m.DropTimeline("ipdb", now-24*3600, 3600),
		Countries: map[string]int64{},
		Logging:   m.Settings.Get().Firewall.LogBlocked,
		Packets:   m.Backend().Counters()["xg-ipdb"],
		Now:       now,
	}
	from := time.Unix(now-7*86400, 0).UTC().Format("2006-01-02")
	if rows, err := m.DB.Query(`SELECT country, sum(hits) FROM ipdb_country WHERE day >= ? GROUP BY country`, from); err == nil {
		for rows.Next() {
			var cc string
			var n int64
			if rows.Scan(&cc, &n) == nil {
				out.Countries[cc] = n
			}
		}
		rows.Close()
	}
	return out
}

// probeRules are the WAF rules only scanners and exploit tools trip (not a
// visitor's mistake): sensitive files, PHP in uploads and static folders,
// WordPress user enumeration and core-file probes, scanner tools, requests
// without a User-Agent, fake browsers, web shells, exploit probes and the
// virtual patches. Their addresses are shared with the IPDB, like the
// automatic bans: other servers drop them before they scan there.
const probeRules = `rule_id IN (7700201, 7700303, 7700304, 7700307, 7700308, 7700505, 7700501, 7700506)
	OR rule_id BETWEEN 7700301 AND 7700302 OR rule_id BETWEEN 7700305 AND 7700312 OR rule_id BETWEEN 7700321 AND 7700329
	OR rule_id BETWEEN 7700601 AND 7700609 OR rule_id BETWEEN 7701001 AND 7701099`

// cdnRanges: Cloudflare's published networks. Behind a CDN the web server
// may log the CDN's address instead of the visitor's: never reported.
var cdnRanges = []string{"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
	"190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
	"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
	"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"}

// maxProbesPerIP caps how often one address is reported per sync: three
// reports list it on the portal; more add nothing.
const maxProbesPerIP = 3

// IPDBProbeReports returns addresses the WAF refused on scanner-only rules
// (waf_events id > since), at most maxProbesPerIP per address, and the
// cursor to send next time. This server, its fleet, the portal, trusted
// services and whitelisted addresses are never reported.
func (m *Manager) IPDBProbeReports(since int64, limit int) ([]IPDBReport, int64, error) {
	rows, err := m.DB.Query(`SELECT id, ip, msg, at FROM waf_events
		WHERE id > ? AND action LIKE 'Access denied%' AND (`+probeRules+`) ORDER BY id LIMIT ?`, since, limit*4)
	if err != nil {
		return nil, since, err
	}
	type ev struct {
		id, at  int64
		ip, msg string
	}
	var evs []ev
	cursor := since
	for rows.Next() {
		var e ev
		if rows.Scan(&e.id, &e.ip, &e.msg, &e.at) == nil {
			evs = append(evs, e)
			cursor = max(cursor, e.id)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, since, err
	}
	allowed := map[string]bool{}
	var nets []string
	nets = append(nets, cdnRanges...)
	for _, r := range mustRules(m) {
		if (r.Kind == KindAllow || r.Kind == KindIgnore || r.Kind == KindTempAllow) && r.Inbound() {
			nets = append(nets, r.CIDR)
		}
	}
	skip := func(ip string) bool {
		if v, ok := allowed[ip]; ok {
			return v
		}
		c, err := ParseAddr(ip)
		s := err != nil || strings.Contains(c, "/") || m.isProtected(c) || m.trustedService(c) != ""
		for _, n := range nets {
			if s {
				break
			}
			s = Contains(n, c)
		}
		allowed[ip] = s
		return s
	}
	per := map[string]int{}
	out := []IPDBReport{}
	for _, e := range evs {
		if len(out) >= limit || per[e.ip] >= maxProbesPerIP || skip(e.ip) {
			continue
		}
		per[e.ip]++
		msg := strings.TrimPrefix(e.msg, "xPGuard - ")
		if len(msg) > 150 {
			msg = msg[:150]
		}
		out = append(out, IPDBReport{ID: e.id, IP: e.ip, Source: "waf-probe", Reason: "WAF: " + msg, At: e.at})
	}
	return out, cursor, nil
}

// WebIPDBEntries are the IPDB entries the WAF acts on (POST block, CAPTCHA
// suspects, stricter CRS threshold): the IPDB without the whitelisted
// countries. A whitelisted country is a full whitelist: shared mobile and
// broadband addresses of such a country often appear on public blocklists,
// and their real users must not be refused.
func (m *Manager) WebIPDBEntries() []string {
	return m.WithoutWhitelistedCountries(m.IPDBEntries())
}

// WithoutWhitelistedCountries drops the addresses and networks of the
// whitelisted countries (Firewall » Whitelisted countries) from a list.
func (m *Manager) WithoutWhitelistedCountries(list []string) []string {
	if len(list) == 0 || m.Geo == nil || m.Settings == nil {
		return list
	}
	codes := m.Settings.Get().Firewall.IgnoredCountries
	if len(codes) == 0 {
		return list
	}
	return withoutRanges(list, m.Geo.CIDRs(codes))
}

// addrRange is an inclusive address range (16-byte form).
type addrRange struct{ lo, hi [16]byte }

// withoutRanges drops the entries whose first address falls in one of the
// networks (sorted ranges, binary search: fast for 100,000s of entries).
func withoutRanges(entries, networks []string) []string {
	var rs []addrRange
	for _, n := range networks {
		p, err := netip.ParsePrefix(strings.TrimSpace(n))
		if err != nil {
			a, err2 := netip.ParseAddr(strings.TrimSpace(n))
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		p = p.Masked()
		lo := p.Addr().As16()
		hi := lo
		bits := p.Bits()
		if p.Addr().Is4() {
			bits += 96
		}
		for i := bits; i < 128; i++ {
			hi[i/8] |= 1 << (7 - i%8)
		}
		rs = append(rs, addrRange{lo, hi})
	}
	if len(rs) == 0 {
		return entries
	}
	sort.Slice(rs, func(i, j int) bool { return bytes.Compare(rs[i].lo[:], rs[j].lo[:]) < 0 })
	// Merge overlaps so a search finds the one candidate range.
	merged := rs[:1]
	for _, r := range rs[1:] {
		last := &merged[len(merged)-1]
		if bytes.Compare(r.lo[:], last.hi[:]) <= 0 {
			if bytes.Compare(r.hi[:], last.hi[:]) > 0 {
				last.hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	out := entries[:0:0]
	for _, e := range entries {
		s := e
		if i := strings.IndexByte(s, '/'); i >= 0 {
			s = s[:i]
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			out = append(out, e)
			continue
		}
		k := a.As16()
		i := sort.Search(len(merged), func(i int) bool { return bytes.Compare(merged[i].lo[:], k[:]) > 0 }) - 1
		if i >= 0 && bytes.Compare(k[:], merged[i].hi[:]) <= 0 {
			continue
		}
		out = append(out, e)
	}
	return out
}
