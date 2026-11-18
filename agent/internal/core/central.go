package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/captcha"
	"github.com/xmarthost/xmartguard/agent/internal/client"
	"github.com/xmarthost/xmartguard/agent/internal/firewall"
	"github.com/xmarthost/xmartguard/agent/internal/reputation"
	"github.com/xmarthost/xmartguard/agent/internal/store"
	"github.com/xmarthost/xmartguard/agent/internal/sysinfo"
	"github.com/xmarthost/xmartguard/agent/internal/waf"
)

// Central CAPTCHA: suspicious visitors of the protected login pages are
// sent to the portal's CAPTCHA page (captcha.xpguard.org). The portal checks
// the CAPTCHA (Cloudflare Turnstile) and tells this agent the address passed
// (captcha.pass); the WAF then lets it through for the configured time.
//
// Suspicious are addresses on the IPDB, addresses banned here in the last
// 7 days and addresses the WAF blocked 3 or more times in the last 24 hours.

// centralConfig is the fleet-wide setting from the portal (Overview »
// CAPTCHA page).
type centralConfig struct {
	Version int64  `json:"version"`
	Enabled bool   `json:"enabled"`
	URL     string `json:"url"`
	Minutes int    `json:"minutes"`
	// Mode "site": the check is shown on the websites' own addresses.
	Mode string `json:"mode"`
	// IPDBCaptcha: visitors on the IPDB get the check on websites instead of
	// a dropped connection (settings ipdb.captcha), set for the whole fleet
	// on the portal's CAPTCHA page; absent: each server keeps its own.
	IPDBCaptcha *bool `json:"ipdb_captcha,omitempty"`
}

const (
	kvCentralVersion = "central_captcha_version"
	kvCentralPass    = "central_captcha_pass" // JSON {ip: until unix}
	// The pages' last check results: the WAF rules an agent writes when it
	// starts (after an update) are the ones on disk, so a restart of the
	// agent does not restart the web server (it did, twice: once without
	// the pages, once when the 10-minute check found them working).
	kvCentralPages = "central_captcha_pages" // JSON {host_page, site_page}
)

type centralPages struct {
	HostPage string `json:"host_page"`
	HostFW   string `json:"host_fw"`
	SitePage bool   `json:"site_page"`
}

// loadCentralPages restores the pages' last check results.
func (a *Agent) loadCentralPages() {
	var p centralPages
	if json.Unmarshal([]byte(store.GetKV(a.DB, kvCentralPages)), &p) != nil {
		return
	}
	a.central.hostPage.Store(p.HostPage)
	a.central.hostFW.Store(p.HostFW)
	a.central.sitePage.Store(p.SitePage)
}

// saveCentralPages keeps the pages' check results when they changed.
func (a *Agent) saveCentralPages() {
	hp, _ := a.central.hostPage.Load().(string)
	fw, _ := a.central.hostFW.Load().(string)
	b, _ := json.Marshal(centralPages{HostPage: hp, HostFW: fw, SitePage: a.central.sitePage.Load()})
	if store.GetKV(a.DB, kvCentralPages) != string(b) {
		_ = store.SetKV(a.DB, kvCentralPages, string(b))
	}
}

// central holds the pass list and serialises WAF reloads for it.
type central struct {
	mu      sync.Mutex // pass list
	applyMu sync.Mutex // one WAF reload at a time
	gen     int64      // pass list changes
	applied int64      // last change a reload included
	// hostPage is the check's page on this server's hostname while its
	// self-test passes (hostname mode), "" otherwise; hostErr why not.
	hostPage atomic.Value // string
	hostErr  atomic.Value // string
	// hostFW is the hostname page for visitors the firewall sends to this
	// server (IPDB, bans): only while this server's CAPTCHA port presents a
	// valid certificate for the hostname (a self-signed one showed Firefox's
	// "Not Secure" warning); hostFWErr why not.
	hostFW    atomic.Value // string
	hostFWErr atomic.Value // string
	// sitePage: the check's page on every website's own address works
	// (site mode without a port); siteErr why not.
	sitePage atomic.Bool
	siteErr  atomic.Value // string
	// siteFails counts the site page's failed checks in a row: in use, it
	// goes out of use only after sitePageFailLimit of them, so one slow
	// answer does not change the WAF (each change restarts LiteSpeed).
	siteFails atomic.Int32
	// Login attacks: when each website last met the threshold (it stays
	// guarded loginAttackHold after), and a nudge for centralLoop after a
	// failed login (checked at once, not at the next minute).
	attackMu   sync.Mutex
	attackLast map[string]time.Time
	kick       chan struct{}
}

// hostPageURL is the working hostname page ("" when not in use).
func (a *Agent) hostPageURL() string {
	v, _ := a.central.hostPage.Load().(string)
	if v == "" || !captcha.HostnameWanted(a.Settings.Get()) {
		return ""
	}
	return v
}

// hostPageFWURL is the hostname page for visitors the firewall sends here.
func (a *Agent) hostPageFWURL() string {
	if a.hostPageURL() == "" {
		return ""
	}
	v, _ := a.central.hostFW.Load().(string)
	return v
}

// syncHostPage installs (or removes) the hostname page and tests it as a
// visitor's browser would reach it. It reports whether the page came into
// or went out of use (the WAF's redirect then changes). While it does not
// work, suspects go to the portal address: never to a broken page.
func (a *Agent) syncHostPage(ctx context.Context) bool {
	before, _ := a.central.hostPage.Load().(string)
	cur := a.Settings.Get()
	next, why := "", ""
	if captcha.HostnameWanted(cur) {
		host := captcha.ServerHostname()
		switch {
		case host == "":
			why = "the server hostname is not a full domain name"
		default:
			if err := captcha.InstallHostPage(cur.Captcha.CentralURL); err != nil {
				why = err.Error()
			} else if err := captcha.CheckHostPage(ctx, host, cur.Captcha.CentralURL, sysinfo.IPs()); err != nil {
				why = err.Error()
			} else {
				next = captcha.HostPageURL(host)
			}
		}
		if why != "" {
			a.Log.Warn("the CAPTCHA page on the server hostname does not work; visitors go to the portal address", "err", why)
		}
	} else {
		captcha.RemoveHostPage()
	}
	fw, fwWhy := "", ""
	if next != "" {
		if err := captcha.CheckOwnTLS(ctx, captcha.ServerHostname(), cur.Captcha.HTTPSPort); err != nil {
			fwWhy = err.Error()
			a.Log.Info("visitors the firewall sends to the CAPTCHA go to the portal address", "err", fwWhy)
		} else {
			fw = next
		}
	}
	a.central.hostFW.Store(fw)
	a.central.hostFWErr.Store(fwWhy)
	a.central.hostPage.Store(next)
	a.central.hostErr.Store(why)
	siteChanged := a.syncSitePage(ctx)
	a.saveCentralPages()
	return before != next || siteChanged
}

// syncSitePage sets up the check's page on every website's own address
// (site mode) and tests it on the server's hostname, which the alias
// serves like any website. Until the web server serves it (the alias is
// written by the next WAF apply, which reloads the web server), suspects
// keep going to the CAPTCHA port. It reports whether the page came into
// or went out of use.
func (a *Agent) syncSitePage(ctx context.Context) bool {
	before := a.central.sitePage.Load()
	cur := a.Settings.Get()
	ok, why := false, ""
	if captcha.SitePageWanted(cur) {
		host := captcha.ServerHostname()
		switch {
		case host == "":
			why = "the server hostname is not a full domain name"
		default:
			if err := captcha.InstallSitePage(cur.Captcha.CentralURL); err != nil {
				why = err.Error()
			} else if err := captcha.CheckSitePage(ctx, host, cur.Captcha.CentralURL, sysinfo.IPs()); err != nil {
				why = err.Error()
			} else {
				ok = true
			}
		}
		if why != "" {
			a.Log.Info("the CAPTCHA page on the websites' own address is not in use yet; passes wait for a web server reload", "err", why)
		}
	} else {
		captcha.RemoveSitePage()
	}
	if ok || !captcha.SitePageWanted(cur) {
		a.central.siteFails.Store(0)
	} else if before && a.central.siteFails.Add(1) < sitePageFailLimit {
		ok = true // still in use: one failed check is not enough
	}
	a.central.sitePage.Store(ok)
	a.central.siteErr.Store(why)
	return before != ok
}

// sitePageFailLimit failed checks in a row (10 minutes apart) take the site
// page out of use.
const sitePageFailLimit = 3

// siteAlias is the waf.Manager hook: the alias of the check's page on every
// website, wanted in site mode.
func (a *Agent) siteAlias() (string, bool) {
	cur := a.Settings.Get()
	if captcha.SitePageWanted(cur) {
		_ = captcha.InstallSitePage(cur.Captcha.CentralURL)
		return captcha.SiteAliasConf(), true
	}
	return captcha.SiteAliasOff, false
}

// centralWAF is the waf.Manager hook: nil when the central CAPTCHA is off
// or the login-page CAPTCHA already asks every visitor.
func (a *Agent) centralWAF() *waf.Central {
	cur := a.Settings.Get()
	c := cur.Captcha
	if !c.Central || c.CentralURL == "" || a.Cfg == nil || a.Cfg.ServerID == "" {
		return nil
	}
	// The login-page CAPTCHA for everyone uses the portal's page too.
	all := captcha.GateWanted(cur)
	w := &waf.Central{URL: c.CentralURL, ServerID: a.Cfg.ServerID, All: all, Pass: a.centralPassList()}
	page := a.central.sitePage.Load()
	if captcha.SiteWanted(cur) {
		if page {
			// On the website's own address without a port.
			w.SitePage = true
		} else {
			w.Site, w.Slots, w.HTTPSPort = true, a.sitePasses.Slots(time.Now()), c.HTTPSPort
		}
	}
	if page {
		// The page sets the pass cookie (captcha.sitepass) in every mode:
		// the WAF accepts it, no reload per pass.
		w.Slots = a.sitePasses.Slots(time.Now())
	}
	if !all {
		w.Suspects = a.centralSuspects()
		w.Sites = a.loginAttackSites()
		w.SiteLoginURLs = siteLoginURLs(cur.WAF.LoginURLs)
		if c.HostingLogin && a.HostNets != nil {
			w.Hosting, w.HostingNets, w.HostingExempt = true, a.HostNets.Nets(), a.hostingExempt()
			// Whitelisted countries are a full whitelist here too.
			if a.Firewall != nil {
				w.HostingNets = a.Firewall.WithoutWhitelistedCountries(w.HostingNets)
			}
		}
	}
	if !w.Site {
		w.HostPage = a.hostPageURL()
	}
	return w
}

// A website is under a password-guessing attack spread over many addresses
// when it had loginAttackFails failed logins from loginAttackAddrs
// addresses or more in loginAttackWindow: botnets and VPNs change address
// every few attempts, so no address reaches the ban threshold (seen: 22
// attempts from 6 addresses of one VPN in 3 minutes on websoulhost.com,
// none banned). Its login page then asks every visitor for the CAPTCHA,
// and keeps asking loginAttackHold after the threshold was last met: a
// window that only counted the last 30 minutes let the guard drop while
// the attack went on more slowly, and a new burst (16 attempts from 4
// addresses of Firefox's VPN in 73 seconds) was over before it came back.
// Two addresses are enough: Firefox's VPN moved to a second address of
// its own range once the first was banned at 10 attempts (primescopeusa.com:
// 15 attempts from 2 addresses in 2 minutes, never the CAPTCHA). The
// threshold of 10 failed logins keeps a visitor who mistypes a few times
// on two devices out of it, and the result is only the CAPTCHA on the
// login page.
const (
	loginAttackWindow = 15 * 60 // seconds
	loginAttackFails  = 10
	loginAttackAddrs  = 2
	loginAttackHold   = time.Hour
)

// failedLoginRules are the WAF rules that count failed logins on login
// pages (WordPress, the protected URLs); XML-RPC calls are not pages.
const failedLoginRules = "7700401, 7700405"

// loginAttackSites lists the websites under such an attack.
func (a *Agent) loginAttackSites() []string {
	rows, err := a.DB.Query(`SELECT host, ip FROM waf_events WHERE at >= ? AND rule_id IN (`+failedLoginRules+`)`, store.Now()-loginAttackWindow)
	if err != nil {
		return nil
	}
	defer rows.Close()
	fails := map[string]int{}
	addrs := map[string]map[string]bool{}
	for rows.Next() {
		var host, ip string
		if rows.Scan(&host, &ip) != nil {
			continue
		}
		h := strings.TrimPrefix(strings.ToLower(host), "www.")
		if i := strings.LastIndexByte(h, ':'); i >= 0 {
			h = h[:i]
		}
		fails[h]++
		if addrs[h] == nil {
			addrs[h] = map[string]bool{}
		}
		addrs[h][ip] = true
	}
	now := time.Now()
	a.central.attackMu.Lock()
	defer a.central.attackMu.Unlock()
	if a.central.attackLast == nil {
		a.central.attackLast = map[string]time.Time{}
	}
	for h, n := range fails {
		if n >= loginAttackFails && len(addrs[h]) >= loginAttackAddrs {
			a.central.attackLast[h] = now
		}
	}
	var out []string
	for h, t := range a.central.attackLast {
		if now.Sub(t) < loginAttackHold {
			out = append(out, h)
		} else {
			delete(a.central.attackLast, h)
		}
	}
	return waf.AttackSites(out)
}

// onLoginFailed nudges centralLoop to check for a login attack now.
func (a *Agent) onLoginFailed(_, _ string) {
	if a.central.kick == nil {
		return
	}
	select {
	case a.central.kick <- struct{}{}:
	default:
	}
}

// siteLoginURLs are the login pages gated on a website under attack: the
// WordPress login and the protected URLs, not xmlrpc.php (apps and
// Jetpack call it; it is no page to show a CAPTCHA on) or the Joomla and
// OpenCart admin scripts (every admin page of a logged-in admin).
func siteLoginURLs(urls []string) []string {
	skip := map[string]bool{"/xmlrpc.php": true, "/administrator/index.php": true, "/admin/index.php": true}
	var out []string
	for _, u := range urls {
		l := strings.TrimSuffix(strings.ToLower(u), "/")
		if skip[l] {
			continue
		}
		out = append(out, u)
	}
	// Not the WordPress admin folder (business200 lists /wp-admin): its
	// admin-ajax.php and admin-post.php serve every visitor's carts, forms
	// and searches, which the CAPTCHA would break for everyone.
	return waf.LoginPages(out)
}

// centralSuspects lists the addresses sent to the CAPTCHA.
func (a *Agent) centralSuspects() []string {
	set := map[string]bool{}
	if a.Firewall != nil && a.Settings.Get().IPDB.Enabled {
		for _, e := range a.Firewall.IPDBEntries() {
			set[e] = true
		}
	}
	now := store.Now()
	if rows, err := a.DB.Query(`SELECT DISTINCT ip FROM fw_events WHERE created_at >= ?`, now-7*86400); err == nil {
		for rows.Next() {
			var ip string
			if rows.Scan(&ip) == nil {
				set[ip] = true
			}
		}
		rows.Close()
	}
	if rows, err := a.DB.Query(`SELECT ip FROM waf_events WHERE at >= ? AND action LIKE 'Access denied%'
		AND NOT (rule_id BETWEEN 7700900 AND 7700919) GROUP BY ip HAVING count(*) >= 3`, now-86400); err == nil {
		for rows.Next() {
			var ip string
			if rows.Scan(&ip) == nil {
				set[ip] = true
			}
		}
		rows.Close()
	}
	// Three failed logins in the last hour: the next visit to a login page
	// asks for the CAPTCHA (before the ban threshold is reached).
	if rows, err := a.DB.Query(`SELECT ip FROM waf_events WHERE at >= ? AND rule_id IN (`+failedLoginRules+`)
		GROUP BY ip HAVING count(*) >= 3`, now-3600); err == nil {
		for rows.Next() {
			var ip string
			if rows.Scan(&ip) == nil {
				set[ip] = true
			}
		}
		rows.Close()
	}
	// Tor exit nodes when their visitors are to solve the CAPTCHA.
	if a.Tor != nil && a.torMode() == "captcha" {
		for _, ip := range a.Tor.Addrs() {
			set[ip] = true
		}
	}
	// Never the server itself, the portal, allowed addresses or trusted services.
	skip := map[string]bool{}
	for _, c := range a.allowedInbound() {
		skip[c] = true
	}
	// The protected addresses are read once for the whole list (100,000s
	// of IPDB entries): checked one by one they took up to 1.6 cores.
	protected := func(string) bool { return false }
	if a.Firewall != nil {
		protected = a.Firewall.ProtectedMatcher()
	}
	var out []string
	for ip := range set {
		if skip[ip] || !firewall.ValidAddr(ip) || protected(ip) {
			continue
		}
		out = append(out, ip)
	}
	// Whitelisted countries are a full whitelist: never sent to the check.
	if a.Firewall != nil {
		out = a.Firewall.WithoutWhitelistedCountries(out)
	}
	sort.Strings(out)
	return out
}

// allowedInbound are the firewall's allowed, ignored and passed inbound
// addresses.
func (a *Agent) allowedInbound() []string {
	var out []string
	if a.Firewall != nil {
		for _, kind := range []string{firewall.KindAllow, firewall.KindIgnore, firewall.KindTempAllow, firewall.KindCaptchaPass} {
			if rs, err := a.Firewall.List(kind); err == nil {
				for _, r := range rs {
					if r.Inbound() {
						out = append(out, r.CIDR)
					}
				}
			}
		}
	}
	return out
}

// hostingExempt are addresses of hosting networks that never get the
// login CAPTCHA for it: the server's own, the fleet's and the allowed ones.
func (a *Agent) hostingExempt() []string {
	out := a.allowedInbound()
	for _, f := range a.fleet() {
		if net.ParseIP(f.IP) != nil {
			out = append(out, f.IP)
		}
	}
	for _, ip := range a.Settings.Get().Reputation.IPs {
		if net.ParseIP(ip) != nil {
			out = append(out, ip)
		}
	}
	sort.Strings(out)
	return out
}

// hostNetsLoop reads the hosting networks daily; the central CAPTCHA's
// 10-minute check sees the new list and reloads the rules.
func (a *Agent) hostNetsLoop(ctx context.Context) {
	for {
		if a.Settings.Get().Captcha.HostingLogin && a.HostNets.Refresh(ctx) {
			a.Log.Info("hosting networks refreshed", "networks", len(a.HostNets.Nets()))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// centralPassMap reads the pass list, dropping expired entries.
func (a *Agent) centralPassMap() map[string]int64 {
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(store.GetKV(a.DB, kvCentralPass)), &m)
	now := time.Now().Unix()
	for ip, until := range m {
		if until <= now {
			delete(m, ip)
		}
	}
	return m
}

func (a *Agent) centralPassList() []string {
	a.central.mu.Lock()
	defer a.central.mu.Unlock()
	var out []string
	for ip := range a.centralPassMap() {
		out = append(out, ip)
	}
	sort.Strings(out)
	return out
}

// centralPass lets ip through the CAPTCHA for the configured time and
// reloads the WAF (one reload covers every pass added before it starts).
func (a *Agent) centralPass(ips ...string) error { return a.centralPassFor(0, ips...) }

// centralPassFor lets the addresses in for the given minutes, at most the
// configured time (0: the configured time). The portal asks for less when
// the check was the proof-of-work fallback, which a script can solve.
func (a *Agent) centralPassFor(minutes int, ips ...string) error {
	mine, err := a.centralPassRecord(minutes, ips...)
	if err != nil {
		return err
	}
	a.central.applyMu.Lock()
	defer a.central.applyMu.Unlock()
	if a.central.applied >= mine {
		return nil // a reload that started after this pass already ran
	}
	// Wait out the reload gap before taking the passes to write: the ones
	// that arrive meanwhile go out with this reload. Waiting inside the
	// reload instead left each of them a full gap behind the one before,
	// past the portal's 90 seconds ("could not confirm the check").
	if w := a.WAF.PassReloadWait(); w > 0 {
		time.Sleep(w)
	}
	a.central.mu.Lock()
	upTo := a.central.gen
	a.central.mu.Unlock()
	if err := a.WAF.Apply(); err != nil {
		return err
	}
	a.central.applied = upTo
	return nil
}

// centralPassRecord puts addresses on the pass list without a reload (the
// next reload writes it); it returns the list's generation.
func (a *Agent) centralPassRecord(minutes int, ips ...string) (int64, error) {
	for _, ip := range ips {
		if net.ParseIP(ip) == nil {
			return 0, fmt.Errorf("invalid address %q", ip)
		}
	}
	if conf := a.Settings.Get().Captcha.CentralMinutes; minutes <= 0 || minutes > conf {
		minutes = conf
	}
	a.central.mu.Lock()
	defer a.central.mu.Unlock()
	m := a.centralPassMap()
	for _, ip := range ips {
		m[net.ParseIP(ip).String()] = time.Now().Add(time.Duration(minutes) * time.Minute).Unix()
	}
	b, _ := json.Marshal(m)
	err := store.SetKV(a.DB, kvCentralPass, string(b))
	a.central.gen++
	return a.central.gen, err
}

// onPassCookie withdraws a pass-cookie value of the check on the website's
// address that a suspect sent without having been given it (one solved
// check shared with other addresses): the WAF is applied without it.
func (a *Agent) onPassCookie(ip string, slot int) {
	if !a.sitePasses.Used(ip, slot, time.Now()) {
		return
	}
	a.Log.Warn("CAPTCHA pass cookie sent from an address it was not given to: value withdrawn", "ip", ip, "slot", slot)
	// With the next reload the server makes anyway (at most two hours): a
	// reload of its own restarted LiteSpeed for every withdrawal (owner's
	// rule, 2026-11-07: no restarts that are not needed).
	a.sitePasses.ApplyWithdrawn(func() { // one apply for withdrawals close together
		if err := a.WAF.ApplyBackground(); err != nil {
			a.Log.Warn("WAF re-apply after withdrawing a CAPTCHA pass failed", "err", err)
		}
	})
}

// centralLiftBan lets a visitor that solved the portal's page through the
// firewall when it was sent there by a temporary ban or the IPDB (the
// firewall's CAPTCHA redirect): as solving the server's own page did.
// Permanent blocks stay.
func (a *Agent) centralLiftBan(ip string) {
	if a.Firewall == nil {
		return
	}
	banned := false
	if rs, err := a.Firewall.List(firewall.KindTempBan); err == nil {
		for _, r := range rs {
			if firewall.Contains(r.CIDR, ip) {
				banned = true
			}
		}
	}
	if !banned && a.Firewall.IPDB != nil && a.Settings.Get().IPDB.Enabled {
		if e, _ := a.Firewall.IPDB.Lookup(ip); e != "" {
			banned = true
		}
	}
	if !banned {
		return
	}
	// The portal's page says how long a solved check counts.
	c := a.Settings.Get().Captcha
	minutes := c.AllowMinutes
	if c.CentralMinutes > 0 {
		minutes = c.CentralMinutes
	}
	if err := a.Firewall.CaptchaSolved(ip, time.Duration(minutes)*time.Minute); err != nil {
		a.Log.Info("CAPTCHA solved but the address stays blocked", "ip", ip, "err", err)
	}
}

// hostedHere reports whether host (with or without www. and a port) is a
// website on the list of this server's domains. Without a list, nothing is.
func hostedHere(host string, domains map[string]string) bool {
	h := waf.NormHost(host)
	if h == "" {
		return false
	}
	// The server's own name: its cPanel, WHM and webmail ports are sent to
	// the CAPTCHA too (firewall.CaptchaHTTPSPorts), and /etc/userdomains
	// does not list it.
	if own, err := serverHostname(); err == nil && own != "" && h == strings.ToLower(strings.TrimSuffix(own, ".")) {
		return true
	}
	if len(domains) == 0 {
		return false
	}
	if _, ok := domains[h]; ok {
		return true
	}
	// www., and cPanel's service subdomains of a hosted domain.
	for _, p := range []string{"www.", "cpanel.", "webmail.", "whm.", "webdisk."} {
		if rest, cut := strings.CutPrefix(h, p); cut {
			if _, ok := domains[rest]; ok {
				return true
			}
		}
	}
	return false
}

// serverHostname is replaced in tests.
var serverHostname = os.Hostname

// lookupIP and localAddrs are replaced in tests.
var (
	lookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return net.DefaultResolver.LookupIP(ctx, "ip", host)
	}
	localAddrs = func() []net.IP {
		var out []net.IP
		addrs, _ := net.InterfaceAddrs()
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				out = append(out, n.IP)
			}
		}
		return out
	}
)

// siteHere reports whether host is a website on this server, for a
// visitor ip that solved the portal's CAPTCHA. With cPanel's domain list
// that list decides. Without one (other panels), the WAF must have sent ip
// to the CAPTCHA for host recently, or host must point at this server: so
// the CAPTCHA domain never sends anyone on to a site that is not hosted
// here (an open redirect that phishing mails could use).
func (a *Agent) siteHere(ip, host string) bool {
	if d := reputation.HostedDomains(UserDomainsPath); len(d) > 0 {
		return hostedHere(host, d)
	}
	h := waf.NormHost(host)
	if h == "" {
		return false
	}
	if ip != "" && waf.SentToCaptcha(ip, h) {
		return true
	}
	if net.ParseIP(h) != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupIP(ctx, h)
	if err != nil {
		return false
	}
	local := localAddrs()
	for _, x := range ips {
		for _, l := range local {
			if x.Equal(l) && !x.IsLoopback() {
				return true
			}
		}
	}
	return false
}

// applyCentralConfig makes the portal's setting this server's setting.
func (a *Agent) applyCentralConfig(ctx context.Context, c centralConfig) error {
	u, err := url.Parse(c.URL)
	if c.Enabled && (err != nil || u.Scheme != "https" || u.Host == "") {
		return fmt.Errorf("invalid CAPTCHA page address %q", c.URL)
	}
	mode := ""
	if c.Mode == "site" || c.Mode == "hostname" {
		mode = c.Mode
	}
	p := map[string]any{"captcha": map[string]any{
		"central": c.Enabled, "central_url": c.URL, "central_minutes": c.Minutes, "central_mode": mode}}
	if c.IPDBCaptcha != nil {
		p["ipdb"] = map[string]any{"captcha": *c.IPDBCaptcha}
	}
	patch, _ := json.Marshal(p)
	if _, err := a.setSettings(ctx, patch, ""); err != nil {
		return err
	}
	_ = store.SetKV(a.DB, kvCentralVersion, strconv.FormatInt(c.Version, 10))
	return nil
}

// pullCentralConfig fetches the portal's setting when it changed (servers
// that were offline when it was saved catch up here).
func (a *Agent) pullCentralConfig(ctx context.Context) {
	if a.AI == nil || a.AI.Portal == nil {
		return
	}
	cur, _ := strconv.ParseInt(store.GetKV(a.DB, kvCentralVersion), 10, 64)
	var r struct {
		Unchanged bool           `json:"unchanged"`
		Config    *centralConfig `json:"config"`
	}
	if err := a.AI.Portal.Post(ctx, "/api/agent/captcha/config", map[string]any{"version": cur}, &r); err != nil {
		a.Log.Debug("central CAPTCHA config not fetched", "err", err)
		return
	}
	if r.Unchanged || r.Config == nil {
		return
	}
	if err := a.applyCentralConfig(ctx, *r.Config); err != nil {
		a.Log.Warn("could not apply the portal's CAPTCHA page setting", "err", err)
	}
}

// centralLoop keeps the suspect list current: the WAF reloads when it
// changed (checked every 10 minutes), and the setting is re-fetched. A
// website coming under a login attack is checked every minute and applied
// at once: the attack would otherwise run 10 minutes unhindered.
func (a *Agent) centralLoop(ctx context.Context) {
	refresh := func(why string) {
		a.central.applyMu.Lock()
		if err := a.WAF.ApplyBackground(); err != nil {
			a.Log.Warn(why+" failed", "err", err)
		}
		a.central.applyMu.Unlock()
	}
	last, lastSites := time.Time{}, time.Time{}
	// The sites last logged: the reload for them waits for the reload gap,
	// and the same sites were logged every 20 seconds meanwhile.
	logged := ""
	for {
		if time.Since(last) >= 10*time.Minute {
			last = time.Now()
			a.pullCentralConfig(ctx)
			// The hostname page (hostname mode): tested every 10 minutes.
			if a.syncHostPage(ctx) || a.WAF.CentralChanged() {
				refresh("CAPTCHA list refresh")
			}
		} else if cur := a.Settings.Get(); cur.Captcha.Central && cur.Captcha.CentralURL != "" && !captcha.GateWanted(cur) {
			lastSites = time.Now()
			if sites := a.loginAttackSites(); a.WAF.CentralSitesAdded(sites) {
				if k := strings.Join(sites, ","); k != logged {
					logged = k
					a.Log.Info("login attack from many addresses: the CAPTCHA guards the website's login page", "sites", sites)
				}
				refresh("CAPTCHA for a website under a login attack")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		case <-a.central.kick:
			// A failed login: checked within seconds (at most every 10).
			if wait := 10*time.Second - time.Since(lastSites); wait > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(wait):
				}
			}
		}
	}
}

// centralHandlers are the portal's commands for the central CAPTCHA.
func (a *Agent) centralHandlers(h map[string]client.Handler) {
	h["captcha.central"] = func(ctx context.Context, p json.RawMessage) (any, error) {
		in, err := decode[centralConfig](p)
		if err != nil {
			return nil, err
		}
		if err := a.applyCentralConfig(ctx, in); err != nil {
			return nil, err
		}
		// Hostname mode: the page is set up and tested now, not at the next
		// 10-minute check; the WAF follows when its use changed.
		if a.syncHostPage(ctx) && a.WAF != nil {
			go func() {
				a.central.applyMu.Lock()
				defer a.central.applyMu.Unlock()
				if err := a.WAF.ApplyBackground(); err != nil {
					a.Log.Warn("CAPTCHA hostname page: WAF reload failed", "err", err)
				}
			}()
		}
		why, _ := a.central.hostErr.Load().(string)
		return map[string]any{"ok": true, "hostname_page": a.hostPageURL(), "hostname_error": why}, nil
	}
	// captcha.hostcheck: the portal's "Test" for the hostname page (CAPTCHA
	// page » Where the check opens): sets the page up and tests it as a
	// visitor's browser reaches it, in any mode. Outside hostname mode the
	// next 10-minute check removes the page again.
	h["captcha.hostcheck"] = func(ctx context.Context, _ json.RawMessage) (any, error) {
		cur := a.Settings.Get()
		if !cur.Captcha.Central || cur.Captcha.CentralURL == "" {
			return nil, errors.New("the portal's CAPTCHA page is not on for this server yet: save the CAPTCHA page first")
		}
		host := captcha.ServerHostname()
		res := map[string]any{"hostname": host, "ok": false, "in_use": a.hostPageURL() != "", "waf": cur.WAF.Enabled}
		if host == "" {
			res["error"] = "the server hostname is not a full domain name"
			return res, nil
		}
		res["url"] = captcha.HostPageURL(host)
		if err := captcha.InstallHostPage(cur.Captcha.CentralURL); err != nil {
			res["error"] = err.Error()
			return res, nil
		}
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		defer cancel()
		if err := captcha.CheckHostPage(cctx, host, cur.Captcha.CentralURL, sysinfo.IPs()); err != nil {
			res["error"] = err.Error()
			return res, nil
		}
		res["ok"] = true
		// Visitors the firewall sends here (IPDB, bans) reach the page on this
		// server's CAPTCHA port: its certificate for the hostname.
		if err := captcha.CheckOwnTLS(cctx, host, cur.Captcha.HTTPSPort); err != nil {
			res["firewall_error"] = err.Error()
		} else {
			res["firewall_ok"] = true
		}
		return res, nil
	}
	// captcha.host: may the CAPTCHA page name host (a website here that sent
	// ip to it)? Asked before the page shows a site's name.
	h["captcha.host"] = func(_ context.Context, p json.RawMessage) (any, error) {
		in, err := decode[struct {
			IP   string `json:"ip"`
			Host string `json:"host"`
		}](p)
		if err != nil {
			return nil, err
		}
		return map[string]any{"hosted": a.siteHere(in.IP, in.Host)}, nil
	}
	// captcha.pass: a visitor solved the CAPTCHA page for ip on host.
	h["captcha.pass"] = func(_ context.Context, p json.RawMessage) (any, error) {
		in, err := decode[struct {
			IP   string `json:"ip"`
			Host string `json:"host"`
			// Also: the address the visitor solved the check from. Mobile
			// networks (CGNAT) reach different sites from different
			// addresses: without it the next request to the site can come
			// from an address that is still sent to the check, again and
			// again.
			Also string `json:"also"`
			// Minutes: a shorter pass than configured (0: as configured).
			Minutes int `json:"minutes"`
		}](p)
		if err != nil {
			return nil, err
		}
		if !a.siteHere(in.IP, in.Host) {
			return nil, fmt.Errorf("%s is not a website on this server", in.Host)
		}
		// Banned for attacking after an earlier solved check, or
		// blacklisted: solving again does not let it in.
		if a.Firewall != nil {
			if err := a.Firewall.PassRefused(in.IP); err != nil {
				return nil, err
			}
		}
		ips := []string{in.IP}
		if in.Also != "" && in.Also != in.IP && net.ParseIP(in.Also) != nil {
			ips = append(ips, in.Also)
		}
		// Solved again while already let in: the reload for the first
		// pass has not reached the visitor yet (see RefreshPasses).
		again := false
		if ip := net.ParseIP(in.IP); ip != nil {
			a.central.mu.Lock()
			_, again = a.centralPassMap()[ip.String()]
			a.central.mu.Unlock()
		}
		if err := a.centralPassFor(in.Minutes, ips...); err != nil {
			return nil, err
		}
		if again {
			if err := a.WAF.RefreshPasses(); err != nil {
				a.Log.Warn("reload for a repeated CAPTCHA pass failed", "err", err)
			}
		}
		for _, ip := range ips {
			a.centralLiftBan(ip)
		}
		minutes := a.Settings.Get().Captcha.CentralMinutes
		if in.Minutes > 0 && in.Minutes < minutes {
			minutes = in.Minutes
		}
		return map[string]any{"ok": true, "minutes": minutes}, nil
	}
	// captcha.sitepass: the visitor solved the portal's check framed by the
	// page on the website's own address (site mode without a port). The
	// answer is a pass-cookie value the page sets on the website: the
	// visitor is back at once. The pass list (captcha.pass) needs a web
	// server reload first, 55 seconds on business400 (2026-11-06).
	h["captcha.sitepass"] = func(_ context.Context, p json.RawMessage) (any, error) {
		in, err := decode[struct {
			IP      string `json:"ip"`
			Host    string `json:"host"`
			Also    string `json:"also"`
			Minutes int    `json:"minutes"`
		}](p)
		if err != nil {
			return nil, err
		}
		if !captcha.SitePageWanted(a.Settings.Get()) || !a.central.sitePage.Load() {
			return nil, errors.New("the check's page on the websites' own address is not in use on this server")
		}
		if !a.siteHere(in.IP, in.Host) {
			return nil, fmt.Errorf("%s is not a website on this server", in.Host)
		}
		if a.Firewall != nil {
			if err := a.Firewall.PassRefused(in.IP); err != nil {
				return nil, err
			}
		}
		ips := []string{in.IP}
		if in.Also != "" && in.Also != in.IP && net.ParseIP(in.Also) != nil {
			ips = append(ips, in.Also)
		}
		tok := a.sitePasses.GiveAll(time.Now(), ips...)
		if tok == "" {
			return nil, errors.New("no pass could be given")
		}
		// The firewall lets a banned or IPDB-listed visitor in at once (an
		// address set, no reload); the pass list follows with the next
		// reload the server makes anyway.
		a.centralPassRecord(in.Minutes, ips...)
		for _, ip := range ips {
			a.centralLiftBan(ip)
		}
		minutes := a.Settings.Get().Captcha.CentralMinutes
		if in.Minutes > 0 && in.Minutes < minutes {
			minutes = in.Minutes
		}
		if minutes <= 0 {
			minutes = 720
		}
		a.Log.Info("captcha solved on the website's page", "ip", in.IP, "host", in.Host)
		return map[string]any{"ok": true, "cookie": captcha.GateCookie, "value": tok, "minutes": minutes}, nil
	}
	// captcha.ticket: the visitor solved the portal's check shown on the
	// website's own address. The page there trades the ticket for the pass
	// cookie: no web server reload, so the visitor is back at once.
	h["captcha.ticket"] = func(_ context.Context, p json.RawMessage) (any, error) {
		in, err := decode[struct {
			IP    string `json:"ip"`
			Host  string `json:"host"`
			Nonce string `json:"nonce"`
		}](p)
		if err != nil {
			return nil, err
		}
		if !captcha.SiteWanted(a.Settings.Get()) {
			return nil, errors.New("the check is not shown on the websites' own addresses on this server")
		}
		if !a.siteHere(in.IP, in.Host) {
			return nil, fmt.Errorf("%s is not a website on this server", in.Host)
		}
		if a.Firewall != nil {
			if err := a.Firewall.PassRefused(in.IP); err != nil {
				return nil, err
			}
		}
		if !a.Captcha.AddTicket(in.Nonce, in.IP) {
			return nil, errors.New("invalid ticket")
		}
		return map[string]any{"ok": true}, nil
	}
}
