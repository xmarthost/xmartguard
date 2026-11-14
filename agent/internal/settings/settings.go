// Package settings holds the agent's security policy. It lives on the server
// (/etc/xpguard/settings.json) so protection keeps working when the portal
// is unreachable; the portal reads and writes it through agent commands.
package settings

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	_ "time/tzdata" // schedule time zones even without system zoneinfo

	"github.com/xmarthost/xmartguard/agent/internal/config"
)

// Action values for detections.
const (
	ActionNotify     = "notify"
	ActionQuarantine = "quarantine"
	ActionDisable    = "disable"
)

// ScanSchedule: when a scheduled scan runs, in the scanner's ScheduleTZ.
type ScanSchedule struct {
	Enabled  bool   `json:"enabled"`
	Every    string `json:"every"`     // "weekly" or "monthly"
	Weekday  int    `json:"weekday"`   // weekly: 0 Sunday ... 6 Saturday
	MonthDay int    `json:"month_day"` // monthly: 1-28
	Time     string `json:"time"`      // "HH:MM"
}

type Scanner struct {
	Enabled          bool   `json:"enabled"`
	Realtime         bool   `json:"realtime"`
	VirusAction      string `json:"virus_action"`
	SuspiciousAction string `json:"suspicious_action"`
	BinaryAction     string `json:"binary_action"`
	DailyScan        bool   `json:"daily_scan"`
	WeeklyScan       bool   `json:"weekly_scan"`
	// RulesSweep checks, once per set of new detection rules, the files
	// those rules are about (scanner.HintSweep). Off by default (owner,
	// 2026-11-14): the 2026-11-14 rules were swept once on every server;
	// new rules reach files through realtime, the nightly and weekly
	// scans and manual scans. Turned on, the sweep starts within 15
	// minutes.
	RulesSweep bool `json:"rules_sweep"`
	// RealtimeWholeFS watches whole filesystems in realtime (fanotify,
	// kernel 5.9+): every folder, any number of them. On by default; off
	// keeps inotify watches and the sweep alone.
	RealtimeWholeFS bool `json:"realtime_whole_fs"`
	// FullSchedule is a full scan of every account on a day and time the
	// administrator chooses, every week or every month. Off by default
	// (owner, 2026-11-14).
	FullSchedule ScanSchedule `json:"full_schedule"`
	// ScheduleVersion 1 (0.24.73) turned the weekly scan off; the owner
	// wanted only the new full-scan schedule, the daily + weekly scans of
	// changed files stay as they were. Version 2 (0.24.74) turns it back on
	// where version 1 turned it off.
	ScheduleVersion int `json:"schedule_version"`
	// ScheduleTZ is the time zone of the nightly scans (daily after
	// midnight, weekly after midnight on Sunday); "" is Asia/Karachi.
	ScheduleTZ     string   `json:"schedule_tz"`
	MaxFileSizeMB  int      `json:"max_file_size_mb"`
	WhitelistUsers []string `json:"whitelist_users"`
	WhitelistPaths []string `json:"whitelist_paths"`
	BlacklistNames []string `json:"blacklist_names"`
	// ListDefaults is the version of the built-in whitelist/blacklist
	// entries already added; they are added once, so an entry the
	// administrator removes stays removed.
	ListDefaults int `json:"list_defaults"`
	// DeleteSymlinks removes symbolic links that point outside the owner's
	// home (a common way to read other accounts' files).
	DeleteSymlinks bool `json:"delete_symlinks"`
	// AutoClean removes injected code from infected files when the rest of
	// the file is legitimate, instead of quarantining the whole file.
	AutoClean bool `json:"auto_clean"`
	// Feeds adds public malware signatures the portal collects (Linux
	// Malware Detect MD5/hex, web shell YARA rules).
	Feeds bool `json:"feeds"`
	// ClamAV matches ClamAV-format signature databases inside the agent (no
	// clamd/clamscan process): databases of an installed ClamAV (freshclam
	// keeps them current) and the subscription URLs below.
	ClamAV bool `json:"clamav"`
	// ClamAVURLs: one database URL per line (.ndb/.hdb/.hsb/.ldb or a
	// .cvd/.cld), e.g. a commercial PHP signature subscription. May hold a
	// license key, so it is masked in the portal.
	ClamAVURLs string `json:"clamav_urls"`
	// WPCoreRepair replaces an infected WordPress core file with the
	// official file of the site's WordPress version (verified against the
	// official checksum); the infected copy stays in quarantine.
	WPCoreRepair bool `json:"wp_core_repair"`
	// Trim removes only the injected code the AI scanner located (for
	// example a backdoor added to the top of a legitimate plugin file) and
	// keeps the site running, instead of quarantining the whole file. The
	// original is kept in quarantine; nothing is changed when the result
	// does not pass a syntax check and a rescan.
	Trim bool `json:"trim"`
	// TrimMaxPercent is the largest share of a file Trim may remove.
	TrimMaxPercent int `json:"trim_max_percent"`
	// TrimVersion 1: the default limit went from 20% to 50% (owner,
	// 2026-11-13); a saved 20 (the old default) was raised once. Versions
	// are 0 in Defaults: a saved file without the field is loaded over the
	// defaults, so a default of 1 skipped the change on every existing
	// server (fixed in 0.24.73).
	TrimVersion int `json:"trim_version"`
	// UserScans lets cPanel users start scans of their own home.
	UserScans bool `json:"user_scans"`
	// YARA also runs YARA rules from /etc/xpguard/yara when yara is installed.
	YARA bool `json:"yara"`
	// DBWhitelist lists database-scanner signature ids to ignore.
	DBWhitelist []Exclusion `json:"db_whitelist"`
	// KeepDays is how long logs are kept.
	KeepDays int `json:"keep_days"`
	// QuarantineDays is how long quarantined files are kept before they are
	// deleted (7 by default, the owner's choice: a week is enough to
	// restore a false positive, and a million quarantined files filled
	// the disks).
	QuarantineDays int `json:"quarantine_days"`
	// ScanSpeed sets how many threads a scan uses: "auto" (the default:
	// as many as the CPU time the rest of the server leaves free allows,
	// from one up to half of the CPUs, at most 8), "low" (one) or "fast"
	// (half of the CPUs, at most 8). Scan threads always run at the lowest
	// CPU and disk priority and pause while the server is overloaded.
	ScanSpeed string `json:"scan_speed"`
}

// Exclusion is an ignored id with the reason an admin gave.
type Exclusion struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

type Firewall struct {
	Enabled          bool     `json:"enabled"`
	Provider         string   `json:"provider"` // iptables (default) | nftables
	BruteForce       bool     `json:"bruteforce"`
	BFThreshold      int      `json:"bf_threshold"`
	BFWindowMinutes  int      `json:"bf_window_minutes"`
	BanMinutes       int      `json:"ban_minutes"`
	DoS              bool     `json:"dos"`
	DoSThreshold     int      `json:"dos_threshold"` // new connections per minute per IP
	BlockedCountries []string `json:"blocked_countries"`
	AllowedCountries []string `json:"allowed_countries"`
	// LogBlocked samples dropped connections for the live monitors.
	LogBlocked bool `json:"log_blocked"`
	// IgnoredCountries are the whitelisted countries: never blocked by any
	// firewall rule (the WAF and its CAPTCHA still apply).
	IgnoredCountries []string `json:"ignored_countries"`
	// DDNS hostnames are resolved every few minutes and allowed.
	DDNS []string `json:"ddns"`
	// ExcludedJails are Intrusion Defense (log watcher) rules turned off.
	ExcludedJails []string `json:"excluded_jails"`
	// WAFBan temporarily bans addresses that trigger the WAF repeatedly.
	WAFBan          bool `json:"waf_ban"`
	WAFBanThreshold int  `json:"waf_ban_threshold"` // WAF blocks within the brute-force window
	// Captcha lets people behind a temporarily banned address unblock
	// themselves by solving a CAPTCHA (web traffic only).
	Captcha bool `json:"captcha"`
	// TrustedServices exempts search engine crawlers, uptime monitors, CDN
	// and payment callbacks from every block; TrustedDisabled lists the
	// service ids turned off.
	TrustedServices bool     `json:"trusted_services"`
	TrustedDisabled []string `json:"trusted_disabled"`
	// TrustedCustom are the administrator's own trusted addresses (set
	// for all servers in the portal: Overview » Trusted Services).
	TrustedCustom []string `json:"trusted_custom"`
	// PortFilter restricts traffic to the listed ports.
	PortFilter bool   `json:"port_filter"`
	TCPIn      string `json:"tcp_in"`
	UDPIn      string `json:"udp_in"`
	TCPOut     string `json:"tcp_out"`
	UDPOut     string `json:"udp_out"`
}

// Captcha configures the page banned visitors see.
type Captcha struct {
	// Provider is builtin (no third party), turnstile (Cloudflare) or recaptcha (Google v2).
	Provider     string `json:"provider"`
	SiteKey      string `json:"site_key"`
	SecretKey    string `json:"secret_key"`
	AllowMinutes int    `json:"allow_minutes"` // how long a solved CAPTCHA allows the address
	HTTPPort     int    `json:"http_port"`
	HTTPSPort    int    `json:"https_port"`
	// LoginGate shows the CAPTCHA to every visitor of the protected login
	// URLs (Settings » WAF » Captcha Protected URLs) before the login page;
	// the rest of the website is not affected.
	LoginGate bool `json:"login_gate"`
	// HostingLogin sends visitors of the login pages from hosting, cloud
	// and VPS networks to the central CAPTCHA (stolen passwords are used
	// from rented servers; owners log in from homes, offices and phones).
	HostingLogin bool `json:"hosting_login"`
	// Central sends suspicious visitors of the protected login URLs (IPDB,
	// recent bans, repeated WAF blocks) to the portal's CAPTCHA page
	// (CentralURL); solving it lets the address in for CentralMinutes. Set
	// fleet-wide in the portal (Overview » CAPTCHA page).
	Central        bool   `json:"central"`
	CentralURL     string `json:"central_url"`
	CentralMinutes int    `json:"central_minutes"`
	// CentralMode is where the portal's check is shown: "" on the portal's
	// CAPTCHA domain, "site" on the website's own address (this server's
	// CAPTCHA port, the check in a full-page frame). A pass on the
	// website's address is a cookie: the web server is not reloaded.
	CentralMode string `json:"central_mode"`
}

// AI gives files a second opinion ("AI scanner"): the agent sends files to
// the portal, which asks the AI APIs configured there (Gemini, Groq,
// OpenRouter, ...) with automatic failover between keys, and shares every
// verdict with all linked servers. Its verdict is a comment; there is no
// offline model since 0.23.8.
type AI struct {
	Enabled  bool   `json:"enabled"`
	Provider string `json:"provider"` // portal (the only one since 0.23.8)
	// Scope is what the portal AI checks: "suspicious" findings only, or
	// "all" new and changed code files (to learn from them).
	Scope string `json:"scope"`
	// MaxPerHour caps files sent to the portal per hour (scope "all").
	MaxPerHour int `json:"max_per_hour"`
	// MaxKB caps how much of a file is sent (the excerpt keeps the
	// suspicious parts; long encoded strings are shortened).
	MaxKB int `json:"max_kb"`
	// Act lets a "malicious" verdict apply the virus action; otherwise the
	// verdict is only shown.
	Act bool `json:"act"`
	// RestoreClean is kept for old settings files and has no effect since
	// 0.23.8: the AI never restores a file; its clean verdict is advice and
	// an administrator restores.
	RestoreClean bool `json:"restore_clean"`
	// Learn uses the fleet's shared knowledge: files an administrator
	// marked malicious (on any server) are detected here at once.
	Learn bool `json:"learn"`
}

// ProcessMonitor looks for malicious processes running under users.
type ProcessMonitor struct {
	Enabled          bool     `json:"enabled"`
	Kill             bool     `json:"kill"`
	WhitelistUsers   []string `json:"whitelist_users"`
	WhitelistStrings []string `json:"whitelist_strings"`
}

// CronMonitor checks user crontabs for malicious entries.
type CronMonitor struct {
	Enabled bool `json:"enabled"`
	// Disable comments malicious lines out of the user's crontab (like
	// cPGuard); off = alert only.
	Disable        bool     `json:"disable"`
	WhitelistUsers []string `json:"whitelist_users"`
}

// Rootkit runs rkhunter (when installed) every week.
type Rootkit struct {
	Enabled bool `json:"enabled"`
}

type Reputation struct {
	Enabled       bool     `json:"enabled"`
	IPs           []string `json:"ips"` // empty = all server IPs
	RBLs          []string `json:"rbls"`
	IntervalHours int      `json:"interval_hours"`
	// EximRBLs switches on the inbound mail blocklists in cPanel's Exim
	// (Spamhaus ZEN, SpamCop and the extra ones xPGuard adds) that answer
	// correctly from this server's DNS resolver.
	EximRBLs bool `json:"exim_rbls"`
	// PhishingFilter tags incoming mail that pretends to come from cPanel
	// or Webmail and asks the reader to log in or verify ("[PHISHING
	// WARNING]" in the subject).
	PhishingFilter bool `json:"phishing_filter"`
	// SpamhausDQSKey is a free Spamhaus Data Query Service key: Spamhaus
	// answers it through public resolvers (8.8.8.8), where zen.spamhaus.org
	// is refused.
	SpamhausDQSKey string `json:"spamhaus_dqs_key,omitempty"`
}

// WAF is xPGuard's ModSecurity rule set for Apache/LiteSpeed.
type WAF struct {
	Enabled        bool     `json:"enabled"`
	UploadScan     bool     `json:"upload_scan"`     // scan uploaded files with the malware engine
	SensitiveFiles bool     `json:"sensitive_files"` // .env, .git, backups, logs
	WordPress      bool     `json:"wordpress"`       // WordPress hardening
	BadBots        bool     `json:"bad_bots"`        // vulnerability scanners and abusive tools
	SEOBots        bool     `json:"seo_bots"`        // aggressive SEO crawlers
	AIBots         bool     `json:"ai_bots"`         // AI training crawlers
	CustomBots     []string `json:"custom_bots"`     // extra User-Agent fragments to block
	BruteForce     bool     `json:"bruteforce"`      // ban IPs with repeated failed CMS logins
	BFThreshold    int      `json:"bf_threshold"`
	BFWindowMin    int      `json:"bf_window_minutes"`
	DisabledRules  []int    `json:"disabled_rules"` // any ModSecurity rule id, ours or a vendor's
	WhitelistIPs   []string `json:"whitelist_ips"`  // never inspected by our rules
	// LoginURLs are the login pages whose failed attempts count toward bans.
	LoginURLs []string `json:"login_urls"`
	// Webshell blocks requests to known web shell file names and parameters.
	Webshell bool `json:"webshell"`
	// Generic blocks attacks on any website: PHP in static, hidden and
	// repeated folders, double-encoded path traversal.
	Generic bool `json:"generic"`
	// VirtualPatches block known vulnerabilities of popular plugins.
	VirtualPatches bool `json:"virtual_patches"`
	// IPDBPost blocks POST requests (logins, forms, uploads) from
	// addresses on the IPDB, also when the firewall lets them through
	// (behind a CDN, or with the IPDB off in the firewall).
	IPDBPost bool `json:"ipdb_post"`
	// TorAction handles visitors from Tor exit nodes: "off", "captcha"
	// (login pages ask the CAPTCHA page), "post" (POST requests blocked)
	// or "block" (every request blocked).
	TorAction string `json:"tor_action"`
	// BlockPHPUpload rejects any uploaded file with a PHP extension.
	BlockPHPUpload bool `json:"block_php_upload"`
	// WhitelistDomains are websites our rules never inspect.
	WhitelistDomains []string `json:"whitelist_domains"`
	// BotBlocker blocks requests whose User-Agent contains an entry of
	// BotList (editable; starts with DefaultBotList).
	BotBlocker bool     `json:"bot_blocker"`
	BotList    []string `json:"bot_list"`
	// ProxyIPCheck blocks blacklisted visitors behind a CDN or proxy
	// (Cloudflare): their real address comes from CF-Connecting-IP /
	// X-Forwarded-For when the request arrives from the proxy's network.
	ProxyIPCheck bool `json:"proxy_ip_check"`
	// RuleExclusions switch single rules (ours, the OWASP CRS or a vendor's)
	// off for one website or path only, for false positives that should not
	// turn the rule off everywhere.
	RuleExclusions []RuleExclusion `json:"rule_exclusions"`
	// AutoExclusions: false positives found in the WAF log are listed for an
	// administrator to approve ("suggest") or not looked for ("off"). The
	// old "auto" (switched off without asking) reads as "suggest".
	AutoExclusions string `json:"auto_exclusions"`
	// Level is how strict the WAF is: "low" (only clear attacks: OWASP CRS
	// threshold 20, no IPDB/Tor POST blocks), "normal" (threshold 10;
	// logged-in WordPress users saving their site are never blocked by the
	// CRS) or "strict" (threshold from WAF Rule Sets, usually 5).
	Level string `json:"level"`
}

// RuleExclusion switches rule Rule off for requests to Domain (any website
// when empty; "*.example.com" for its subdomains) whose path starts with
// Path (any path when empty).
type RuleExclusion struct {
	Rule   int    `json:"rule"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
	Note   string `json:"note,omitempty"`
}

var (
	reExclDomain = regexp.MustCompile(`^(?:\*\.)?[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$`)
	reExclPath   = regexp.MustCompile(`^/[A-Za-z0-9._~/-]*$`)
)

var reLoginURL = regexp.MustCompile(`^/[A-Za-z0-9._~%/-]{1,200}$`)

// ValidLoginURL reports a login page path usable in the WAF rules.
func ValidLoginURL(u string) bool { return reLoginURL.MatchString(u) }

// ValidAddr reports an IP address or network.
func ValidAddr(a string) bool {
	if net.ParseIP(a) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(a)
	return err == nil
}

// ValidDomain reports a website name usable in an exclusion
// ("*.example.com" for its subdomains).
func ValidDomain(d string) bool {
	return reExclDomain.MatchString(d) && net.ParseIP(strings.TrimPrefix(d, "*.")) == nil
}

// MaxRuleExclusions keeps the rendered rules small.
const MaxRuleExclusions = 200

// CleanExclusions drops invalid and duplicate exclusions.
func CleanExclusions(in []RuleExclusion) []RuleExclusion {
	out := []RuleExclusion{}
	seen := map[string]bool{}
	for _, e := range in {
		e.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(e.Domain)), ".")
		e.Domain = strings.TrimPrefix(strings.TrimPrefix(e.Domain, "https://"), "http://")
		e.Path = strings.TrimSpace(e.Path)
		e.Note = strings.TrimSpace(e.Note)
		if len(e.Note) > 200 {
			e.Note = e.Note[:200]
		}
		if e.Rule <= 0 || e.Rule > 99999999 || (e.Domain != "" && !ValidDomain(e.Domain)) || len(e.Path) > 200 || (e.Path != "" && !reExclPath.MatchString(e.Path)) {
			continue
		}
		if e.Path == "/" {
			e.Path = ""
		}
		k := fmt.Sprintf("%d|%s|%s", e.Rule, e.Domain, e.Path)
		if seen[k] || len(out) >= MaxRuleExclusions {
			continue
		}
		seen[k] = true
		out = append(out, e)
	}
	return out
}

// DefaultBotList is the Bad Bot blocker's starting list: crawlers, scrapers
// and tools hosting companies commonly refuse. Matched case-insensitively
// as part of the User-Agent.
var DefaultBotList = []string{"AhrefsBot", "Anonymizer", "Attributor", "Bandit", "BatchFTP", "Bigfoot", "Black.Hole",
	"Bork-edition", "DataCha0s", "Deepnet Explorer", "desktopsmiley", "DigExt", "feedfinder", "gamingharbor", "heritrix",
	"ia_archiver", "Indy Library", "Jakarta", "juicyaccess", "larbin", "linkdex", "Missigua", "MRSPUTNIK", "Nutch",
	"panscient", "plaNETWORK", "Snapbot", "TinEye", "TwengaBot", "Twitturly", "Viewzi",
	"WebCapture", "YebolBot", "MJ12bot", "masscan", "RSSingBot", "Scanbot", "betaBot", "DotBot",
	"SemrushBot", "FeedFetcher", "seoscanners.net", "Moreover", "ltx71", "inboundlinks.win", "sitebot"}

// retiredBots were in the starting list once and are taken out of saved
// lists: real search engines (Yandex, Baidu, Sogou) and parts of a
// User-Agent so short that ordinary browsers matched ("XX", "User-Agent").
var retiredBots = map[string]bool{"yandex": true, "baidu": true, "sogou": true, "xx": true, "user-agent": true}

// browserUAs are ordinary browsers' User-Agents. The Bad Bot blocker
// matches its entries anywhere in the User-Agent, so an entry found in
// one of these (or shorter than 4 letters) would block real visitors.
var browserUAs = strings.ToLower(strings.Join([]string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 Edg/129.0.0.0",
	"Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (iPad; CPU OS 17_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/129.0.6668.69 Mobile/15E148 Safari/604.1",
	"Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/26.0 Chrome/122.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.6 Safari/605.1.15",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36 OPR/114.0.0.0",
}, "\n"))

func usableBotName(b string) bool {
	b = strings.ToLower(strings.TrimSpace(b))
	return len(b) >= 4 && !strings.Contains(browserUAs, b)
}

// SEOCrawlers are the aggressive SEO crawlers of the older "Block SEO
// crawlers" switch; they now live in the Bad Bot blocker list.
var SEOCrawlers = []string{"ahrefsbot", "semrushbot", "mj12bot", "dotbot", "blexbot", "petalbot", "dataforseobot",
	"serpstatbot", "megaindex", "barkrowler", "seekportbot", "linkpadbot", "seznambot", "zoominfobot"}

// foldUnique trims and drops empty and case-insensitive duplicate entries.
func foldUnique(l []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, v := range l {
		v = strings.TrimSpace(v)
		k := strings.ToLower(v)
		if v == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, v)
	}
	return out
}

// CMS controls WordPress/Joomla/OpenCart monitoring.
type CMS struct {
	Enabled       bool `json:"enabled"`
	CoreCheck     bool `json:"core_check"` // verify WordPress core files against official checksums
	DBScan        bool `json:"db_scan"`    // scan WordPress databases for injected code
	IntervalHours int  `json:"interval_hours"`
	// ScheduleVersion: 1 = scheduled checks run at night (3:00-6:00) every
	// IntervalHours (72 = every 3 days by default).
	ScheduleVersion int `json:"schedule_version"`
	// Vulns looks plugins, themes and core up in a public vulnerability
	// database (wpvulnerability.net, no key needed).
	Vulns bool `json:"vulns"`
	// AutoUpdate updates vulnerable components that meet the conditions.
	AutoUpdate       bool     `json:"auto_update"`
	AutoUpdateCVSS   float64  `json:"auto_update_cvss"`  // only if a vulnerability scores above this (0 = any)
	AutoUpdateDays   int      `json:"auto_update_days"`  // only if the fix was released more than N days ago (0 = any)
	BlacklistPlugins []string `json:"blacklist_plugins"` // deactivated automatically
	ExcludeUsers     []string `json:"exclude_users"`     // never patched automatically
	// Rapid acts on new vulnerabilities from the portal's feed within hours
	// (update, else shield the plugin folder, else deactivate a critical
	// one), without waiting for the next full scan.
	Rapid           bool    `json:"rapid"`
	RapidCVSS       float64 `json:"rapid_cvss"`       // from this score (unscored ones too)
	RapidDeactivate bool    `json:"rapid_deactivate"` // deactivate a critical (9+) plugin no update fixes
	WPCron          bool    `json:"wp_cron"`          // replace wp-cron.php page loads with a real cron job
	WPCronHours     int     `json:"wp_cron_hours"`
}

// OSM is the Outgoing Spam Monitor (Exim).
type OSM struct {
	Enabled          bool     `json:"enabled"`
	PerMinute        int      `json:"per_minute"` // messages per sender per minute
	PerHour          int      `json:"per_hour"`   // messages per sender per hour
	Action           string   `json:"action"`     // notify | hold | suspend (cPanel outgoing mail)
	CheckSubjects    bool     `json:"check_subjects"`
	SpamPatterns     []string `json:"spam_patterns"` // subject fragments (case-insensitive)
	WhitelistSenders []string `json:"whitelist_senders"`
	WhitelistIPs     []string `json:"whitelist_ips"`
	WhitelistPaths   []string `json:"whitelist_paths"` // script directories (cwd prefixes)
}

// AutoSuspend suspends cPanel accounts that keep getting infected.
type AutoSuspend struct {
	Enabled      bool     `json:"enabled"`
	Detections   int      `json:"detections"`   // malware detections...
	WindowHours  int      `json:"window_hours"` // ...within this many hours
	ExcludeUsers []string `json:"exclude_users"`
	// OnDomainBlacklist suspends accounts whose domain is blacklisted.
	OnDomainBlacklist bool     `json:"on_domain_blacklist"`
	WhitelistDomains  []string `json:"whitelist_domains"`
}

// ValidSafeBrowsingKey accepts "" or a plausible Google API key.
func ValidSafeBrowsingKey(k string) bool {
	return len(k) <= 200 && !strings.ContainsAny(k, " \t\n/?&")
}

// DomainReputation checks hosted domains against domain blocklists.
type DomainReputation struct {
	Enabled         bool   `json:"enabled"`
	IntervalHours   int    `json:"interval_hours"`
	SafeBrowsingKey string `json:"safe_browsing_key"` // optional Google Safe Browsing API key
}

// IPDB is the portal-wide shared blocklist: servers report attackers they
// ban, the portal aggregates the reports and distributes a list that every
// server drops at the firewall.
type IPDB struct {
	Enabled bool `json:"enabled"` // drop traffic from IPDB-listed addresses
	Report  bool `json:"report"`  // share this server's automatic bans with the IPDB
	Log     bool `json:"log"`     // sample blocked connections for the live monitor
	Captcha bool `json:"captcha"` // show IPDB-listed visitors a CAPTCHA instead of dropping web traffic
}

type Notifications struct {
	Email        string `json:"email"`
	OnVirus      bool   `json:"on_virus"`
	OnSuspicious bool   `json:"on_suspicious"`
	OnBinary     bool   `json:"on_binary"`
	OnBan        bool   `json:"on_ban"`
	OnBlacklist  bool   `json:"on_blacklist"`
	// Additional recipients and channels.
	ExtraEmail string `json:"extra_email"`
	From       string `json:"from"`
	// MailMethod: "local" (the server's own MTA, e.g. Exim) or "smtp".
	MailMethod    string `json:"mail_method"`
	SMTPHost      string `json:"smtp_host"`
	SMTPPort      int    `json:"smtp_port"`
	SMTPSecurity  string `json:"smtp_security"` // ssl | starttls | none
	SMTPUser      string `json:"smtp_user"`
	SMTPPassword  string `json:"smtp_password"`
	SlackWebhook  string `json:"slack_webhook"`
	TelegramToken string `json:"telegram_token"`
	TelegramChat  string `json:"telegram_chat"`
	DailyReport   bool   `json:"daily_report"`
	// User notifications go to the cPanel account's contact email.
	UserInfected   bool   `json:"user_infected"`
	UserSuspension bool   `json:"user_suspension"`
	UserPatches    bool   `json:"user_patches"`
	UserOutdated   string `json:"user_outdated"` // never | weekly | monthly
	// MonthlyReport mails a security report on the 1st of each month: the
	// whole server to the administrator, and to each hosting account owner
	// their own websites.
	MonthlyReport bool `json:"monthly_report"`
	// Brand is the name account owners see instead of xPGuard (white label).
	Brand        string   `json:"brand"`
	ExcludeUsers []string `json:"exclude_users"`
}

// Settings is the full policy document.
type Settings struct {
	Scanner       Scanner          `json:"scanner"`
	Firewall      Firewall         `json:"firewall"`
	Reputation    Reputation       `json:"reputation"`
	IPDB          IPDB             `json:"ipdb"`
	WAF           WAF              `json:"waf"`
	CMS           CMS              `json:"cms"`
	OSM           OSM              `json:"osm"`
	AutoSuspend   AutoSuspend      `json:"auto_suspend"`
	DomainRep     DomainReputation `json:"domain_reputation"`
	Notifications Notifications    `json:"notifications"`
	Captcha       Captcha          `json:"captcha"`
	AI            AI               `json:"ai"`
	Processes     ProcessMonitor   `json:"processes"`
	Cron          CronMonitor      `json:"cron"`
	Rootkit       Rootkit          `json:"rootkit"`
}

// Defaults are safe: detections are reported, not acted on, until an admin
// opts into quarantine.
// Built-in scanner list entries, added once to every server.
var (
	DefaultScanWhitelist = []string{"mysql.sock"}
	DefaultScanBlacklist = []string{"1.sh", "libworker.so"}
)

const scannerListDefaultsVersion = 1

// cmsScheduleVersion: CMS checks every 3 days at night instead of daily.
const cmsScheduleVersion = 1

func Defaults() Settings {
	return Settings{
		Scanner: Scanner{
			Enabled: true, Realtime: true,
			VirusAction: ActionQuarantine, SuspiciousAction: ActionNotify, BinaryAction: ActionNotify,
			DailyScan: true, WeeklyScan: true, RealtimeWholeFS: true, ScheduleTZ: "Asia/Karachi", MaxFileSizeMB: 10,
			FullSchedule:   ScanSchedule{Every: "weekly", Weekday: 6, MonthDay: 1, Time: "02:00"},
			WhitelistUsers: []string{}, WhitelistPaths: []string{}, BlacklistNames: []string{},
			DeleteSymlinks: false, AutoClean: false, Feeds: true, ClamAV: true, WPCoreRepair: true, Trim: false, TrimMaxPercent: 50, UserScans: true, YARA: true, DBWhitelist: []Exclusion{}, KeepDays: 60, QuarantineDays: 7, ScanSpeed: "auto",
		},
		Firewall: Firewall{
			Enabled: true, Provider: "iptables", BruteForce: true, BFThreshold: 5, BFWindowMinutes: 10, BanMinutes: 60,
			DoS: false, DoSThreshold: 150, BlockedCountries: []string{}, AllowedCountries: []string{}, LogBlocked: true,
			IgnoredCountries: []string{}, DDNS: []string{}, ExcludedJails: []string{}, WAFBan: true, WAFBanThreshold: 15,
			Captcha: false, TrustedServices: true, TrustedDisabled: []string{}, TCPIn: DefaultTCPIn, UDPIn: DefaultUDPIn, TCPOut: DefaultTCPOut, UDPOut: DefaultUDPOut,
		},
		Reputation: Reputation{Enabled: true, IPs: []string{}, RBLs: DefaultRBLs(), IntervalHours: 12, EximRBLs: true, PhishingFilter: true},
		IPDB:       IPDB{Enabled: true, Report: true, Log: true, Captcha: true},
		CMS: CMS{Enabled: true, CoreCheck: true, DBScan: true, IntervalHours: 72, ScheduleVersion: cmsScheduleVersion, Vulns: true,
			AutoUpdateCVSS: 6, AutoUpdateDays: 7, BlacklistPlugins: []string{}, ExcludeUsers: []string{}, WPCronHours: 1,
			Rapid: true, RapidCVSS: 7, RapidDeactivate: true},
		OSM: OSM{Enabled: true, PerMinute: 50, PerHour: 300, Action: "notify", CheckSubjects: true,
			SpamPatterns: []string{}, WhitelistSenders: []string{}, WhitelistIPs: []string{}, WhitelistPaths: []string{}},
		AutoSuspend: AutoSuspend{Enabled: false, Detections: 10, WindowHours: 24, ExcludeUsers: []string{}, WhitelistDomains: []string{}},
		DomainRep:   DomainReputation{Enabled: true, IntervalHours: 12},
		WAF: WAF{Enabled: true, UploadScan: true, SensitiveFiles: true, WordPress: true, BadBots: true,
			CustomBots: []string{}, BruteForce: true, BFThreshold: 10, BFWindowMin: 10, DisabledRules: []int{}, WhitelistIPs: []string{},
			LoginURLs: []string{"/wp-login.php", "/xmlrpc.php", "/administrator/index.php", "/admin/index.php"}, Webshell: true, Generic: true, VirtualPatches: true, IPDBPost: true, TorAction: "post", WhitelistDomains: []string{},
			BotBlocker: true, BotList: append([]string{}, DefaultBotList...), Level: "normal"},
		Notifications: Notifications{
			OnVirus: true, OnSuspicious: false, OnBinary: false, OnBan: false, OnBlacklist: true,
			UserOutdated: "never", ExcludeUsers: []string{},
		},
		Captcha:   Captcha{Provider: "builtin", AllowMinutes: 1440, HTTPPort: 7780, HTTPSPort: 7743, CentralMinutes: 720, HostingLogin: true},
		AI:        AI{Enabled: true, Provider: "portal", Scope: "suspicious", MaxPerHour: 120, MaxKB: 12, Learn: true},
		Processes: ProcessMonitor{Enabled: true, Kill: false, WhitelistUsers: []string{}, WhitelistStrings: []string{}},
		Cron:      CronMonitor{Enabled: true, Disable: true, WhitelistUsers: []string{}},
		Rootkit:   Rootkit{Enabled: true},
	}
}

// Store guards the settings file.
type Store struct {
	mu  sync.RWMutex
	cur Settings
}

func path() string { return filepath.Join(config.Dir(), "settings.json") }

// Load reads settings, filling missing fields with defaults.
func Load() (*Store, error) {
	s := Defaults()
	raw, err := os.ReadFile(path())
	if err == nil {
		if err := json.Unmarshal(raw, &s); err != nil {
			return nil, fmt.Errorf("settings: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	normalize(&s)
	return &Store{cur: s}, nil
}

// Get returns a copy of the current settings.
func (st *Store) Get() Settings {
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.cur
}

// Patch applies a partial JSON document (e.g. {"scanner":{"realtime":false}})
// and persists the result.
func (st *Store) Patch(patch json.RawMessage) (Settings, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	// Merged as JSON and decoded into a fresh value: decoding over st.cur
	// wrote list elements into the arrays st.cur and every Get() copy share
	// (stale fields merged into new elements, the caller's "before" snapshot
	// changed, a rejected value left live).
	cur, err := json.Marshal(st.cur)
	if err != nil {
		return st.cur, err
	}
	merged, err := mergeJSON(cur, patch)
	if err != nil {
		return st.cur, fmt.Errorf("invalid settings: %w", err)
	}
	var next Settings
	if err := json.Unmarshal(merged, &next); err != nil {
		return st.cur, fmt.Errorf("invalid settings: %w", err)
	}
	normalize(&next)
	if err := validate(next); err != nil {
		return st.cur, err
	}
	if err := save(next); err != nil {
		return st.cur, err
	}
	st.cur = next
	return next, nil
}

// mergeJSON overlays a patch object on a document the way decoding into the
// struct did: objects merge key by key, lists and values are replaced whole,
// and a null leaves an object as it is.
func mergeJSON(doc, patch json.RawMessage) (json.RawMessage, error) {
	var d, p map[string]json.RawMessage
	if err := json.Unmarshal(patch, &p); err != nil {
		return nil, err
	}
	if p == nil {
		return doc, nil
	}
	if err := json.Unmarshal(doc, &d); err != nil || d == nil {
		d = map[string]json.RawMessage{}
	}
	isObj := func(r json.RawMessage) bool {
		r = bytes.TrimSpace(r)
		return len(r) > 0 && r[0] == '{'
	}
	for k, v := range p {
		old, ok := d[k]
		switch {
		case ok && isObj(old) && isObj(v):
			m, err := mergeJSON(old, v)
			if err != nil {
				return nil, err
			}
			d[k] = m
		case ok && isObj(old) && string(bytes.TrimSpace(v)) == "null":
		default:
			d[k] = v
		}
	}
	return json.Marshal(d)
}

func save(s Settings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(config.Dir(), 0o700); err != nil {
		return err
	}
	tmp := path() + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path())
}

func clean(list []string, upper bool) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, v := range list {
		v = strings.TrimSpace(v)
		if upper {
			v = strings.ToUpper(v)
		}
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func normalize(s *Settings) {
	switch s.WAF.Level {
	case "low", "normal", "strict":
	default:
		s.WAF.Level = "normal"
	}
	s.Scanner.WhitelistUsers = clean(s.Scanner.WhitelistUsers, false)
	if s.CMS.ScheduleVersion < cmsScheduleVersion {
		// The old default (daily, at any hour) loaded busy servers: every
		// 3 days, at night. Other intervals the admin chose stay.
		if s.CMS.IntervalHours == 24 || s.CMS.IntervalHours == 0 {
			s.CMS.IntervalHours = 72
		}
		s.CMS.ScheduleVersion = cmsScheduleVersion
	}
	if s.Scanner.ListDefaults < scannerListDefaultsVersion {
		// Like cPGuard: MySQL's socket is never a threat; two names are
		// known malware droppers (a shell loader and a cryptominer library).
		s.Scanner.WhitelistPaths = append(s.Scanner.WhitelistPaths, DefaultScanWhitelist...)
		s.Scanner.BlacklistNames = append(s.Scanner.BlacklistNames, DefaultScanBlacklist...)
		s.Scanner.ListDefaults = scannerListDefaultsVersion
	}
	s.Scanner.WhitelistPaths = clean(s.Scanner.WhitelistPaths, false)
	s.Scanner.BlacklistNames = clean(s.Scanner.BlacklistNames, false)
	s.Firewall.BlockedCountries = clean(s.Firewall.BlockedCountries, true)
	s.Firewall.AllowedCountries = clean(s.Firewall.AllowedCountries, true)
	s.Reputation.IPs = clean(s.Reputation.IPs, false)
	s.Reputation.RBLs = clean(s.Reputation.RBLs, false)
	s.WAF.CustomBots = clean(s.WAF.CustomBots, false)
	s.WAF.WhitelistIPs = clean(canonAddrs(s.WAF.WhitelistIPs), false)
	if s.WAF.DisabledRules == nil {
		s.WAF.DisabledRules = []int{}
	}
	s.OSM.SpamPatterns = clean(s.OSM.SpamPatterns, false)
	s.OSM.WhitelistSenders = clean(s.OSM.WhitelistSenders, false)
	s.OSM.WhitelistIPs = clean(canonAddrs(s.OSM.WhitelistIPs), false)
	s.OSM.WhitelistPaths = clean(s.OSM.WhitelistPaths, false)
	s.AutoSuspend.ExcludeUsers = clean(s.AutoSuspend.ExcludeUsers, false)
	s.AutoSuspend.WhitelistDomains = clean(lower(s.AutoSuspend.WhitelistDomains), false)
	// "Allowed countries" only let a country past country blocking, which
	// no country needs that is not blocked: like cPGuard's country
	// whitelist, they are now whitelisted countries (never blocked).
	if len(s.Firewall.AllowedCountries) > 0 {
		s.Firewall.IgnoredCountries = append(s.Firewall.IgnoredCountries, s.Firewall.AllowedCountries...)
		s.Firewall.AllowedCountries = []string{}
	}
	s.Firewall.IgnoredCountries = clean(s.Firewall.IgnoredCountries, true)
	s.Firewall.DDNS = clean(lower(s.Firewall.DDNS), false)
	s.Firewall.ExcludedJails = clean(s.Firewall.ExcludedJails, false)
	s.Firewall.TrustedDisabled = clean(s.Firewall.TrustedDisabled, false)
	s.Firewall.TrustedCustom = clean(s.Firewall.TrustedCustom, false)
	if s.Firewall.WAFBanThreshold <= 0 {
		s.Firewall.WAFBanThreshold = 15
	}
	for _, p := range []*string{&s.Firewall.TCPIn, &s.Firewall.UDPIn, &s.Firewall.TCPOut, &s.Firewall.UDPOut} {
		*p = strings.Join(splitPorts(*p), ",")
	}
	for i, u := range s.WAF.LoginURLs {
		if u = strings.TrimSpace(u); u != "" && !strings.HasPrefix(u, "/") {
			s.WAF.LoginURLs[i] = "/" + u
		}
	}
	s.WAF.LoginURLs = clean(s.WAF.LoginURLs, false)
	s.WAF.WhitelistDomains = clean(lower(s.WAF.WhitelistDomains), false)
	// Custom bots of older versions join the Bad Bot blocker list.
	s.WAF.BotList = foldUnique(append(s.WAF.BotList, s.WAF.CustomBots...))
	s.WAF.CustomBots = []string{}
	kept := s.WAF.BotList[:0]
	for _, b := range s.WAF.BotList {
		if !retiredBots[strings.ToLower(b)] && usableBotName(b) {
			kept = append(kept, b)
		}
	}
	s.WAF.BotList = kept
	// "Block SEO crawlers" duplicated the Bad Bot blocker: its crawlers join
	// the list (only while the blocker is on, so nothing stops being blocked).
	if s.WAF.SEOBots && s.WAF.BotBlocker {
		s.WAF.BotList = foldUnique(append(s.WAF.BotList, SEOCrawlers...))
		s.WAF.SEOBots = false
	}
	s.CMS.BlacklistPlugins = clean(lower(s.CMS.BlacklistPlugins), false)
	s.CMS.ExcludeUsers = clean(s.CMS.ExcludeUsers, false)
	if s.CMS.WPCronHours <= 0 {
		s.CMS.WPCronHours = 1
	}
	if s.Scanner.KeepDays <= 0 {
		s.Scanner.KeepDays = 60
	}
	if s.Scanner.QuarantineDays <= 0 {
		s.Scanner.QuarantineDays = 7
	}
	if s.Scanner.DBWhitelist == nil {
		s.Scanner.DBWhitelist = []Exclusion{}
	}
	if s.Captcha.Provider == "" {
		s.Captcha.Provider = "builtin"
	}
	if s.Captcha.CentralMinutes <= 0 {
		s.Captcha.CentralMinutes = 720
	}
	if s.Captcha.AllowMinutes <= 0 {
		s.Captcha.AllowMinutes = 60
	}
	if s.Captcha.HTTPPort <= 0 {
		s.Captcha.HTTPPort = 7780
	}
	if s.Captcha.HTTPSPort <= 0 {
		s.Captcha.HTTPSPort = 7743
	}
	s.Captcha.SiteKey, s.Captcha.SecretKey = strings.TrimSpace(s.Captcha.SiteKey), strings.TrimSpace(s.Captcha.SecretKey)
	switch s.AI.Provider {
	case "", "builtin", "ollama", "anthropic":
		// The offline model (builtin, removed in 0.23.8) and 0.5's
		// per-server LLM providers: AI APIs are configured once on the
		// portal.
		s.AI.Provider = "portal"
	}
	if s.AI.Scope == "" {
		s.AI.Scope = "suspicious"
	}
	if s.AI.MaxPerHour <= 0 {
		s.AI.MaxPerHour = 120
	}
	if s.AI.MaxKB <= 0 || s.AI.MaxKB == 48 {
		s.AI.MaxKB = 12
	}
	if s.Scanner.TrimMaxPercent <= 0 {
		s.Scanner.TrimMaxPercent = 50
	}
	if s.Scanner.ScheduleVersion == 1 {
		s.Scanner.WeeklyScan = true
	}
	if s.Scanner.ScheduleVersion < 2 {
		s.Scanner.ScheduleVersion = 2
	}
	fs := &s.Scanner.FullSchedule
	if fs.Every != "monthly" {
		fs.Every = "weekly"
	}
	if fs.Weekday < 0 || fs.Weekday > 6 {
		fs.Weekday = 6
	}
	if fs.MonthDay < 1 || fs.MonthDay > 28 {
		fs.MonthDay = 1
	}
	if _, err := time.Parse("15:04", fs.Time); err != nil || len(fs.Time) != 5 {
		fs.Time = "02:00"
	}
	if s.Scanner.TrimVersion < 1 {
		if s.Scanner.TrimMaxPercent == 20 {
			s.Scanner.TrimMaxPercent = 50
		}
		s.Scanner.TrimVersion = 1
	}
	s.Processes.WhitelistUsers = clean(s.Processes.WhitelistUsers, false)
	s.Processes.WhitelistStrings = clean(s.Processes.WhitelistStrings, false)
	s.Cron.WhitelistUsers = clean(s.Cron.WhitelistUsers, false)
	if s.Notifications.MailMethod != "smtp" {
		s.Notifications.MailMethod = "local"
	}
	switch s.Notifications.SMTPSecurity {
	case "ssl", "starttls", "none":
	default:
		s.Notifications.SMTPSecurity = "starttls"
	}
	if s.Notifications.SMTPPort < 0 || s.Notifications.SMTPPort > 65535 {
		s.Notifications.SMTPPort = 0
	}
	s.Notifications.ExcludeUsers = clean(s.Notifications.ExcludeUsers, false)
	s.Notifications.Brand = strings.TrimSpace(s.Notifications.Brand)
	// 60 characters, not bytes: an Urdu or Arabic name is not cut inside a letter.
	s.Notifications.Brand = strings.ToValidUTF8(s.Notifications.Brand, "")
	if r := []rune(s.Notifications.Brand); len(r) > 60 {
		s.Notifications.Brand = string(r[:60])
	}
	if s.Notifications.UserOutdated == "" {
		s.Notifications.UserOutdated = "never"
	}
	if s.OSM.PerMinute <= 0 {
		s.OSM.PerMinute = 50
	}
	if s.OSM.PerHour <= 0 {
		s.OSM.PerHour = 300
	}
	if s.OSM.Action == "" {
		s.OSM.Action = "notify"
	}
	if s.AutoSuspend.Detections <= 0 {
		s.AutoSuspend.Detections = 10
	}
	if s.AutoSuspend.WindowHours <= 0 {
		s.AutoSuspend.WindowHours = 24
	}
	if s.DomainRep.IntervalHours <= 0 {
		s.DomainRep.IntervalHours = 12
	}
	s.DomainRep.SafeBrowsingKey = strings.TrimSpace(s.DomainRep.SafeBrowsingKey)
	if s.CMS.IntervalHours <= 0 {
		s.CMS.IntervalHours = 24
	}
	if s.WAF.BFThreshold <= 0 {
		s.WAF.BFThreshold = 10
	}
	if s.WAF.BFWindowMin <= 0 {
		s.WAF.BFWindowMin = 10
	}
	if _, err := time.LoadLocation(s.Scanner.ScheduleTZ); err != nil || s.Scanner.ScheduleTZ == "" {
		s.Scanner.ScheduleTZ = "Asia/Karachi"
	}
	s.WAF.RuleExclusions = CleanExclusions(s.WAF.RuleExclusions)
	// Nothing is learned automatically any more: "auto" became "suggest"
	// (exclusions already learned stay; new ones wait for an approval).
	if s.WAF.AutoExclusions != "off" {
		s.WAF.AutoExclusions = "suggest"
	}
	// Insecure symbolic links are only reported (deleting them broke
	// customers' own setups); an administrator deletes one by hand.
	s.Scanner.DeleteSymlinks = false
	switch s.WAF.TorAction {
	case "off", "captcha", "post", "block":
	default:
		s.WAF.TorAction = "post"
	}
	// "normal" (a quarter of the CPUs) was replaced by "auto".
	switch s.Scanner.ScanSpeed {
	case "auto", "low", "fast":
	default:
		s.Scanner.ScanSpeed = "auto"
	}
	if s.Scanner.MaxFileSizeMB <= 0 {
		s.Scanner.MaxFileSizeMB = 10
	}
	if s.Firewall.BFThreshold <= 0 {
		s.Firewall.BFThreshold = 5
	}
	if s.Firewall.BFWindowMinutes <= 0 {
		s.Firewall.BFWindowMinutes = 10
	}
	if s.Firewall.BanMinutes <= 0 {
		s.Firewall.BanMinutes = 60
	}
	if s.Firewall.DoSThreshold <= 0 {
		s.Firewall.DoSThreshold = 150
	}
	if s.Firewall.Provider == "" {
		s.Firewall.Provider = "iptables"
	}
	if s.Reputation.IntervalHours <= 0 {
		s.Reputation.IntervalHours = 12
	}
}

func validate(s Settings) error {
	if k := s.Reputation.SpamhausDQSKey; k != "" && !regexp.MustCompile(`^[A-Za-z0-9]{20,40}$`).MatchString(strings.TrimSpace(k)) {
		return errors.New("the Spamhaus DQS key is 20-40 letters and digits")
	}
	for _, a := range []string{s.Scanner.VirusAction, s.Scanner.SuspiciousAction, s.Scanner.BinaryAction} {
		switch a {
		case ActionNotify, ActionQuarantine, ActionDisable:
		default:
			return fmt.Errorf("invalid action %q", a)
		}
	}
	for _, c := range append(append([]string{}, s.Firewall.BlockedCountries...), s.Firewall.AllowedCountries...) {
		if len(c) != 2 {
			return fmt.Errorf("invalid country code %q", c)
		}
	}
	for _, p := range s.Scanner.WhitelistPaths {
		if !strings.HasPrefix(p, "/") && strings.Contains(p, "/") {
			return fmt.Errorf("whitelist path must be absolute or a file name: %q", p)
		}
	}
	if s.Firewall.Provider != "iptables" && s.Firewall.Provider != "nftables" {
		return fmt.Errorf("invalid firewall provider %q", s.Firewall.Provider)
	}
	for _, u := range strings.Fields(s.Scanner.ClamAVURLs) {
		if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
			return fmt.Errorf("invalid signature database URL %q (http:// or https://)", u)
		}
	}
	for _, b := range s.WAF.BotList {
		if len(b) < 2 || len(b) > 100 || strings.ContainsAny(b, "\n\r\"'\\") {
			return fmt.Errorf("invalid User-Agent %q (2 to 100 characters, no quotes or backslashes)", b)
		}
	}
	for _, id := range s.WAF.DisabledRules {
		if id <= 0 || id > 99999999 {
			return fmt.Errorf("invalid rule id %d", id)
		}
	}
	switch s.OSM.Action {
	case "notify", "hold", "suspend":
	default:
		return fmt.Errorf("invalid outgoing spam action %q", s.OSM.Action)
	}
	for _, ip := range s.OSM.WhitelistIPs {
		if !validIPorCIDR(ip) {
			return fmt.Errorf("invalid IP address %q", ip)
		}
	}
	if !ValidSafeBrowsingKey(s.DomainRep.SafeBrowsingKey) {
		return errors.New("invalid Safe Browsing API key")
	}
	for _, ip := range s.WAF.WhitelistIPs {
		if !validIPorCIDR(ip) {
			return fmt.Errorf("invalid IP address %q", ip)
		}
	}
	for _, c := range s.Firewall.IgnoredCountries {
		if len(c) != 2 {
			return fmt.Errorf("invalid country code %q", c)
		}
	}
	for _, h := range s.Firewall.DDNS {
		if !validHostname(h) {
			return fmt.Errorf("invalid DDNS hostname %q", h)
		}
	}
	for _, d := range append(append([]string{}, s.WAF.WhitelistDomains...), s.AutoSuspend.WhitelistDomains...) {
		if !validHostname(d) {
			return fmt.Errorf("invalid domain %q", d)
		}
	}
	for _, u := range s.WAF.LoginURLs {
		// It goes into the WAF rules (audit A3 F6).
		if !ValidLoginURL(u) {
			return fmt.Errorf("invalid URL path %q (must start with /)", u)
		}
	}
	for _, list := range []string{s.Firewall.TCPIn, s.Firewall.UDPIn, s.Firewall.TCPOut, s.Firewall.UDPOut} {
		if err := validPorts(list); err != nil {
			return err
		}
	}
	if s.Firewall.PortFilter {
		if len(splitPorts(s.Firewall.TCPIn)) == 0 {
			return errors.New("port filter: TCP IN must list at least the SSH port")
		}
		if !portListed(s.Firewall.UDPOut, 53) && !portListed(s.Firewall.TCPOut, 53) {
			return errors.New("port filter: allow outgoing port 53 (DNS), or the server cannot resolve names")
		}
	}
	switch s.Captcha.Provider {
	case "builtin", "image":
	case "turnstile", "recaptcha":
		if s.Captcha.SiteKey == "" || s.Captcha.SecretKey == "" {
			return fmt.Errorf("the %s CAPTCHA needs a site key and a secret key", s.Captcha.Provider)
		}
	default:
		return fmt.Errorf("invalid CAPTCHA provider %q", s.Captcha.Provider)
	}
	if s.Captcha.HTTPPort == s.Captcha.HTTPSPort || s.Captcha.HTTPPort > 65535 || s.Captcha.HTTPSPort > 65535 {
		return errors.New("invalid CAPTCHA ports")
	}
	switch s.AI.Provider {
	case "portal":
	default:
		return fmt.Errorf("invalid AI provider %q", s.AI.Provider)
	}
	switch s.AI.Scope {
	case "suspicious", "all":
	default:
		return fmt.Errorf("invalid AI scope %q (suspicious or all)", s.AI.Scope)
	}
	if s.AI.MaxKB > 64 {
		return errors.New("AI scanner: at most 64 KB per file")
	}
	if s.AI.MaxPerHour > 5000 {
		return errors.New("AI scanner: at most 5000 files per hour")
	}
	if s.Scanner.TrimMaxPercent > 50 {
		return errors.New("trim: at most 50% of a file may be removed")
	}
	switch s.Notifications.UserOutdated {
	case "never", "weekly", "monthly":
	default:
		return fmt.Errorf("invalid outdated CMS notification interval %q", s.Notifications.UserOutdated)
	}
	// One address each: they go into mail headers (sendmail -t reads them).
	for _, a := range [][2]string{{"email", s.Notifications.Email}, {"extra email", s.Notifications.ExtraEmail}, {"from", s.Notifications.From}} {
		if a[1] == "" {
			continue
		}
		if _, err := mail.ParseAddress(a[1]); err != nil || strings.ContainsAny(a[1], "\r\n,") {
			return fmt.Errorf("invalid %s address %q", a[0], a[1])
		}
	}
	if w := s.Notifications.SlackWebhook; w != "" && !strings.HasPrefix(w, "https://hooks.slack.com/") {
		return errors.New("the Slack webhook must start with https://hooks.slack.com/")
	}
	if s.CMS.AutoUpdateCVSS < 0 || s.CMS.AutoUpdateCVSS > 10 || s.CMS.AutoUpdateDays < 0 || s.CMS.RapidCVSS < 0 || s.CMS.RapidCVSS > 10 {
		return errors.New("invalid auto-update conditions")
	}
	if s.Firewall.DoSThreshold < 20 {
		return errors.New("DoS threshold must be at least 20 connections per minute")
	}
	return nil
}

func lower(list []string) []string {
	out := make([]string, len(list))
	for i, v := range list {
		out[i] = strings.ToLower(v)
	}
	return out
}

func validHostname(h string) bool {
	if len(h) < 3 || len(h) > 253 || !strings.Contains(h, ".") {
		return false
	}
	for _, r := range h {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '*') {
			return false
		}
	}
	return true
}

// Default port filter lists (typical cPanel server).
const (
	DefaultTCPIn  = "20-22,25,53,80,110,143,443,465,587,853,993,995,2077-2078,2079-2080,2082-2083,2086-2087,2095-2096"
	DefaultUDPIn  = "20-21,53,80,443,853"
	DefaultTCPOut = "20-22,25,37,43,53,80,110,113,443,465,587,853,873,993,995,2086-2087,2089,2703"
	DefaultUDPOut = "20-21,53,113,123,853,873,6277,24441"
)

// SplitPorts parses "22, 80,1000-2000" into clean items.
func SplitPorts(s string) []string { return splitPorts(s) }

func splitPorts(s string) []string {
	out := []string{}
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		f = strings.ReplaceAll(strings.TrimSpace(f), ":", "-")
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

func validPorts(s string) error {
	for _, p := range splitPorts(s) {
		lo, hi, isRange := strings.Cut(p, "-")
		a, err1 := strconv.Atoi(lo)
		b := a
		var err2 error
		if isRange {
			b, err2 = strconv.Atoi(hi)
		}
		if err1 != nil || err2 != nil || a < 1 || b > 65535 || b < a {
			return fmt.Errorf("invalid port or range %q", p)
		}
	}
	return nil
}

func portListed(s string, port int) bool {
	for _, p := range splitPorts(s) {
		lo, hi, isRange := strings.Cut(p, "-")
		a, _ := strconv.Atoi(lo)
		b := a
		if isRange {
			b, _ = strconv.Atoi(hi)
		}
		if port >= a && port <= b {
			return true
		}
	}
	return false
}

// PortListed reports whether port is in a port list.
func PortListed(s string, port int) bool { return portListed(s, port) }

// validIPorCIDR accepts an address or a range no wider than /8 (IPv4) or
// /16 (IPv6), like the firewall: "0.0.0.0/0" in a whitelist would exempt
// every visitor.
func validIPorCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		return false
	}
	ones, bits := n.Mask.Size()
	return !(bits == 32 && ones < 8) && !(bits == 128 && ones < 16)
}

// canonAddrs writes addresses the way they are matched: "::ffff:1.2.3.4"
// as 1.2.3.4 (REMOTE_ADDR and mail sources are plain IPv4) and ranges as
// their network. Values that do not parse are left for validate.
func canonAddrs(list []string) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		a = strings.TrimSpace(a)
		if ip := net.ParseIP(a); ip != nil {
			if v4 := ip.To4(); v4 != nil {
				ip = v4
			}
			a = ip.String()
		} else if ip, n, err := net.ParseCIDR(a); err == nil {
			ones, bits := n.Mask.Size()
			if v4 := ip.To4(); v4 != nil && bits == 128 && ones >= 96 {
				n = &net.IPNet{IP: v4.Mask(net.CIDRMask(ones-96, 32)), Mask: net.CIDRMask(ones-96, 32)}
			}
			a = n.String()
		}
		out = append(out, a)
	}
	return out
}

// DefaultRBLs are widely used, free-to-query DNS blocklists.
func DefaultRBLs() []string {
	return []string{
		"zen.spamhaus.org", "bl.spamcop.net", "b.barracudacentral.org", "dnsbl.sorbs.net",
		"spam.dnsbl.sorbs.net", "psbl.surriel.com", "bl.mailspike.net", "dnsbl-1.uceprotect.net",
		"dnsbl-2.uceprotect.net", "dnsbl-3.uceprotect.net", "cbl.abuseat.org", "dnsbl.dronebl.org",
		"ix.dnsbl.manitu.net", "truncate.gbudb.net", "db.wpbl.info", "spamrbl.imp.ch",
		"bl.blocklist.de", "all.s5h.net", "dnsbl.spfbl.net", "rbl.interserver.net",
		"spam.pedantic.org", "dnsbl.kempt.net", "ubl.unsubscore.com", "bl.suomispam.net",
		"blacklist.woody.ch", "combined.abuse.ch", "drone.abuse.ch", "korea.services.net",
		"z.mailspike.net", "bl.0spam.org", "relays.nether.net", "backscatter.spameatingmonkey.net",
		"bl.spameatingmonkey.net", "spamsources.fabel.dk", "dnsbl.anticaptcha.net", "rbl.abuse.ro",
	}
}
