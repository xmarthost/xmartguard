package cms

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/go-sql-driver/mysql"

	"github.com/xmarthost/xmartguard/agent/internal/scanner"
)

// DBConfig is a WordPress database connection read from wp-config.php.
type DBConfig struct {
	Name, User, Password, Host, Prefix string
}

var (
	reDefine = regexp.MustCompile(`define\s*\(\s*['"](DB_NAME|DB_USER|DB_PASSWORD|DB_HOST)['"]\s*,\s*(?:'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)")\s*\)`)
	rePrefix = regexp.MustCompile(`\$table_prefix\s*=\s*['"]([A-Za-z0-9_]+)['"]`)
)

// ReadWPConfig parses the database settings of a WordPress install. The
// file must be the account's own (userfile.go): a symlink to another
// account's wp-config.php would scan and clean that account's database.
func ReadWPConfig(root string) (DBConfig, error) {
	b, err := ReadAccountFile(filepath.Join(root, "wp-config.php"), MaxConfigSize)
	if err != nil {
		return DBConfig{}, err
	}
	c := DBConfig{Prefix: "wp_", Host: "localhost"}
	for _, m := range reDefine.FindAllStringSubmatch(string(b), -1) {
		v := m[2]
		if v == "" {
			v = m[3]
		}
		v = strings.ReplaceAll(strings.ReplaceAll(v, `\'`, `'`), `\\`, `\`)
		switch m[1] {
		case "DB_NAME":
			c.Name = v
		case "DB_USER":
			c.User = v
		case "DB_PASSWORD":
			c.Password = v
		case "DB_HOST":
			c.Host = v
		}
	}
	if m := rePrefix.FindStringSubmatch(string(b)); m != nil {
		c.Prefix = m[1]
	}
	if c.Name == "" || c.User == "" {
		return c, fmt.Errorf("database settings not found in wp-config.php")
	}
	return c, nil
}

// socketPaths are where MySQL/MariaDB usually listen on hosting servers.
var socketPaths = []string{"/var/lib/mysql/mysql.sock", "/var/run/mysqld/mysqld.sock", "/run/mysqld/mysqld.sock", "/tmp/mysql.sock"}

// Open connects to the site database (read-only use).
func (c DBConfig) Open() (*sql.DB, error) {
	cfg := mysql.NewConfig()
	cfg.User, cfg.Passwd, cfg.DBName = c.User, c.Password, c.Name
	cfg.Timeout, cfg.ReadTimeout = 10*time.Second, 60*time.Second
	host, port := c.Host, "3306"
	if h, rest, ok := strings.Cut(c.Host, ":"); ok {
		host = h
		if strings.HasPrefix(rest, "/") {
			cfg.Net, cfg.Addr = "unix", rest
		} else {
			port = rest
		}
	}
	if cfg.Net == "" {
		if host == "localhost" {
			for _, s := range socketPaths {
				if _, err := os.Stat(s); err == nil {
					cfg.Net, cfg.Addr = "unix", s
					break
				}
			}
		}
		if cfg.Net == "" {
			if host == "localhost" {
				host = "127.0.0.1"
			}
			cfg.Net, cfg.Addr = "tcp", host+":"+port
		}
	}
	db, err := sql.Open("mysql", cfg.FormatDSN())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// DBFinding is one infected database row.
type DBFinding struct {
	Table     string `json:"table"`
	Row       string `json:"row"`
	Signature string `json:"signature"`
	// Column holds the value that matched, Category the kind of
	// injection (script, iframe, php, siteurl) and Snippet the matching part.
	Column   string `json:"column"`
	Category string `json:"category"`
	Snippet  string `json:"snippet"`
}

// Hidden iframes these services use legitimately (Google Tag Manager's
// <noscript> iframe, reCAPTCHA, video embeds kept hidden until opened,
// Google Analytics' noscript beacon, AdSense and Ad Manager frames, the
// Jetpack Likes frame, BeyondWords' audio player).
var benignIframeHosts = []string{"googletagmanager.com", "google.com", "gstatic.com", "youtube.com", "youtube-nocookie.com",
	"player.vimeo.com", "facebook.com", "doubleclick.net", "hotjar.com", "calendly.com", "hubspot.com", "tiktok.com",
	"google-analytics.com", "googlesyndication.com", "syndicatedsearch.goog", "wp.com", "beyondwords.io"}

// DBRulesVersion changes when the database rules change in a way that
// drops earlier detections: the next scan runs at once and marks what is no
// longer found as a false positive ("cleared"), not as cleaned.
const DBRulesVersion = "4"

// Options that hold plugin data or documentation, never page output
// (Freemius keeps the plugins' descriptions, with example HTML, in fs_accounts).
var skipOptions = map[string]bool{"fs_accounts": true, "fs_api_cache": true, "fs_debug_mode": true}

var (
	// WordPress core embeds another post (oEmbed): a sandboxed iframe kept
	// hidden until wp-embed.js has sized it.
	// Older embeds have no class but WordPress's sandbox, security and
	// data-secret attributes; a plain permalink is stored HTML-escaped
	// (?p=12&amp;embed=true, &#038;embed=true).
	reWPEmbed     = regexp.MustCompile(`(?is)\bclass\s*=\s*["'][^"']*\bwp-embedded-content\b`)
	reWPEmbedAttr = regexp.MustCompile(`(?is)\ssecurity\s*=\s*["']restricted["'].*\sdata-secret\s*=`)
	reSandbox     = regexp.MustCompile(`(?i)\ssandbox\s*=`)
	reEmbedTo     = regexp.MustCompile(`(?i)\bsrc\s*=\s*["']?(?:https?:)?//[^"'\s>]+(?:/embed/?(?:[#?"'\s>]|$)|(?:[?&]|&amp;|&#0?38;)embed=true)`)
	// GiveWP donation forms load hidden and are shown by Give's resizer.
	reGiveForm = regexp.MustCompile(`(?i)\bname\s*=\s*["']give-embed-form["']`)
)

var reIframeTag = regexp.MustCompile(`(?is)<iframe\b[^>]*>`)

// reIframeSrc finds the sources an iframe loads: src, and data-src for
// lazy loading (src is then a placeholder).
var reIframeSrc = regexp.MustCompile(`(?i)(?:^|\s)(?:data-(?:lazy-)?)?src\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
var reRemoteHost = regexp.MustCompile(`(?i)^\s*(?:https?:)?//([^/"'\s>?#]+)`)

// Detail is what ScanValueDetail found.
type Detail struct {
	Signature, Category, Snippet string
}

func snippetAround(v string, loc []int) string {
	if loc == nil {
		return ""
	}
	start, end := loc[0]-60, loc[1]+60
	if start < 0 {
		start = 0
	}
	if end > len(v) {
		end = len(v)
	}
	if end-start > 400 {
		end = start + 400
	}
	return strings.TrimSpace(strings.ToValidUTF8(v[start:end], ""))
}

// jsonHTML undoes the escaping of HTML kept in JSON by page builders
// (\" and \/).
var jsonHTML = strings.NewReplacer(`\"`, `"`, `\/`, `/`)

func benignIframe(tag string) bool {
	if (reWPEmbed.MatchString(tag) || reWPEmbedAttr.MatchString(tag)) && reSandbox.MatchString(tag) && reEmbedTo.MatchString(tag) {
		return true
	}
	if reGiveForm.MatchString(tag) {
		return true
	}
	// Every remote source must be a known service. A lazy-load placeholder
	// (about:blank, also resolved against the page as ".../about:blank")
	// loads nothing; Gravity Forms' AJAX frame is one too.
	for _, m := range reIframeSrc.FindAllStringSubmatch(tag, 5) {
		v := m[1] + m[2] + m[3]
		if strings.HasSuffix(strings.ToLower(strings.TrimSpace(v)), "about:blank") {
			continue
		}
		h := reRemoteHost.FindStringSubmatch(v)
		if h == nil {
			continue // a page of the site itself
		}
		if !benignHost(strings.ToLower(h[1])) {
			return false
		}
	}
	return true
}

func benignHost(host string) bool {
	for _, b := range benignIframeHosts {
		if host == b || strings.HasSuffix(host, "."+b) {
			return true
		}
	}
	return false
}

var (
	reScript = regexp.MustCompile(`(?is)<script\b[^>]*>(.*?)</script>`)
	// A zero width or height attribute (not marginwidth/marginheight, which
	// embed codes set to 0) or a hiding style.
	reHiddenIframe = regexp.MustCompile(`(?is)<iframe\b[^>]*(?:\s(?:width|height)\s*=\s*["']?0(?:px)?["'\s>]|display\s*:\s*none|visibility\s*:\s*hidden)`)
	rePHPOpen      = regexp.MustCompile(`(?i)<\?php`)
	reScriptSrc    = regexp.MustCompile(`(?i)<script\b[^>]*\bsrc\s*=\s*["']?(?:https?:)?//([^/"'\s>]+)`)
)

// ScanValue checks one stored value for injected malware.
func ScanValue(v string) string { return ScanValueDetail(v).Signature }

// ScanValueDetail checks one stored value and says what matched.
func ScanValueDetail(v string) Detail {
	if v == "" {
		return Detail{}
	}
	for _, loc := range reScript.FindAllStringSubmatchIndex(v, 20) {
		if d := scanner.AnalyzeScript("js", []byte(v[loc[2]:loc[3]])); d != nil {
			return Detail{"DB." + d.Signature, "script", snippetAround(v, loc[:2])}
		}
	}
	for _, loc := range reIframeTag.FindAllStringIndex(v, 20) {
		tag := jsonHTML.Replace(v[loc[0]:loc[1]])
		if reHiddenIframe.MatchString(tag) && !benignIframe(tag) {
			return Detail{"DB.Injected.HiddenIframe", "iframe", snippetAround(v, loc)}
		}
	}
	// The ClickFix fake human check kept as a post, option or widget: the
	// steps are in the HTML and the copy in the script. Not cut out
	// automatically (the whole value is the page).
	if i := strings.Index(strings.ToLower(v), "<script"); i >= 0 && scanner.ClickFixPage([]byte(v)) {
		return Detail{"DB.Phishing.ClickFix.FakeVerification", "phishing", snippetAround(v, []int{i, min(len(v), i+200)})}
	}
	// A fake "Security Check" behind a CAPTCHA that sends the visitor on to
	// an outside sign-in page, kept as a WordPress template or post
	// (business800, raifainternational.com /sp/ and /rp/, 2026-11-18: a
	// "Blog Home" wp_template replaced the home page).
	if i := strings.Index(strings.ToLower(v), "data-callback"); i >= 0 && scanner.CaptchaGatePage([]byte(v)) {
		return Detail{"DB.Phishing.CaptchaGate", "phishing", snippetAround(v, []int{max(0, i-100), min(len(v), i+200)})}
	}
	if loc := rePHPOpen.FindStringIndex(v); loc != nil {
		// Only what is inside PHP tags is PHP: the HTML and JavaScript of a
		// snippet around it (template literals use backticks) are not.
		if d := scanner.AnalyzeScript("php", []byte(phpParts(v))); d != nil {
			return Detail{"DB." + d.Signature, "php", snippetAround(v, loc)}
		}
	}
	return Detail{}
}

var rePHPTag = regexp.MustCompile(`(?is)<\?(?:php\b|=)(.*?)(?:\?>|$)`)

// phpParts keeps the code inside the PHP tags of a value.
func phpParts(v string) string {
	var b strings.Builder
	b.WriteString("<?php\n")
	for _, m := range rePHPTag.FindAllStringSubmatch(v, -1) {
		b.WriteString(m[1])
		b.WriteString("\n")
	}
	return b.String()
}

// ScanDatabase scans a WordPress database for injected code in options,
// posts and widgets. It only reads.
// DBChangedSince reports whether the tables the scan reads (options,
// posts, postmeta) changed since unix time t. ok is false when MySQL cannot
// tell: then scan.
func DBChangedSince(ctx context.Context, c DBConfig, t int64) (changed, ok bool) {
	db, err := c.Open()
	if err != nil {
		return false, false
	}
	defer db.Close()
	p := c.Prefix
	var last, started sql.NullInt64
	var tables, known int
	err = db.QueryRowContext(ctx, `SELECT COUNT(*), COUNT(UPDATE_TIME), CAST(UNIX_TIMESTAMP(MAX(UPDATE_TIME)) AS SIGNED),
		CAST(UNIX_TIMESTAMP() - (SELECT VARIABLE_VALUE FROM information_schema.GLOBAL_STATUS WHERE VARIABLE_NAME = 'UPTIME') AS SIGNED)
		FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (?, ?, ?)`,
		p+"options", p+"posts", p+"postmeta").Scan(&tables, &known, &last, &started)
	if err != nil {
		return false, false
	}
	return changedSince(t, tables, known, last, started)
}

// changedSince decides from information_schema: InnoDB keeps a table's
// update time in memory only, so it is empty for tables not changed since
// MySQL started. Empty times are "unchanged" only when MySQL was already
// running at the last check.
func changedSince(t int64, tables, known int, last, started sql.NullInt64) (changed, ok bool) {
	if tables == 0 {
		return false, false
	}
	if known > 0 && last.Valid && last.Int64 >= t {
		return true, true
	}
	if known == tables && last.Valid {
		return false, true // every table has an update time before t
	}
	if started.Valid && started.Int64 > 0 && started.Int64 < t {
		return false, true // the rest did not change since MySQL started
	}
	return false, false
}

func ScanDatabase(ctx context.Context, c DBConfig) ([]DBFinding, error) {
	db, err := c.Open()
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := db.PingContext(ctx); err != nil {
		return nil, fmt.Errorf("cannot connect to database %s: %w", c.Name, err)
	}
	p := c.Prefix
	var out []DBFinding
	// siteurl/home should be plain URLs; anything else is an injection.
	rows, err := db.QueryContext(ctx, "SELECT option_name, option_value FROM `"+p+"options` WHERE option_name IN ('siteurl','home')")
	if err == nil {
		for rows.Next() {
			var name, val string
			if rows.Scan(&name, &val) == nil && strings.ContainsAny(val, "<>\"'") {
				out = append(out, DBFinding{Table: p + "options", Row: "option_name=" + name, Signature: "DB.Injected.SiteURL",
					Column: "option_value", Category: "siteurl", Snippet: snippetAround(val, []int{0, min(len(val), 200)})})
			}
		}
		rows.Close()
	}
	candidates := []struct {
		table, key, col string
	}{
		{p + "options", "option_name", "option_value"},
		{p + "posts", "ID", "post_content"},
		{p + "postmeta", "meta_id", "meta_value"},
	}
	for _, t := range candidates {
		q := fmt.Sprintf("SELECT `%s`, `%s` FROM `%s` WHERE `%s` LIKE '%%<script%%' OR `%s` LIKE '%%<iframe%%' OR `%s` LIKE '%%<?php%%' LIMIT 20000",
			t.key, t.col, t.table, t.col, t.col, t.col)
		rows, err := db.QueryContext(ctx, q)
		if err != nil {
			continue // table missing (multisite/custom prefix)
		}
		for rows.Next() {
			var key string
			var val sql.NullString
			if rows.Scan(&key, &val) != nil || (t.key == "option_name" && skipOptions[key]) {
				continue
			}
			if d := ScanValueDetail(val.String); d.Signature != "" {
				out = append(out, DBFinding{Table: t.table, Row: t.key + "=" + key, Signature: d.Signature,
					Column: t.col, Category: d.Category, Snippet: d.Snippet})
			}
		}
		rows.Close()
	}
	return out, nil
}

// ExternalScripts lists third-party script hosts referenced by a value
// (informational; used in tests and for future reputation checks).
func ExternalScripts(v string) []string {
	var hosts []string
	for _, m := range reScriptSrc.FindAllStringSubmatch(v, 20) {
		hosts = append(hosts, strings.ToLower(m[1]))
	}
	return hosts
}
