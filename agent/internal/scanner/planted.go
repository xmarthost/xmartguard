package scanner

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// A PHP file planted in WordPress core's asset folders. WordPress keeps no
// PHP file in wp-admin/css, wp-admin/images, wp-includes/css or
// wp-includes/images, and no plugin writes there. A dropper copies one
// name into every core folder so that deleting one copy leaves the others
// (business200, 2026-10-26: worksec.php in 42 core folders of one site, no
// finding, because each copy's content passed the content rules).

// coreAssetDirs hold no PHP file in any WordPress release
// (wp-includes/fonts does since 6.5).
var coreAssetDirs = []string{"wp-admin/css", "wp-admin/images", "wp-includes/css", "wp-includes/images"}

// coreDirs are the core folders a dropper fills (counted for the spray).
var coreDirs = []string{"wp-admin", "wp-admin/css", "wp-admin/images", "wp-admin/includes", "wp-admin/js", "wp-admin/maint",
	"wp-admin/network", "wp-admin/user", "wp-includes", "wp-includes/css", "wp-includes/images", "wp-includes/js",
	"wp-includes/fonts", "wp-includes/ID3", "wp-includes/IXR", "wp-includes/Text", "wp-includes/SimplePie",
	"wp-includes/Requests", "wp-includes/PHPMailer", "wp-includes/pomo", "wp-includes/widgets", "wp-includes/blocks",
	"wp-includes/rest-api", "wp-includes/customize", "wp-includes/certificates", "wp-includes/sitemaps",
	"wp-includes/sodium_compat", "wp-includes/theme-compat", "wp-includes/html-api", "wp-includes/block-supports",
	"wp-includes/assets", "wp-includes/l10n", "wp-includes/style-engine", "wp-includes/interactivity-api",
	"wp-includes/php-compat", "wp-includes/block-patterns", "wp-includes/block-bindings"}

// sprayCopies: the same name in this many other core folders, one copy in
// an asset folder, is a dropper (core's own names are never in them).
const sprayCopies = 3

// sprayed remembers the droppers found (site root and file name, with the
// time): the copies are quarantined one by one, and the last ones would no
// longer see enough others.
var sprayed sync.Map

const sprayedFor = 24 * time.Hour

// plantedInCore judges a PHP file that is not an official WordPress file
// by where it is: directly in a core asset folder of a WordPress site it
// is suspicious (the AI scanner looks at it); with copies of its name in
// other core folders it is malware, every copy in every core folder.
func plantedInCore(path string) *Detection {
	var root, rel string
	for _, top := range []string{"/wp-admin/", "/wp-includes/"} {
		if i := strings.LastIndex(path, top); i > 0 {
			root, rel = path[:i], path[i+1:]
			break
		}
	}
	if root == "" {
		return nil
	}
	dir, base := filepath.Dir(rel), filepath.Base(rel)
	asset := slices.Contains(coreAssetDirs, dir)
	if !asset && !slices.Contains(coreDirs, dir) {
		return nil
	}
	key := root + "\x00" + base
	spray := &Detection{CatVirus, "PHP.Planted.WordPressCoreSpray"}
	if t, ok := sprayed.Load(key); ok && time.Since(t.(time.Time)) < sprayedFor {
		return spray
	}
	// Only a name that is in an asset folder counts (four lookups for any
	// other file in core: a site on a WordPress release newer than the
	// known-file list has a thousand of them).
	stat := func(d string) bool {
		st, err := os.Lstat(filepath.Join(root, d, base))
		return err == nil && st.Mode().IsRegular()
	}
	if !asset && !slices.ContainsFunc(coreAssetDirs, stat) {
		return nil
	}
	// A WordPress site (not a folder that happens to be called so).
	if st, err := os.Stat(filepath.Join(root, "wp-includes", "version.php")); err != nil || !st.Mode().IsRegular() {
		return nil
	}
	copies := 0
	for _, d := range coreDirs {
		if d != dir && stat(d) {
			copies++
		}
	}
	if copies >= sprayCopies {
		sprayed.Store(key, time.Now())
		return spray
	}
	if asset {
		return &Detection{CatSuspicious, "PHP.Planted.WordPressCoreAssets"}
	}
	return nil
}

// Hidden PHP files and PHP in the logs folder (business100, 2026-10-26:
// two SEO doorway farms, sahibsul and bashopco, with no finding). The
// doorway's self-healing kit kept 27 dormant copies named
// .sys_<hex>.php, .sess_<hex>.php, .tmp_<hex>.php and .cache_<hex>.php
// (mode 000, switched on again when the doorway was removed) and its
// restore scripts in ~/logs/ (cache_gc.php, restore_config.php). Their
// content passed the content rules; the place and the name do not.

// reHiddenRandomPHP: a hidden PHP file named by random hex (a word and an
// underscore may come first).
var reHiddenRandomPHP = regexp.MustCompile(`(?i)^\.(?:[a-z]{2,12}[_-])?[0-9a-f]{8,}\.(?:php\d?|phtml|inc)$`)

// reUpdaterTemp: ".temp.1746060994092300511.Server.php" (group 1: the
// name of the file it is a copy of).
var reUpdaterTemp = regexp.MustCompile(`^\.temp\.\d{16,20}\.([^/]+\.php)$`)

// devDotfiles are hidden PHP files that developer tools put into plugins
// and packages (code style, IDE and test settings), and applications'
// settings (Laravel 4's .env.php, .env.local.php, PsySH's .psysh.php,
// Filament's .stubs.php for IDEs, Sami's .sami.php documentation settings).
func devDotfile(base string) bool {
	b := strings.ToLower(base)
	for _, p := range []string{".php", ".rector", ".phan", ".psalm", ".env"} {
		if strings.HasPrefix(b, p) {
			return true
		}
	}
	// Whole names only: ".stubs_9f3a1c7e.php" is a planted copy.
	switch b {
	case ".psysh.php", ".stubs.php", ".sami.php":
		return true
	}
	return false
}

// plantedByName judges a PHP file by its name and folder (and, for a
// hidden one, its permissions: mode returns -1 when unknown).
func plantedByName(path string, mode func(string) int) *Detection {
	base := filepath.Base(path)
	parts := strings.Split(path, "/")
	home := homeDepth(parts)
	if home < 0 || len(parts) <= home+1 {
		return nil
	}
	// ~/logs/ holds the web server's access logs, never a script.
	if parts[home+1] == "logs" {
		return &Detection{CatVirus, "PHP.Planted.InLogsFolder"}
	}
	if !strings.HasPrefix(base, ".") || devDotfile(base) {
		return nil
	}
	// A package's own tests keep hidden samples (PHP_CodeSniffer's .inc
	// cases, atoum's .atoum.php): the content rules still read them.
	if rePackageTests.MatchString(path) && !reHiddenRandomPHP.MatchString(base) && mode(path) != 0 {
		return nil
	}
	switch {
	case reHiddenRandomPHP.MatchString(base):
		return &Detection{CatVirus, "PHP.Planted.HiddenRandomName"}
	case mode(path) == 0:
		// Hidden and with no permission at all: a dormant copy kept for
		// switching back on.
		return &Detection{CatVirus, "PHP.Planted.HiddenDormant"}
	}
	// An updater's working copy: ".temp.<nanoseconds>.<name>" written
	// beside the file it replaces (WooCommerce, Elementor and Redux files
	// under .wp-toolkit_R and plugin folders, business200, 2026-11-01).
	// Only with that file next to it; the content rules still read it.
	if m := reUpdaterTemp.FindStringSubmatch(base); m != nil && mode(filepath.Join(filepath.Dir(path), m[1])) >= 0 {
		return nil
	}
	return &Detection{CatSuspicious, "PHP.Planted.HiddenFile"}
}

// appleDouble: a macOS metadata file (magic 0x00051607). Archives made on a
// Mac carry one per file, named "._" plus the file's name, often under
// __MACOSX/ (server1, 2026-10-28: 9,790 of them in one Laravel upload).
func appleDouble(content []byte) bool {
	return len(content) >= 4 && content[0] == 0 && content[1] == 5 && content[2] == 0x16 && content[3] == 7
}

// inertPHP: a PHP file that runs nothing. Its code stops at once
// (LiteSpeed Cache's .litespeed_conf.php: "<?php exit; ?>" and its
// settings as JSON; Joomla's page cache: '<?php die("Access Denied"); ?>'
// and the saved page) or only returns a table of strings (PicoFeed's
// .wsj.com.php site rules). Not a phar: its stub never runs when a file
// inside it is opened (phar://).
// stopTerm: a piece of an exit message that runs nothing.
const stopTerm = `(?:'[^'\\]*'|"[^"\\$]*"|\d+|__LINE__|__FILE__|__DIR__|basename\s*\(\s*__FILE__\s*\))`

func inertPHP(content []byte) bool {
	c := bytes.TrimLeft(content, " \t\r\n\ufeff")
	if !bytes.HasPrefix(c, []byte("<?php")) || reHaltCompiler.Match(c) {
		return false
	}
	// The lexer starts outside PHP: give it the open tag too, or a "//"
	// comment before the first statement stays (getID3's demos).
	code := stripPHPComments(c)[5:]
	code = bytes.TrimSpace(code)
	// Nothing after the tag ("<?php\n", 6 bytes): no code to run.
	if len(code) == 0 || reStopNow.Match(code) {
		return true
	}
	// A guard and then only text (CodeIgniter's application/logs/log-*.php:
	// "defined('BASEPATH') OR exit(...); ?>" and the log lines, which quote
	// attackers' requests): whatever the guard does, no code follows.
	if m := reGuardThenText.FindIndex(code); m != nil && !bytes.Contains(code[m[1]:], []byte("<?")) {
		return true
	}
	if guardThenReturn(code) {
		return true
	}
	if !bytes.HasPrefix(code, []byte("return")) {
		return false
	}
	bare := reStrLit.ReplaceAll(code, nil)
	for _, m := range reCallName.FindAllSubmatch(bare, -1) {
		if !bytes.EqualFold(m[1], []byte("array")) {
			return false
		}
	}
	// No variable, command, or other file pulled in ("return require
	// 'x.php';" runs that file).
	return !bytes.Contains(bare, []byte("$")) && !bytes.Contains(bare, []byte("`")) && !reLoadsCode.Match(bare)
}

// guardThenReturn: code that refuses a direct request and otherwise only
// returns a fixed text (BoldGrid Backup's wp-content/.boldgrid-backup-
// locator.php returns its backup folder; business500 liberato,
// 2026-11-05: quarantined as a hidden PHP file and rewritten by the
// plugin 5,073 times). Only test functions and header(); no request data
// but SCRIPT_FILENAME, no variable call, no other file.
func guardThenReturn(code []byte) bool {
	if !reReturnLiteral.Match(code) {
		return false
	}
	bare := reStrLit.ReplaceAll(code, nil)
	if bytes.Contains(bare, []byte("`")) || reLoadsCode.Match(bare) || reVarCall.Match(bare) || reRequestData.Match(code) {
		return false
	}
	for _, m := range reCallName.FindAllSubmatch(bare, -1) {
		if !guardCalls[strings.ToLower(string(m[1]))] {
			return false
		}
	}
	return true
}

var (
	reReturnLiteral = regexp.MustCompile(`\breturn\s*(?:'(?:[^'\\]|\\.)*'|"(?:[^"\\$]|\\.)*")\s*;\s*(?:\?>\s*)?$`)
	reVarCall       = regexp.MustCompile(`\$\w+\s*(?:\[[^\]]*\]\s*)*\(|\)\s*\(`)
	reRequestData   = regexp.MustCompile(`(?i)\$_(?:GET|POST|REQUEST|COOKIE|FILES|ENV)\b|\$GLOBALS|php://|\$_SERVER\s*\[\s*(?:['"](?:HTTP_|QUERY|REQUEST_URI|PATH_INFO|ARGV)|[^'"\s])`)
	guardCalls      = map[string]bool{"if": true, "isset": true, "realpath": true, "count": true, "get_included_files": true,
		"header": true, "defined": true, "exit": true, "die": true, "basename": true, "dirname": true, "strtolower": true, "is_string": true, "http_response_code": true}
)

var (
	reLoadsCode = regexp.MustCompile(`(?i)\b(?:include|require|include_once|require_once|eval|new|static|self|parent)\b|::|<<<`)
	// exit; die(); die("Access Denied"); (a plain string: nothing in it runs)
	// (exit(0) too: Sucuri's audit queue and failed-login files.)
	// exit/die first, its message only literals and the file's own
	// constants (getID3's demos: die('...'.__LINE__.' in demos/'.basename(__FILE__))).
	reStopNow       = regexp.MustCompile(`^(?:exit|die)\s*(?:\(\s*(?:` + stopTerm + `(?:\s*\.\s*` + stopTerm + `)*)?\s*\))?\s*(?:;|\?>)`)
	reGuardThenText = regexp.MustCompile(`(?i)^(?:defined\s*\(\s*['"]\w+['"]\s*\)\s*(?:or|\|\|)\s*(?:exit|die)\s*(?:\(\s*(?:'[^'\\]*'|"[^"\\$]*")?\s*\))?\s*;?\s*\?>)`)
	reHaltCompiler  = regexp.MustCompile(`(?i)__halt_compiler`)
	reStrLit        = regexp.MustCompile(`'(?:[^'\\]|\\.)*'|"(?:[^"\\$]|\\.)*"`)
	reCallName      = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
)

// reHiddenHex: a hidden file named only by random hex, with no extension
// (".068e9e7e23b9443901c35da3e0603ed5609de66aa").
var reHiddenHex = regexp.MustCompile(`(?i)^\.[0-9a-f]{32,64}$`)

// hiddenHexScript: PHP code in a hidden file of an account named only by
// random hex. A self-healing worm (s1, 2026-11-06: kiccom, anarkali,
// lcciweb, rahimand) keeps such copies in the home folder, ~/.cache and
// CageFS tmp and runs them from cron every minute; the copy in the home
// folder had no finding at all. No program names its files that way.
func hiddenHexScript(path string, content []byte) *Detection {
	if !reHiddenHex.MatchString(filepath.Base(path)) || homeDepth(strings.Split(path, "/")) < 0 {
		return nil
	}
	head := bytes.TrimLeft(content[:min(len(content), 512)], " \t\r\n\ufeff")
	if bytes.HasPrefix(head, []byte("#!")) {
		if i := bytes.IndexByte(head, '\n'); i > 0 {
			head = bytes.TrimLeft(head[i+1:], " \t\r\n")
		}
	}
	if !bytes.HasPrefix(bytes.ToLower(head), []byte("<?php")) && !bytes.HasPrefix(head, []byte("<?=")) {
		return nil
	}
	return &Detection{CatVirus, "PHP.Planted.HiddenRandomName"}
}

// plantedMode is a file's permission bits, or -1.
func plantedMode(path string) int {
	st, err := os.Lstat(path)
	if err != nil {
		return -1
	}
	return int(st.Mode().Perm())
}
