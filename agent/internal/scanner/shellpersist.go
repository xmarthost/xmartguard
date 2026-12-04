package scanner

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
)

// A compromised cPanel account on business100 (2026-12-04; accounts
// thespark, alaikabl, ajokaorg, gunsacce, otctdnwa, tecnsolu). The scanner
// had disabled the miner's crontab line, but the rest stayed:
//
//   - the shell's startup files: ~/.bashrc ran a gzip+base64 payload through
//     eval ("# System font configuration") and a base64 command piped to
//     bash that restarted the miner ("# DO NOT REMOVE THIS LINE. SEED PRNG.
//     #defunct-kernel"); ~/.bash_profile preloaded a library from the
//     account (LD_PRELOAD=~/.local/lib/libglib-2.0.so.0); ~/.ssh/rc, run on
//     every SSH login, asked for a password and killed the session (the
//     owner locked out). None were read: a file without an extension is
//     judged only if it starts like a script.
//   - the miner itself, ~/.config/htop/defunct (a stripped static program,
//     run as "[mm_percpu_wq]"), outside the website folders the program
//     rules look at.
//   - web shells: 557-590 KB files of thousands of `$z .= "xxxx";` base64
//     pieces decoded twice and eval'd; a loader building its URL from
//     arrays of single characters, fetching code with curl and including
//     it from tmpfile(); the "Web Console" shell; a file manager hiding
//     paths behind look-alike symbols.
//   - Indonesian gambling doorways (KL108, SUPER33, JANJI33: "Slot88") in
//     folders of the WordPress sites, and the generator writing them from
//     list.txt, path.txt and template.php.

// shellStartupFiles are the files a shell runs on its own.
var shellStartupFiles = map[string]bool{".bashrc": true, ".bash_profile": true, ".bash_login": true, ".bash_logout": true,
	".profile": true, ".zshrc": true, ".zprofile": true, ".kshrc": true, ".cshrc": true, ".tcshrc": true}

var (
	// An encoded command run: `echo <base64>|base64 -d|bash`,
	// `eval "$(echo '<base64>' | base64 -d | gunzip)"`, also with xxd/openssl.
	reShellDecodeRun  = regexp.MustCompile(`(?:base64\s+(?:-d|--decode|-D)|xxd\s+-r|openssl\s+(?:enc\s+)?-?base64\s+-d)[^\n|;]*(?:\|\s*(?:gunzip|zcat|gzip\s+-d|xz\s+-d|bzip2\s+-d)[^\n|;]*)?\|\s*(?:ba|z|k|da)?sh\b`)
	reShellEvalDecode = regexp.MustCompile(`\beval\s+["']?\$\(\s*(?:echo|printf)[^\n]{40,}?\|\s*(?:base64\s+(?:-d|--decode)|xxd\s+-r)`)
	// A long base64 blob in a shell startup file.
	reShellBlob = regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}`)
	// A library from the account preloaded into every program.
	reShellPreload = regexp.MustCompile(`(?m)^[^#\n]*\bLD_PRELOAD=["']?(?:/home\d*/|~/|\$HOME/|\$\{HOME\}/)`)
	// A program renamed like a kernel thread when started.
	reShellKthreadName = regexp.MustCompile(`exec\s+-a\s+["']?\[`)
)

// shellStartup judges a shell startup file of an account, and ~/.ssh/rc.
func shellStartup(path string, content []byte) *Detection {
	base := filepath.Base(path)
	sshRC := base == "rc" && filepath.Base(filepath.Dir(path)) == ".ssh"
	if !shellStartupFiles[base] && !sshRC || len(content) > 1<<20 {
		return nil
	}
	switch {
	case reShellDecodeRun.Match(content), reShellEvalDecode.Match(content):
		return &Detection{CatVirus, "Shell.Persistence.EncodedCommand"}
	case reShellPreload.Match(content):
		return &Detection{CatVirus, "Shell.Persistence.LibraryPreload"}
	case reShellKthreadName.Match(content):
		return &Detection{CatVirus, "Shell.Persistence.KernelThreadName"}
	case sshRC && reShellBlob.Match(content):
		// ~/.ssh/rc runs before the login shell; a blob there hides code.
		return &Detection{CatVirus, "Shell.Persistence.SSHRC"}
	}
	return nil
}

var (
	// `$z .= "UEQ5";` thousands of times: a payload cut into base64 pieces.
	reChunkPiece = regexp.MustCompile(`\$\w{1,20}\s*\.=\s*["'][A-Za-z0-9+/=]{2,24}["']\s*;`)
	// A URL spelled as an array of single characters: ['h', 't', 't', 'p'.
	reCharArrayURL = regexp.MustCompile(`\[\s*['"]h['"]\s*,\s*['"]t['"]\s*,\s*['"]t['"]\s*,\s*['"]p['"]`)
	reVarInclude   = regexp.MustCompile(`(?i)\b(?:include|require)(?:_once)?\s*\(?\s*\$\w+`)
	// A path disguised by swapping "/", "\", "." and ":" for look-alikes.
	rePathSwap = regexp.MustCompile(`\[\s*["']/["']\s*,\s*["']\\\\["']\s*,\s*["']\.["']\s*,\s*["']:["']\s*\]`)
	// Doorway generator: a page per line of list.txt into the folders of
	// path.txt, from template.php.
	reDoorGen = regexp.MustCompile(`(?s)list\.txt.*path\.txt|path\.txt.*list\.txt`)
)

// incidentShells holds the web shell families of the business100 incident.
func incidentShells(ext string, content, low []byte) *Detection {
	php := strings.HasPrefix(ext, ".php") || ext == ".phtml" || ext == ".inc" || ext == ""
	if !php || !bytes.Contains(low, []byte("<?")) {
		return nil
	}
	switch {
	case bytes.Contains(low, []byte("eval(")) && bytes.Contains(low, []byte("base64_decode")) && len(reChunkPiece.FindAllIndex(content, 200)) >= 200:
		return &Detection{CatVirus, "PHP.Obfuscated.ChunkedBase64Eval"}
	case bytes.Contains(low, []byte("tmpfile()")) && bytes.Contains(low, []byte("stream_get_meta_data")) && reVarInclude.Match(content) &&
		(bytes.Contains(low, []byte("curl_exec")) || bytes.Contains(low, []byte("file_get_contents"))):
		return &Detection{CatVirus, "PHP.Backdoor.RemoteTempInclude"}
	case reCharArrayURL.Match(content) && reVarInclude.Match(content) && (bytes.Contains(low, []byte("curl_exec")) || bytes.Contains(low, []byte("file_get_contents"))):
		return &Detection{CatVirus, "PHP.Backdoor.RemoteTempInclude"}
	case bytes.Contains(low, []byte("web console v")) && bytes.Contains(low, []byte("nickola")):
		return &Detection{CatVirus, "PHP.Webshell.WebConsole"}
	case rePathSwap.Match(content) && (bytes.Contains(low, []byte("scandir")) || bytes.Contains(low, []byte("$_files"))):
		return &Detection{CatVirus, "PHP.Webshell.FileManager"}
	// The generator's page template: the brand printed into the title and
	// all over a slot site's copy ("<title><?php echo $BRANDS ?> | ...
	// Slot88").
	case bytes.Count(content, []byte("$BRANDS")) >= 20 && (reGamblingBrand.Match(content) || reGamblingCore.Match(content)):
		return &Detection{CatVirus, "PHP.SEOSpam.DoorwayTemplate"}
	case bytes.Contains(low, []byte("template.php")) && reDoorGen.Match(low) && bytes.Contains(low, []byte("mkdir")) &&
		(bytes.Contains(low, []byte("file_put_contents")) || bytes.Contains(low, []byte("fwrite"))):
		return &Detection{CatVirus, "PHP.SEOSpam.DoorwayGenerator"}
	}
	return nil
}

// reGamblingBrand: Indonesian slot brands named with a number (Slot88,
// KL108, JANJI33, SUPER33), which \bslot\b does not match.
var reGamblingBrand = regexp.MustCompile(`(?i)\bslot\d{2,4}\b|\b(?:janji|super|kl|gacor|hoki|mpo|toto|wd|jp)\d{2,4}\b`)

// gamblingDoorwayFolder: a gambling page as the index of a folder of a
// WordPress site (example.com/push-up-bras/index.html), written by a
// doorway generator rather than saved from the site: its title and
// descriptions sell slots and the page names slot brands. A real gambling
// site has its own document root, not a folder of a WordPress site.
func gamblingDoorwayFolder(path, ext string, content []byte) *Detection {
	if ext != ".html" && ext != ".htm" && ext != ".php" {
		return nil
	}
	name := strings.ToLower(filepath.Base(path))
	if name != "index.html" && name != "index.htm" && name != "index.php" && name != "template.php" {
		return nil
	}
	dir := filepath.Dir(path)
	if name != "template.php" {
		dir = filepath.Dir(dir)
	}
	if !isWPRoot(dir) {
		return nil
	}
	// Slot words all over the page (SUNDA787 "Slot Gacor": "slot" 94
	// times), or numbered slot brands (KL108 "Slot88": 120 times).
	if gamblingTitle(content) && len(reGamblingHead.FindAllIndex(content, 30)) >= 30 ||
		gamblingBrandHead(content) && len(reGamblingBrand.FindAllIndex(content, 20)) >= 20 {
		return &Detection{CatVirus, "HTML.SEOSpam.GamblingDoorway"}
	}
	return nil
}

// gamblingTitle: the title and descriptions hold three gambling words, one
// of them a core one ("Situs Slot Gacor Bet 200 ... Sunda787").
func gamblingTitle(content []byte) bool {
	head := content[:min(len(content), 32<<10)]
	n, core := 0, false
	for _, m := range reHeadText.FindAllSubmatch(head, 12) {
		t := append(m[1], m[2]...)
		n += len(reGamblingHead.FindAllIndex(t, 10))
		core = core || reGamblingCore.Match(t)
	}
	return core && n >= 3
}

// gamblingBrandHead: the title or description names a numbered slot brand.
func gamblingBrandHead(content []byte) bool {
	head := content[:min(len(content), 16<<10)]
	for _, m := range reHeadText.FindAllSubmatch(head, 12) {
		if reGamblingBrand.Match(append(m[1], m[2]...)) {
			return true
		}
	}
	return false
}

// accountConfigProgram: a program in the account's ~/.config (the miner
// was ~/.config/htop/defunct). Applications keep settings there, not
// programs.
func accountConfigProgram(path string) bool {
	parts := strings.Split(path, "/")
	d := homeDepth(parts)
	return d > 0 && len(parts) > d+2 && parts[d+1] == ".config" && !reDevDir.MatchString(path) && !reSharedLib.MatchString(filepath.Base(path))
}
