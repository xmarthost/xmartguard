package scanner

import (
	"bytes"
	"regexp"
	"strings"
)

// analyze runs the heuristic analyzers appropriate for the file extension.
func analyze(ext string, content []byte) *Detection {
	if d := zipPolyglot(ext, content); d != nil {
		return d
	}
	if ext == ".ini" || ext == ".htaccess" {
		if d := configLoader(content); d != nil {
			return d
		}
	}
	if ext == ".htaccess" {
		if d := htaccessHack(content); d != nil {
			return d
		}
	}
	if d := markupInImage(ext, content); d != nil {
		if v := analyzePHP(content); v != nil {
			return codeInNonScript(ext, v, content)
		}
		return d
	}
	// A file without an extension is only a PHP script if it starts like one
	// (stats caches such as tmp/analog/cache hold logged attack URLs as text).
	if ext == "" && !startsLikeScript(content) {
		return nil
	}
	if d := phishingKit(ext, content); d != nil {
		return d
	}
	if d := realtimeKit(ext, content); d != nil {
		return d
	}
	if d := downloadLure(ext, content); d != nil {
		return d
	}
	if d := kitFamilies(ext, content); d != nil {
		return d
	}
	if d := defacement(ext, content); d != nil {
		return d
	}
	switch {
	case ext == ".js":
		if v := analyzeJS(content); v != nil {
			return &Detection{v.category, v.signature}
		}
	case ext == "", strings.HasPrefix(ext, ".php"), ext == ".phtml", ext == ".pht", ext == ".inc",
		ext == ".phps", ext == ".phar", ext == ".html", ext == ".htm", ext == ".suspected":
		if v := analyzePHP(content); v != nil {
			return &Detection{v.category, v.signature}
		}
	default:
		// Images/text/other extensions that smuggle PHP code. (A Perl,
		// Python or shell program that writes PHP carries it as text:
		// SquirrelMail's conf.pl. A weak sign there is no finding; code the
		// analyzer calls malicious still is, shebang or not, since PHP runs
		// such a file when another script includes it.)
		if v := analyzePHP(content); v != nil && !(v.category == CatSuspicious && otherInterpreter(content)) {
			return codeInNonScript(ext, v, content)
		}
		if d := scriptInImage(ext, content); d != nil {
			return d
		}
	}
	return nil
}

// codeInNonScript: PHP inside a non-script file. In an image, code the
// analyzer calls malicious (eval of input, shell commands, droppers) is a
// backdoor waiting to be included, so it is a virus; anything else stays
// suspicious (image polyglots, CTF samples).
func codeInNonScript(ext string, v *verdict, content []byte) *Detection {
	if imageExts[ext] && v.category == CatVirus {
		return &Detection{CatVirus, "Disguised.PHPInImage"}
	}
	// A whole PHP program under a data/style/media name: the analyzer's
	// malicious verdict stands (hidden loaders like crontrol-82.dat).
	if v.category == CatVirus && disguiseExts[ext] && bytes.HasPrefix(bytes.TrimLeft(content[:min(len(content), 256)], " \t\r\n\ufeff"), []byte("<?php")) {
		return &Detection{CatVirus, "Disguised.PHPFile"}
	}
	return &Detection{CatSuspicious, "PHP.Suspicious.CodeInNonScript"}
}

// disguiseExts are names a PHP program has no reason to carry.
var disguiseExts = map[string]bool{".dat": true, ".class": true, ".css": true, ".flv": true, ".haxor": true, ".tmp": true, ".txt": true, ".ico": true}

var reImgScript = regexp.MustCompile(`(?is)<script[^>]*>[^<]{0,1000}?(?:window\.location|document\.location|location\.(?:href|replace)|eval\s*\(|atob\s*\(|fromCharCode|document\.write)`)

// scriptInImage flags a real image that carries a script with a redirect
// or decoder (SEO spam and drive-by redirects appended to images).
func scriptInImage(ext string, content []byte) *Detection {
	if !imageExts[ext] || !bytes.Contains(bytes.ToLower(content), []byte("<script")) {
		return nil
	}
	// A whole HTML page under an image name is markupInImage's to judge
	// (CDN challenge and error pages saved by image importers are common).
	if head := bytes.TrimLeft(content[:min(len(content), 512)], " \t\r\n\ufeff"); len(head) > 0 && head[0] == '<' {
		return nil
	}
	if reImgScript.Match(content) {
		return &Detection{CatSuspicious, "Disguised.ScriptInImage"}
	}
	return nil
}

// AnalyzeScript runs the heuristic analyzer on content that is not a file
// (for example a database value). kind is "js" or "php".
func AnalyzeScript(kind string, content []byte) *Detection {
	var v *verdict
	if kind == "js" {
		v = analyzeJS(content)
	} else {
		v = analyzePHP(content)
	}
	if v == nil {
		return nil
	}
	return &Detection{v.category, v.signature}
}

func startsLikeScript(content []byte) bool {
	head := bytes.TrimLeft(content[:min(len(content), 512)], " \t\r\n\ufeff")
	// A comment line before the code (kits sign their files with
	// "<!-- https://t.me/… -->" and hide them without an extension).
	if bytes.HasPrefix(head, []byte("<!--")) {
		if i := bytes.Index(head, []byte("-->")); i > 0 && i < 300 {
			head = bytes.TrimLeft(head[i+3:], " \t\r\n")
		}
	}
	return bytes.HasPrefix(head, []byte("<?")) || bytes.HasPrefix(head, []byte("#!"))
}

// otherInterpreter: a script whose first line names another language's
// interpreter (#!/usr/bin/perl, #!/usr/bin/env python3).
func otherInterpreter(content []byte) bool {
	if !bytes.HasPrefix(content, []byte("#!")) {
		return false
	}
	line, _, _ := bytes.Cut(content[:min(len(content), 200)], []byte("\n"))
	return !bytes.Contains(line, []byte("php"))
}

// zipPolyglot: a script PHP runs that is really a ZIP archive. PHP prints
// the archive's binary header as text and runs the code of an entry stored
// uncompressed; that code includes the file itself as a phar
// ("php://filter/string.rot13|convert.base64-decode|zlib.inflate/resource=phar://"
// . __FILE__ . "/<entry>"), so the real shell sits compressed and encoded
// in a second entry, out of reach of text rules. superfast, bookbymarye.com
// (2026-12-03): legal-notice/uploads/icons/v1/src/mel/oluf/admin.php, a
// 24 KB loader behind comment noise and mixed-case names, missed by every
// scan. No genuine .php file starts with a ZIP header.
func zipPolyglot(ext string, content []byte) *Detection {
	runs := strings.HasPrefix(ext, ".php") && ext != ".phar" && ext != ".phps" || ext == ".phtml" || ext == ".pht" || ext == ".inc"
	if !runs || !bytes.HasPrefix(content, []byte("PK\x03\x04")) {
		return nil
	}
	low := lowerASCII(content)
	if !bytes.Contains(low, []byte("<?php")) && !bytes.Contains(low, []byte("<?=")) {
		return nil
	}
	if bytes.Contains(low, []byte("__file__")) && (bytes.Contains(low, []byte("include")) || bytes.Contains(low, []byte("require"))) {
		return &Detection{CatVirus, "PHP.Loader.ZipPolyglot"}
	}
	return &Detection{CatSuspicious, "PHP.Suspicious.ZipAsPHP"}
}
