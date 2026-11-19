package scanner

import (
	"bytes"
	"regexp"
	"strings"
)

// Phishing kits from two abuse reports (Netcraft via Hetzner, 2026-11-18),
// both missed by the scanner:
//
//   - business800, raifainternational.com/sp/ and /rp/: two WordPress
//     installs whose "Blog Home" block template (a wp_template row, so in
//     the database, not in a file) replaced the home page with a fake
//     "Security Check" behind Cloudflare Turnstile; once the widget calls
//     back, the script sends the visitor to an outside fake Microsoft
//     sign-in. The scanner read the clean WordPress files; the database
//     scan only knew injected scripts and ClickFix.
//   - superfast, prh-asiakas.cheapticketo.com: a saved copy of a Finnish
//     authority's page posting to api/send.php, which sends name, birth
//     date, IBAN, bank and business id to a Telegram bot. The Telegram
//     rule only knew kits asking for card numbers, CVVs or PINs together
//     with the visitor's address.
//   - and an 89-byte index.php on the same account sending every visitor
//     to "https://login.<something>.live/<token>".

var (
	// A CAPTCHA widget whose success runs the page's own function.
	reGateWidget = regexp.MustCompile(`(?i)class\s*=\s*["'][^"']*\b(?:cf-turnstile|g-recaptcha|h-captcha)\b[^"']*["'][^>]*\bdata-callback\s*=`)
	// What such a page tells the visitor.
	reGateWording = regexp.MustCompile(`(?i)security\s+check|verif(?:y|ying|ication)\s+(?:that\s+)?you(?:'|’|\s+a)re\s+(?:a\s+)?human|confirm\s+(?:that\s+)?you(?:'|’|\s+a)re\s+(?:a\s+)?human|checking\s+your\s+browser|human\s+verification`)
	// A constant holding an outside address...
	reGateURLVar = regexp.MustCompile(`(?:const|let|var)\s+([A-Za-z_$][\w$]{0,40})\s*=\s*['"]https?://[^'"\s]{4,}['"]`)
	// ...or the address itself, opened by the script.
	reGateNavDirect = regexp.MustCompile(`(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\(\s*|window\.open\(\s*)['"]https?://`)
)

// gateNavigates: the script sends the visitor to an outside address, given
// directly or through a constant.
func gateNavigates(content []byte) bool {
	if reGateNavDirect.Match(content) {
		return true
	}
	for _, m := range reGateURLVar.FindAllSubmatch(content, 10) {
		name := regexp.QuoteMeta(string(m[1]))
		re, err := regexp.Compile(`(?:location(?:\.href)?\s*=\s*|location\.(?:replace|assign)\(\s*|window\.open\(\s*)` + name + `\b`)
		if err == nil && re.Match(content) {
			return true
		}
	}
	return false
}

// CaptchaGatePage reports a fake human check that sends the visitor on to
// an outside address once the CAPTCHA widget is solved: the front door of a
// phishing kit (it keeps scanners and reviewers away from the sign-in page
// behind it). Used for files and for database rows (a WordPress template,
// post or widget).
func CaptchaGatePage(content []byte) bool {
	if len(content) > 2<<20 {
		return false
	}
	low := lowerASCII(content)
	if !bytes.Contains(low, []byte("data-callback")) || !bytes.Contains(low, []byte("<script")) {
		return false
	}
	if !bytes.Contains(low, []byte("turnstile")) && !bytes.Contains(low, []byte("recaptcha")) && !bytes.Contains(low, []byte("hcaptcha")) && !bytes.Contains(low, []byte("h-captcha")) {
		return false
	}
	return reGateWidget.Match(content) && reGateWording.Match(content) && gateNavigates(content)
}

var (
	// Request data a script reads.
	reReadsRequest = regexp.MustCompile(`\$_(?:POST|REQUEST|GET)\b|php://input`)
	// Identity and banking details a kit asks for. Words, not field names
	// only: kits label them in the message they send.
	reIdentityWord = regexp.MustCompile(`(?i)\b(?:iban|bic|swift|bank(?:_?name)?|sort[_ -]?code|routing(?:[_ -]?number)?|account[_ -]?number|card[_ -]?number|cardnumber|cvv|cvc|ssn|social[_ -]?security|passport|birth[_-]?date|date[_ -]?of[_ -]?birth|dob|business[_-]?id|tax[_-]?id|national[_-]?id|password|otp)\b`)
)

// identityKind folds a word to its kind.
func identityKind(w string) string {
	w = strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(w))
	switch w {
	case "bic", "swift":
		return "iban"
	case "bankname":
		return "bank"
	case "routingnumber":
		return "routing"
	case "cardnumber":
		return "card"
	case "cvc":
		return "cvv"
	case "socialsecurity":
		return "ssn"
	case "dateofbirth", "dob":
		return "birthdate"
	}
	return w
}

// financialKinds: at least one of them makes it a fraud kit; a contact or
// order form sent to Telegram asks for none.
var financialKinds = map[string]bool{"iban": true, "bank": true, "sortcode": true, "routing": true, "accountnumber": true, "card": true, "cvv": true, "ssn": true}

// phishIdentityBackend: a script sending to a Telegram bot what a visitor
// typed, asking for at least three kinds of identity or banking detail,
// one of them banking (IBAN, bank, card, account number, social security
// number).
func phishIdentityBackend(content, low []byte) bool {
	if !bytes.Contains(low, []byte("telegram.org/bot")) || !reTgExfil.Match(content) || !reReadsRequest.Match(content) {
		return false
	}
	kinds := map[string]bool{}
	financial := false
	for _, m := range reIdentityWord.FindAll(content, 300) {
		k := identityKind(string(m))
		kinds[k] = true
		financial = financial || financialKinds[k]
	}
	return financial && len(kinds) >= 3
}

// reLoginRedirect: a script whose only work is sending every visitor to a
// sign-in host on a throwaway domain with a tracking token.
var reLoginRedirect = regexp.MustCompile(`(?is)^\s*<\?(?:php)?\s*header\s*\(\s*['"]location\s*:\s*https?://(?:login|signin|sign-in|sso|auth|account|accounts|secure|verify|webmail|outlook|office|m365|microsoft)[.-][a-z0-9.-]{1,80}\.(?:live|xyz|top|click|online|site|icu|cfd|sbs|shop|lat|cyou|buzz|rest|monster|info|pro|support|app|workers\.dev|pages\.dev)/[A-Za-z0-9_-]{5,64}/?['"]\s*\)\s*;\s*(?:exit|die)\s*(?:\(\s*\))?\s*;?\s*(?:\?>)?\s*$`)

// LoginRedirectLure reports such a script.
func LoginRedirectLure(content []byte) bool {
	return len(content) < 600 && bytes.Contains(bytes.ToLower(content), []byte("location")) && reLoginRedirect.Match(content)
}
