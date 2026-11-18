// Package captcha serves the page that visitors from a banned address see
// instead of a dropped connection. The firewall redirects their HTTP and
// HTTPS traffic here; solving the challenge lifts the ban for that address
// and allows it for a while.
//
// The built-in challenge needs no third party: an "I'm not a robot" box that
// makes the browser do a small proof of work (SHA-256), with a distorted PNG
// of digits for browsers without JavaScript ("image" shows only the digits).
// Cloudflare Turnstile or Google reCAPTCHA v2 can be used instead when their
// keys are configured.
package captcha

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/protocol"
	"github.com/xmarthost/xmartguard/agent/internal/settings"
)

// Server is the CAPTCHA web server.
type Server struct {
	Settings *settings.Store
	Log      *slog.Logger
	// VisitorHeader signs the visitor's address for the portal when this
	// server passes a request on to it (servePortal): the web server in
	// front of the portal names this server, not the visitor.
	VisitorHeader func(ip string) string
	// Solved is called with the visitor address after a correct answer.
	Solved func(ip string) error
	// Certs finds a certificate for a TLS server name (nil = self-signed).
	Certs *CertStore
	// VerifyURL overrides the provider verification endpoint (tests).
	VerifyURL string
	// GateSecret signs the login-page pass cookie (see GateTokens).
	GateSecret []byte
	// ServerID names this server to the portal's CAPTCHA page. While that
	// page is on (settings Captcha.Central), visitors are sent there
	// instead of this server's own page.
	ServerID string
	// Passed is called when a visitor solved the portal's check on the
	// website's own address (lifts a temporary ban).
	Passed func(ip string)
	// Passes gives out and records the pass cookies of that check.
	Passes *SitePasses
	// HostPage is the check's page on this server's hostname while that
	// works for a visitor the firewall sends here (hostname mode, see
	// hostpage.go: this server then serves the page with the hostname's
	// certificate), "" otherwise (the portal address).
	HostPage func() string
	// LinkSign signs a check link (protocol.CaptchaLinkPayload) with this
	// server's key, base64url; nil: links without a signature.
	LinkSign func(msg []byte) string

	key      []byte
	tickets  map[string]ticket
	mu       sync.Mutex
	attempts map[string][]time.Time
	spent    map[string]int64 // answered challenge ids -> expiry
	running  [2]*http.Server
	ports    [2]int
	bindErr  string // last listen error (logged once)
}

// Run keeps the listeners in line with the settings until ctx ends: they run
// only while a CAPTCHA option is enabled.
func (s *Server) Run(ctx context.Context) {
	s.key = make([]byte, 32)
	_, _ = rand.Read(s.key)
	s.attempts = map[string][]time.Time{}
	t := time.NewTicker(15 * time.Second)
	defer t.Stop()
	for {
		s.sync()
		select {
		case <-ctx.Done():
			s.stop()
			return
		case <-t.C:
		}
	}
}

// Wanted reports whether any CAPTCHA option is on.
func Wanted(st settings.Settings) bool {
	return st.Firewall.Enabled && (st.Firewall.Captcha || (st.IPDB.Enabled && st.IPDB.Captcha)) || GateWanted(st) || SiteWanted(st)
}

// SiteWanted reports whether the portal's check is shown on the websites'
// own addresses (settings Captcha.CentralMode "site").
func SiteWanted(st settings.Settings) bool {
	c := st.Captcha
	return c.Central && c.CentralURL != "" && c.CentralMode == "site" && st.WAF.Enabled
}

// SitePageWanted reports whether the check's page on every website's own
// address (/xpguard-verify/) is set up: whenever the portal's check is in
// use, in every mode. It frames the check in site mode and, in every mode,
// sets the pass cookie on the visitor's way back, so a solved check needs
// no web server reload (LiteSpeed restarted for every pass, about every 20
// minutes on a busy server, cutting open connections; 2026-11-07).
func SitePageWanted(st settings.Settings) bool {
	c := st.Captcha
	return c.Central && c.CentralURL != "" && st.WAF.Enabled
}

// GateWanted reports whether the login pages show the CAPTCHA.
func GateWanted(st settings.Settings) bool {
	return st.Captcha.LoginGate && st.WAF.Enabled && len(st.WAF.LoginURLs) > 0
}

// GateTokens are the pass-cookie values the WAF accepts: one per UTC day,
// today's first, then yesterday's (so a pass does not end at midnight).
func GateTokens(secret []byte, now time.Time) []string {
	if len(secret) == 0 {
		return nil
	}
	day := now.UTC().Unix() / 86400
	var out []string
	for _, d := range []int64{day, day - 1} {
		m := hmac.New(sha256.New, secret)
		fmt.Fprintf(m, "gate|%d", d)
		out = append(out, hex.EncodeToString(m.Sum(nil))[:32])
	}
	return out
}

func (s *Server) sync() {
	st := s.Settings.Get()
	want := Wanted(st)
	ports := [2]int{st.Captcha.HTTPPort, st.Captcha.HTTPSPort}
	if s.running[0] != nil && (!want || ports != s.ports) {
		s.stop()
	}
	if !want || s.running[0] != nil {
		return
	}
	plain := HTTPServer(ports[0], s)
	secure := HTTPServer(ports[1], s)
	secure.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: s.certs().Get}
	// Bind both ports here: the firewall redirects banned visitors to them,
	// so a port that failed to bind (taken, a transient error) is retried
	// on the next sync instead of being marked running with nobody behind.
	lp, err := net.Listen("tcp", plain.Addr)
	if err != nil {
		s.bindFailed(err)
		return
	}
	ls, err := net.Listen("tcp", secure.Addr)
	if err != nil {
		lp.Close()
		s.bindFailed(err)
		return
	}
	s.bindErr = ""
	s.ports = ports
	s.running = [2]*http.Server{plain, secure}
	go func() {
		if err := plain.Serve(lp); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Warn("captcha http server", "err", err)
		}
	}()
	go func() {
		if err := secure.ServeTLS(ls, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			s.Log.Warn("captcha https server", "err", err)
		}
	}()
	s.Log.Info("captcha server listening", "http", ports[0], "https", ports[1])
}

// bindFailed logs a listener that could not bind, once per distinct error
// (sync retries every 15 seconds).
func (s *Server) bindFailed(err error) {
	if err.Error() != s.bindErr {
		s.bindErr = err.Error()
		s.Log.Warn("captcha server can not listen; retrying", "err", err)
	}
}

// HTTPServer builds a CAPTCHA listener. Keep-alive is off:
// banned visitors reach this server through a NAT redirect, which the kernel
// keeps for the life of each connection, so a browser's reused connection
// would keep showing the CAPTCHA after the address is unblocked. Closing
// after every response (HTTP/2: GOAWAY) sends the next request to the site.
func HTTPServer(port int, h http.Handler) *http.Server {
	srv := &http.Server{Addr: fmt.Sprintf(":%d", port), Handler: h, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 20 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 5 * time.Second, ConnContext: connContext,
		ErrorLog: log.New(quietErrors{}, "", 0)}
	srv.SetKeepAlivesEnabled(false)
	return srv
}

// HandshakeErrors counts failed TLS handshakes on the CAPTCHA listeners.
var HandshakeErrors atomic.Int64

// quietErrors is the listeners' error log. The HTTPS port is open to the
// internet (site mode sends visitors to it), and scanners probing it made
// one "TLS handshake error" line each: 235,000 lines in agent.log on
// business200. Those are only counted; other server errors are logged.
// clientNoise are the HTTP server's messages about a client's broken
// connection, not about the server.
var clientNoise = [][]byte{[]byte("http2: server: error reading preface from client"), []byte("http2: received GOAWAY"),
	[]byte("http2: server connection error from"), []byte("http: response.WriteHeader on hijacked connection"),
	[]byte("http: URL query contains semicolon")}

// ClientErrors counts the client errors left out of the log.
var ClientErrors atomic.Int64

type quietErrors struct{}

func (quietErrors) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte("TLS handshake error")) {
		HandshakeErrors.Add(1)
		return len(p), nil
	}
	// Scanners that open the port and send nothing or garbage: one line
	// each filled the agent's log (server1: 122,251 lines, a 95 MB log).
	for _, noise := range clientNoise {
		if bytes.Contains(p, noise) {
			ClientErrors.Add(1)
			return len(p), nil
		}
	}
	return os.Stderr.Write(p)
}

func (s *Server) certs() *CertStore {
	if s.Certs == nil {
		s.Certs = &CertStore{}
	}
	return s.Certs
}

func (s *Server) stop() {
	for i, srv := range s.running {
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = srv.Shutdown(ctx)
			cancel()
			s.running[i] = nil
		}
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// tooMany limits attempts per address (10 per 10 minutes).
func (s *Server) tooMany(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.attempts == nil {
		s.attempts = map[string][]time.Time{}
	}
	// An IPv6 visitor is its /64: it can take any address in it.
	if k := addrKey(ip); k != "" {
		ip = k
	}
	cut := time.Now().Add(-10 * time.Minute)
	if _, known := s.attempts[ip]; !known && len(s.attempts) >= 10000 {
		// Bound memory under a flood by forgetting only what expired:
		// clearing the map would reset every address's count.
		for k, ts := range s.attempts {
			if len(ts) == 0 || !ts[len(ts)-1].After(cut) {
				delete(s.attempts, k)
			}
		}
		if len(s.attempts) >= 100000 {
			return true
		}
	}
	var keep []time.Time
	for _, t := range s.attempts[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	keep = append(keep, time.Now())
	s.attempts[ip] = keep
	return len(keep) > 10
}

// ServeHTTP answers every path: the challenge page, the image and the answer.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	// The portal's own CAPTCHA page on this server: never caught here.
	if s.Settings != nil && servePortal(w, r, portalHost(s.Settings.Get().Captcha.CentralURL), s.VisitorHeader) {
		return
	}
	// Only a person in a browser is asked to solve the check (passthrough.go).
	if !strings.HasPrefix(r.URL.Path, pathPrefix) && !strings.HasPrefix(r.URL.Path, legacyPrefix) {
		if MachinePath(r) {
			if !serveFromSite(w, r) {
				blockedText(w, ip)
			}
			return
		}
		if !BrowserPage(r) {
			blockedText(w, ip)
			return
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// The hostname page, for a visitor the firewall sends here (its
	// connections to the hostname come here too, like to any website).
	if strings.HasPrefix(r.URL.Path, HostPagePath) && s.HostPage != nil {
		if hp := s.HostPage(); hp != "" && strings.HasPrefix(hp, "https://"+hostOf(r.Host)+"/") {
			if body := HostPageHTML(s.Settings.Get().Captcha.CentralURL); body != "" {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = io.WriteString(w, body)
				return
			}
		}
	}
	if SiteWanted(s.Settings.Get()) {
		switch {
		case r.URL.Path == pathPrefix+"ping.gif":
			// The portal's page loads it to learn whether the visitor reaches
			// this port at all (a website behind Cloudflare, an agent's cloud
			// browser or an office network that only opens 80 and 443): if
			// not, the check is solved on the portal instead.
			w.Header().Set("Content-Type", "image/gif")
			_, _ = w.Write(pingGIF)
		case r.Method == http.MethodPost && r.URL.Path == pathPrefix+"pass":
			s.sitePass(w, r, ip)
		case r.URL.Path == pathPrefix+"gate" || r.URL.Path == legacyPrefix+"gate":
			back := "/"
			if i := strings.Index(r.URL.RawQuery, "back="); i >= 0 {
				back = r.URL.RawQuery[i+5:]
			}
			s.sitePage(w, r, ip, back, http.StatusOK)
		default:
			// A banned visitor (the firewall sends it here), on any page.
			s.sitePage(w, r, ip, r.URL.RequestURI(), http.StatusForbidden)
		}
		return
	}
	if to := s.centralURL(r, ip); to != "" {
		http.Redirect(w, r, to, http.StatusFound)
		return
	}
	switch {
	case r.URL.Path == pathPrefix+"captcha.png" || r.URL.Path == legacyPrefix+"captcha.png":
		s.image(w, r)
		return
	case r.Method == http.MethodPost && (r.URL.Path == pathPrefix+"verify" || r.URL.Path == legacyPrefix+"verify"):
		s.verify(w, r, ip)
		return
	case r.URL.Path == pathPrefix+"gate" || r.URL.Path == legacyPrefix+"gate":
		// The WAF sends visitors of a login page here: back is the rest of
		// the query, unencoded (ModSecurity cannot encode it).
		back := "/"
		if i := strings.Index(r.URL.RawQuery, "back="); i >= 0 {
			back = r.URL.RawQuery[i+5:]
		}
		s.gatePage(w, r, ip, back, "")
		return
	}
	s.page(w, r, ip, "")
}

// linkTag is "&t=<now>&sig=<signature>" for a check link (see
// protocol.CaptchaLinkPayload), "" without a signer.
func (s *Server) linkTag(ip, host, kind string) string {
	if s.LinkSign == nil || s.ServerID == "" {
		return ""
	}
	t := strconv.FormatInt(time.Now().Unix(), 10)
	sig := s.LinkSign(protocol.CaptchaLinkPayload(s.ServerID, ip, host, t, kind))
	if sig == "" {
		return ""
	}
	return "&t=" + t + "&sig=" + sig
}

// centralURL is the portal's CAPTCHA page for this visitor, or "" while
// that page is off: banned visitors (whatever page they asked for) and the
// login-page CAPTCHA go there, and come back to the page they wanted.
func (s *Server) centralURL(r *http.Request, ip string) string {
	c := s.Settings.Get().Captcha
	if !c.Central || c.CentralURL == "" || s.ServerID == "" || net.ParseIP(ip) == nil {
		return ""
	}
	back := r.URL.RequestURI()
	// k=fw: a visitor the firewall sent here (IPDB, ban); the gate path is
	// a login page's (the portal's reports tell the two apart).
	kind := "&k=fw"
	if r.URL.Path == pathPrefix+"gate" || r.URL.Path == legacyPrefix+"gate" {
		kind = ""
		back = "/"
		if i := strings.Index(r.URL.RawQuery, "back="); i >= 0 {
			back = r.URL.RawQuery[i+5:]
		}
	}
	back = safeBack(back)
	if b := panelBack(r.Host); b != "" && kind != "" {
		back = b
	}
	host := hostOf(r.Host)
	if host == "" || strings.ContainsAny(host, "/?#@&= ") {
		return ""
	}
	// On the hostname's page while it works (hostname mode).
	base := c.CentralURL
	if s.HostPage != nil {
		if hp := s.HostPage(); hp != "" {
			base = hp
		}
	}
	// The page ("u") goes last and as it is: the portal reads everything
	// after "&u=".
	return fmt.Sprintf("%s?s=%s&ip=%s&h=%s%s%s&u=%s", base, url.QueryEscape(s.ServerID), url.QueryEscape(ip), url.QueryEscape(host), kind,
		s.linkTag(ip, host, strings.TrimPrefix(kind, "&k=")), back)
}

// panelBack: a visitor the firewall sent here from cPanel, WHM or webmail
// (their ports go to the CAPTCHA too) comes back from the portal's check to
// https://<host><page>, without the port: cPanel's /cpanel, /whm and
// /webmail lead to the right port again. "" for any other port.
func panelBack(hostport string) string {
	_, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return ""
	}
	switch port {
	case "2082", "2083":
		return "/cpanel"
	case "2086", "2087":
		return "/whm"
	case "2095", "2096":
		return "/webmail"
	}
	return ""
}

// token binds a challenge answer to an address and an expiry.
func (s *Server) token(ip, answer string, exp int64) string {
	m := hmac.New(sha256.New, s.key)
	fmt.Fprintf(m, "%s|%s|%d", ip, answer, exp)
	return hex.EncodeToString(m.Sum(nil))
}

func (s *Server) newChallenge(ip string) (id string, digits string) {
	b := make([]byte, 5)
	_, _ = rand.Read(b)
	for i := range b {
		digits += strconv.Itoa(int(b[i]) % 10)
	}
	exp := time.Now().Add(5 * time.Minute).Unix()
	// The image is fetched by id; the id carries the digits sealed with the key.
	id = s.seal(ip, digits, exp)
	return id, digits
}

// seal encrypts digits for the image URL using a keystream derived from the
// server key (the id is opaque to the visitor).
func (s *Server) seal(ip, digits string, exp int64) string {
	nonce := make([]byte, 8)
	_, _ = rand.Read(nonce)
	ks := s.keystream(nonce, len(digits))
	ct := make([]byte, len(digits))
	for i := range digits {
		ct[i] = digits[i] ^ ks[i]
	}
	body := fmt.Sprintf("%s.%s.%d", base64.RawURLEncoding.EncodeToString(nonce), base64.RawURLEncoding.EncodeToString(ct), exp)
	return body + "." + s.token(ip, body, exp)[:32]
}

func (s *Server) keystream(nonce []byte, n int) []byte {
	m := hmac.New(sha256.New, s.key)
	m.Write([]byte("captcha-stream"))
	m.Write(nonce)
	sum := m.Sum(nil)
	for len(sum) < n {
		sum = append(sum, sum...)
	}
	return sum[:n]
}

// spend marks a challenge id as answered; it returns false when it already
// was (one answer per image, so a wrong guess needs a new image).
func (s *Server) spend(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	if s.spent == nil {
		s.spent = map[string]int64{}
	}
	if len(s.spent) >= 1000 {
		for k, exp := range s.spent {
			if exp < now {
				delete(s.spent, k)
			}
		}
	}
	if _, used := s.spent[id]; used {
		return false
	}
	exp := now + 300 // a valid id (open) expires within 5 minutes
	s.spent[id] = exp
	return true
}

// open returns the digits of a sealed id if it is valid for ip.
func (s *Server) open(ip, id string) (string, bool) {
	parts := strings.Split(id, ".")
	if len(parts) != 4 {
		return "", false
	}
	body := strings.Join(parts[:3], ".")
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	if !hmac.Equal([]byte(parts[3]), []byte(s.token(ip, body, exp)[:32])) {
		return "", false
	}
	nonce, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	ct, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	if err1 != nil || err2 != nil || len(ct) > 8 {
		return "", false
	}
	ks := s.keystream(nonce, len(ct))
	out := make([]byte, len(ct))
	for i := range ct {
		out[i] = ct[i] ^ ks[i]
	}
	return string(out), true
}

func (s *Server) image(w http.ResponseWriter, r *http.Request) {
	digits, ok := s.open(clientIP(r), r.URL.Query().Get("id"))
	if !ok {
		http.Error(w, "expired", http.StatusGone)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	_ = RenderPNG(w, digits)
}

var httpClient = &http.Client{Timeout: 10 * time.Second}

func (s *Server) verify(w http.ResponseWriter, r *http.Request, ip string) {
	if s.tooMany(ip) {
		s.page(w, r, ip, "Too many attempts. Please wait a few minutes and try again.")
		return
	}
	_ = r.ParseForm()
	cfg := s.Settings.Get().Captcha
	ok := false
	switch cfg.Provider {
	case "turnstile", "recaptcha":
		ok = s.verifyProvider(r.Context(), cfg, ip, r.PostForm)
	default:
		if cfg.Provider != "image" && r.PostForm.Get("pow") != "" {
			ok = s.checkWork(ip, r.PostForm.Get("pow"), r.PostForm.Get("nonce"))
			break
		}
		id := r.PostForm.Get("id")
		want, valid := s.open(ip, id)
		// Challenges expire after 5 minutes and are good for one answer; the
		// attempt limit bounds guessing.
		ok = valid && want != "" && s.spend(id) && strings.TrimSpace(r.PostForm.Get("answer")) == want
	}
	gate := r.PostForm.Get("gate") == "1"
	if !ok {
		if gate {
			s.gatePage(w, r, ip, r.PostForm.Get("back"), "That was not right. Please try again.")
		} else {
			s.page(w, r, ip, "That was not right. Please try again.")
		}
		return
	}
	if gate {
		s.gatePassed(w, r, ip, cfg)
		return
	}
	if s.Solved != nil {
		if err := s.Solved(ip); err != nil {
			s.Log.Warn("captcha unblock failed", "ip", ip, "err", err)
			s.page(w, r, ip, "Your answer was correct, but the address could not be unblocked. Please contact the site owner.")
			return
		}
	}
	s.Log.Info("captcha solved; address allowed", "ip", ip)
	back := safeBack(r.PostForm.Get("back")) // "/\evil.com" would leave the site
	// Close the redirected connection so the next request goes to the site.
	w.Header().Set("Connection", "close")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = doneTmpl.Execute(w, map[string]any{"Back": back, "For": duration(min(cfg.AllowMinutes, 1440))})
}

// duration reads an allow time in minutes ("60 minutes", "24 hours").
func duration(minutes int) string {
	if minutes <= 0 {
		minutes = 60
	}
	if minutes >= 120 && minutes%60 == 0 {
		return strconv.Itoa(minutes/60) + " hours"
	}
	return strconv.Itoa(minutes) + " minutes"
}

// gatePassed sets the pass cookie and sends the visitor back to the login
// page on the website itself (not the CAPTCHA port).
func (s *Server) gatePassed(w http.ResponseWriter, r *http.Request, ip string, cfg settings.Captcha) {
	toks := GateTokens(s.GateSecret, time.Now())
	if len(toks) == 0 {
		s.gatePage(w, r, ip, r.PostForm.Get("back"), "The check is not available right now. Please try again later.")
		return
	}
	minutes := cfg.AllowMinutes
	if minutes <= 0 {
		minutes = 60
	}
	secure := r.TLS != nil
	http.SetCookie(w, &http.Cookie{Name: GateCookie, Value: toks[0], Path: "/", MaxAge: minutes * 60,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	s.Log.Info("login page captcha solved", "ip", ip)
	http.Redirect(w, r, siteURL(r, safeBack(r.PostForm.Get("back"))), http.StatusSeeOther)
}

// pingGIF is a transparent 1x1 GIF.
var pingGIF = []byte{0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
	0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b}

// pathPrefix holds the CAPTCHA server's own URLs; legacyPrefix is the one of
// versions before the xPGuard name (pages still open in a browser).
const (
	pathPrefix   = "/.xpguard/"
	legacyPrefix = "/.xmartguard/"
)

// GateCookie is the login-page pass cookie (the WAF checks its value).
const GateCookie = "xg_gate"

func safeBack(back string) string {
	if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.HasPrefix(back, pathPrefix) || strings.HasPrefix(back, legacyPrefix) ||
		strings.ContainsAny(back, "\r\n\\") || len(back) > 2000 {
		return "/"
	}
	return back
}

// siteURL is back on the website: same host, standard port.
func siteURL(r *http.Request, back string) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + host + back
}

func (s *Server) gatePage(w http.ResponseWriter, r *http.Request, ip, back, msg string) {
	cfg := s.Settings.Get().Captcha
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	data := map[string]any{"IP": ip, "Msg": msg, "Back": safeBack(back), "Provider": cfg.Provider, "SiteKey": cfg.SiteKey, "Host": host, "Gate": true}
	s.challenge(data, cfg, ip)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = pageTmpl.Execute(w, data)
}

func (s *Server) verifyProvider(ctx context.Context, cfg settings.Captcha, ip string, form url.Values) bool {
	endpoint := "https://challenges.cloudflare.com/turnstile/v0/siteverify"
	field := "cf-turnstile-response"
	if cfg.Provider == "recaptcha" {
		endpoint, field = "https://www.google.com/recaptcha/api/siteverify", "g-recaptcha-response"
	}
	if s.VerifyURL != "" {
		endpoint = s.VerifyURL
	}
	resp := form.Get(field)
	if resp == "" {
		return false
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(url.Values{"secret": {cfg.SecretKey}, "response": {resp}, "remoteip": {ip}}.Encode()))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := httpClient.Do(req)
	if err != nil {
		s.Log.Warn("captcha provider unreachable", "err", err)
		return false
	}
	defer res.Body.Close()
	var out struct {
		Success bool `json:"success"`
	}
	return json.NewDecoder(http.MaxBytesReader(nil, res.Body, 1<<16)).Decode(&out) == nil && out.Success
}

// challenge adds the built-in challenges to a page: the digits image, and
// the proof of work behind the "I'm not a robot" box.
func (s *Server) challenge(data map[string]any, cfg settings.Captcha, ip string) {
	if cfg.Provider == "turnstile" || cfg.Provider == "recaptcha" {
		return
	}
	id, _ := s.newChallenge(ip)
	data["ID"] = id
	if cfg.Provider != "image" {
		data["Work"], data["Bits"] = s.newWork(ip), WorkBits
	}
}

func (s *Server) page(w http.ResponseWriter, r *http.Request, ip, msg string) {
	cfg := s.Settings.Get().Captcha
	back := r.URL.RequestURI()
	if r.Method == http.MethodPost {
		back = r.PostForm.Get("back")
	}
	back = safeBack(back) // one check for every way back
	data := map[string]any{"IP": ip, "Msg": msg, "Back": back, "Provider": cfg.Provider, "SiteKey": cfg.SiteKey, "Host": r.Host}
	s.challenge(data, cfg, ip)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_ = pageTmpl.Execute(w, data)
}

var pageTmpl = template.Must(template.New("p").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>Security check</title>
{{if eq .Provider "turnstile"}}<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>{{end}}
{{if eq .Provider "recaptcha"}}<script src="https://www.google.com/recaptcha/api.js" async defer></script>{{end}}
<style>
*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;color:#0f172a;display:flex;min-height:100vh;align-items:center;justify-content:center;padding:16px}
.c{background:#fff;border-radius:14px;box-shadow:0 10px 30px #0f172a1a;max-width:420px;width:100%;padding:28px}
h1{font-size:20px;margin:0 0 8px;color:#1e2a5a}p{color:#475569;font-size:14px;line-height:1.5}
p b{overflow-wrap:anywhere}
img{display:block;width:100%;max-width:260px;height:auto;border-radius:8px;border:1px solid #e2e8f0;margin:12px 0}
input[type=text]{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:18px;letter-spacing:4px}
button{margin-top:12px;width:100%;padding:11px;border:0;border-radius:8px;background:#1e2a5a;color:#fff;font-size:15px;cursor:pointer}
.box{display:flex;align-items:center;gap:12px;margin:14px 0 4px;padding:16px;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;cursor:pointer;font-size:16px;user-select:none}
.box input{width:22px;height:22px;margin:0;cursor:pointer}.box span{flex:1}
.spin{width:18px;height:18px;border:3px solid #cbd5e1;border-top-color:#1e2a5a;border-radius:50%;display:none;animation:r .8s linear infinite}@keyframes r{to{transform:rotate(360deg)}}
.box.busy .spin{display:block}.box.done{border-color:#16a34a;background:#f0fdf4}
.e{background:#fef2f2;color:#991b1b;padding:8px 10px;border-radius:8px;font-size:13px}.f{margin-top:18px;font-size:12px;color:#94a3b8}
</style></head><body><div class="c">
<h1>Security check</h1>
{{if .Gate}}<p>This login page is protected. Prove you are a person to continue to {{.Host}}{{.Back}}.</p>
{{else}}<p>Your address <b>{{.IP}}</b> was temporarily blocked because of suspicious activity. Prove you are a person to continue to {{.Host}}.</p>{{end}}
{{if .Msg}}<p class="e">{{.Msg}}</p>{{end}}
<form method="post" action="/.xpguard/verify">
<input type="hidden" name="back" value="{{.Back}}">{{if .Gate}}<input type="hidden" name="gate" value="1">{{end}}
{{if eq .Provider "turnstile"}}<div class="cf-turnstile" data-sitekey="{{.SiteKey}}"></div>
{{else if eq .Provider "recaptcha"}}<div class="g-recaptcha" data-sitekey="{{.SiteKey}}"></div>
{{else if .Work}}<input type="hidden" name="pow" value="{{.Work}}"><input type="hidden" name="nonce" value="">
<label class="box" id="xgbox"><input type="checkbox" id="xgcheck"><span id="xgtext">I'm not a robot</span><i class="spin" id="xgspin"></i></label>
<noscript><style>.box{display:none}</style><input type="hidden" name="id" value="{{.ID}}">
<img src="/.xpguard/captcha.png?id={{.ID}}" alt="Type the digits shown" width="260" height="90">
<input type="text" name="answer" inputmode="numeric" autocomplete="off" maxlength="8" placeholder="Digits in the image">
<button type="submit">Continue</button></noscript>
<script>` + workJS + `</script>
{{else}}<input type="hidden" name="id" value="{{.ID}}">
<img src="/.xpguard/captcha.png?id={{.ID}}" alt="Type the digits shown" width="260" height="90">
<input type="text" name="answer" inputmode="numeric" autocomplete="off" maxlength="8" placeholder="Digits in the image" required autofocus>{{end}}
{{if not .Work}}<button type="submit">Continue</button>{{end}}
</form>
<p class="f">Protected by xPGuard</p>
</div></body></html>`))

var doneTmpl = template.Must(template.New("d").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="3;url={{.Back}}"><title>Thank you</title>
<style>body{font-family:system-ui,sans-serif;background:#f1f5f9;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
.c{background:#fff;border-radius:14px;padding:28px;max-width:420px;box-shadow:0 10px 30px #0f172a1a}</style></head>
<body><div class="c"><h2>Thank you</h2><p>Your address is allowed for the next {{.For}}. Taking you back…</p>
<p><a href="{{.Back}}">Continue</a></p></div></body></html>`))

// hostOf is the lowercase name of a Host header, without the port.
func hostOf(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.Trim(host, "[]"))
}
