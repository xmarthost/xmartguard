package captcha

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"image/png"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/protocol"
	"github.com/xmarthost/xmartguard/agent/internal/settings"
)

func newServer(t *testing.T) (*Server, *[]string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XG_CONFIG_DIR", filepath.Join(dir, "conf"))
	st, err := settings.Load()
	if err != nil {
		t.Fatal(err)
	}
	var solved []string
	s := &Server{Settings: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Solved: func(ip string) error {
		solved = append(solved, ip)
		return nil
	}}
	s.key = make([]byte, 32)
	_, _ = rand.Read(s.key)
	return s, &solved
}

func TestSealOpen(t *testing.T) {
	s, _ := newServer(t)
	id, digits := s.newChallenge("198.51.100.7")
	if len(digits) != 5 || strings.Contains(id, digits) {
		t.Fatalf("challenge leaks digits: %s %s", id, digits)
	}
	if got, ok := s.open("198.51.100.7", id); !ok || got != digits {
		t.Fatalf("open: %q %v", got, ok)
	}
	if _, ok := s.open("198.51.100.8", id); ok {
		t.Fatal("challenge accepted from another address")
	}
	if _, ok := s.open("198.51.100.7", id[:len(id)-2]+"00"); ok {
		t.Fatal("tampered challenge accepted")
	}
}

func TestImage(t *testing.T) {
	var b bytes.Buffer
	if err := RenderPNG(&b, "40719"); err != nil {
		t.Fatal(err)
	}
	img, err := png.Decode(&b)
	if err != nil || img.Bounds().Dx() != 260 {
		t.Fatalf("png: %v", err)
	}
}

func TestBuiltinFlow(t *testing.T) {
	s, solved := newServer(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/wp-login.php?x=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 403 || !strings.Contains(string(body), "Security check") {
		t.Fatalf("page: %d", res.StatusCode)
	}
	id := regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(string(body))[1]
	id = strings.ReplaceAll(id, "&#43;", "+")
	if img, _ := http.Get(srv.URL + "/.xpguard/captcha.png?id=" + url.QueryEscape(id)); img.Header.Get("Content-Type") != "image/png" {
		t.Fatal("image not served")
	}
	digits, ok := s.open("127.0.0.1", id)
	if !ok {
		t.Fatal("cannot open id")
	}
	// Wrong answer.
	res, _ = http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"id": {id}, "answer": {"00000x"}, "back": {"/wp-login.php"}})
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if len(*solved) != 0 {
		t.Fatal("wrong answer accepted")
	}
	// A wrong answer spends the image: the page shows a new one.
	id = strings.ReplaceAll(regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(string(body))[1], "&#43;", "+")
	if digits, ok = s.open("127.0.0.1", id); !ok {
		t.Fatal("cannot open the new id")
	}
	// Right answer; an off-site "back" is not followed.
	res, _ = http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"id": {id}, "answer": {digits}, "back": {"//evil.example/"}})
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if len(*solved) != 1 || (*solved)[0] != "127.0.0.1" || !strings.Contains(string(body), `url=/"`) {
		t.Fatalf("solve: %v %s", *solved, body)
	}
}

func TestAttemptLimit(t *testing.T) {
	s, _ := newServer(t)
	for i := 0; i < 10; i++ {
		if s.tooMany("203.0.113.1") {
			t.Fatalf("limited after %d", i)
		}
	}
	if !s.tooMany("203.0.113.1") {
		t.Fatal("not limited")
	}
}

func TestProviderVerify(t *testing.T) {
	s, solved := newServer(t)
	if _, err := s.Settings.Patch([]byte(`{"captcha":{"provider":"turnstile","site_key":"site","secret_key":"sec"}}`)); err != nil {
		t.Fatal(err)
	}
	var gotSecret string
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotSecret = r.PostForm.Get("secret")
		if r.PostForm.Get("response") == "good" {
			io.WriteString(w, `{"success":true}`)
			return
		}
		io.WriteString(w, `{"success":false}`)
	}))
	defer mock.Close()
	s.VerifyURL = mock.URL
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, _ := http.Get(srv.URL + "/")
	body, _ := io.ReadAll(res.Body)
	if !strings.Contains(string(body), `data-sitekey="site"`) {
		t.Fatal("turnstile widget missing")
	}
	http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"cf-turnstile-response": {"bad"}})
	if len(*solved) != 0 {
		t.Fatal("bad token accepted")
	}
	http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"cf-turnstile-response": {"good"}})
	if len(*solved) != 1 || gotSecret != "sec" {
		t.Fatalf("good token: %v %q", *solved, gotSecret)
	}
}

func TestSelfSignedFallback(t *testing.T) {
	c := &CertStore{Dirs: []string{t.TempDir()}}
	cert, err := c.Get(&tls.ClientHelloInfo{ServerName: "example.com"})
	if err != nil || cert == nil {
		t.Fatal(err)
	}
	if again, _ := c.Get(&tls.ClientHelloInfo{ServerName: "../../etc"}); again != cert {
		t.Fatal("path-like name not sent to the fallback")
	}
}

func TestLoginGateFlow(t *testing.T) {
	s, solved := newServer(t)
	s.GateSecret = bytes.Repeat([]byte{7}, 32)
	srv := httptest.NewServer(s)
	defer srv.Close()
	// The WAF sends the visitor here with the login page (query unencoded).
	res, err := http.Get(srv.URL + "/.xpguard/gate?back=/wp-login.php?redirect_to=/wp-admin/&reauth=1")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 200 || !strings.Contains(string(body), "login page is protected") || !strings.Contains(string(body), `name="gate" value="1"`) {
		t.Fatalf("gate page: %d %s", res.StatusCode, body)
	}
	id := strings.ReplaceAll(regexp.MustCompile(`name="id" value="([^"]+)"`).FindStringSubmatch(string(body))[1], "&#43;", "+")
	digits, _ := s.open("127.0.0.1", id)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err = client.PostForm(srv.URL+"/.xpguard/verify", url.Values{"id": {id}, "answer": {digits}, "gate": {"1"},
		"back": {"/wp-login.php?redirect_to=/wp-admin/&reauth=1"}})
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "http://127.0.0.1/wp-login.php?redirect_to=") {
		t.Fatalf("redirect: %d %q", res.StatusCode, loc)
	}
	var cookie *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == GateCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.Value != GateTokens(s.GateSecret, time.Now())[0] {
		t.Fatalf("cookie: %+v", res.Cookies())
	}
	// Passing the login page does not unban or allow the address in the firewall.
	if len(*solved) != 0 {
		t.Fatalf("firewall touched: %v", *solved)
	}
	// Off-site back is refused.
	if got := safeBack("//evil.example/"); got != "/" {
		t.Fatal(got)
	}
}

func TestGateTokens(t *testing.T) {
	k := bytes.Repeat([]byte{1}, 32)
	now := time.Unix(1_800_000_000, 0)
	a, b := GateTokens(k, now), GateTokens(k, now.Add(24*time.Hour))
	if len(a) != 2 || a[0] == a[1] || b[1] != a[0] || len(a[0]) != 32 {
		t.Fatalf("%v %v", a, b)
	}
	if GateTokens(nil, now) != nil {
		t.Fatal("tokens without a key")
	}
}

func TestCertIndexFindsAddonDomains(t *testing.T) {
	dir := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "addon.example.com"},
		DNSNames: []string{"addon.example.com", "www.addon.example.com", "*.shop.example"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	kb, _ := x509.MarshalECPrivateKey(key)
	combined := append(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	// cPanel names the folder after the vhost, not the addon domain.
	vh := filepath.Join(dir, "addon.example.com.main.example.net")
	_ = os.MkdirAll(vh, 0o700)
	_ = os.WriteFile(filepath.Join(vh, "combined"), combined, 0o600)
	c := &CertStore{Dirs: []string{dir}}
	for _, name := range []string{"addon.example.com", "www.addon.example.com", "a.shop.example"} {
		cert, err := c.Get(&tls.ClientHelloInfo{ServerName: name})
		if err != nil || cert == nil || len(cert.Certificate) == 0 || !bytes.Equal(cert.Certificate[0], der) {
			t.Fatalf("%s: not the site certificate", name)
		}
	}
	if cert, _ := c.Get(&tls.ClientHelloInfo{ServerName: "other.example"}); bytes.Equal(cert.Certificate[0], der) {
		t.Fatal("unrelated name got the site certificate")
	}
}

// Redirected connections must not be reused: after an unblock the next
// request of the browser has to reach the site, not this server.
func TestServerClosesEveryConnection(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := HTTPServer(0, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "captcha") }))
	go srv.Serve(ln)
	defer srv.Close()
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n")
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	all, _ := io.ReadAll(c)
	if n := strings.Count(string(all), "HTTP/1.1 200"); n != 1 || !strings.Contains(string(all), "Connection: close") {
		t.Fatalf("connection kept open (%d responses):\n%s", n, all)
	}
}

// While the portal's CAPTCHA page is on, banned visitors and the login-page
// CAPTCHA are sent there, back to the page they asked for.
func TestCentralRedirect(t *testing.T) {
	s, _ := newServer(t)
	s.ServerID = "15d69a72-653a-47b6-90f6-fde737bce061"
	get := func(target string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", target, nil)
		r.Host = "shop.example.com:7743"
		r.Header.Set("Accept", "text/html")
		r.RemoteAddr = "203.0.113.5:4000"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w := get("/blog/?p=1"); w.Code == 302 {
		t.Fatalf("own page while the portal's is off: %d", w.Code)
	}
	s.Settings.Patch([]byte(`{"captcha":{"central":true,"central_url":"https://captcha.xpguard.org/v"}}`))
	// A visitor the firewall sent (any page) is marked k=fw for the
	// portal's reports; the login-page gate is not.
	for target, u := range map[string]string{
		"/blog/?p=1": "&k=fw&u=/blog/?p=1",
		"/.xpguard/gate?back=/wp-login.php?redirect_to=/wp-admin/&reauth=1": "&u=/wp-login.php?redirect_to=/wp-admin/&reauth=1",
		"/.xpguard/gate?back=//evil.com":                                    "&u=/",
	} {
		w := get(target)
		want := "https://captcha.xpguard.org/v?s=15d69a72-653a-47b6-90f6-fde737bce061&ip=203.0.113.5&h=shop.example.com" + u
		if w.Code != 302 || w.Header().Get("Location") != want {
			t.Errorf("%s: %d %q", target, w.Code, w.Header().Get("Location"))
		}
	}
}

// solveWork does what the page script does.
func solveWork(work string) string {
	for n := 0; ; n++ {
		a := strconv.Itoa(n)
		if leadingZeroBits(sha256.Sum256([]byte(work+":"+a))) >= WorkBits {
			return a
		}
	}
}

func TestCheckboxWork(t *testing.T) {
	s, solved := newServer(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(body), "I&#39;m not a robot") && !strings.Contains(string(body), "I'm not a robot") {
		t.Fatalf("no checkbox:\n%s", body)
	}
	work := regexp.MustCompile(`name="pow" value="([^"]+)"`).FindStringSubmatch(string(body))[1]
	if !strings.Contains(string(body), "bits= 17 ,") {
		t.Fatal("difficulty not in the script")
	}
	answer := solveWork(work)
	if s.checkWork("127.0.0.2", work, answer) {
		t.Fatal("work accepted from another address")
	}
	// A wrong number is refused; the right one unblocks.
	bad := "0"
	if bad == answer {
		bad = "1"
	}
	res, _ = http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"pow": {work}, "nonce": {bad}, "back": {"/"}})
	res.Body.Close()
	if len(*solved) != 0 {
		t.Fatal("wrong work accepted")
	}
	res, _ = http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"pow": {work}, "nonce": {answer}, "back": {"/shop/"}})
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if len(*solved) != 1 || !strings.Contains(string(body), "24 hours") {
		t.Fatalf("solve: %v %s", *solved, body)
	}
	// "image" shows only the digits and does not take work.
	if _, err := s.Settings.Patch([]byte(`{"captcha":{"provider":"image"}}`)); err != nil {
		t.Fatal(err)
	}
	res, _ = http.PostForm(srv.URL+"/.xpguard/verify", url.Values{"pow": {work}, "nonce": {answer}})
	body, _ = io.ReadAll(res.Body)
	res.Body.Close()
	if len(*solved) != 1 || strings.Contains(string(body), "I&#39;m not a robot") {
		t.Fatalf("image mode took work: %v", *solved)
	}
}

// The tests act as a browser opening pages (non-browser requests get a
// plain 403, see TestNonBrowserAndMachineFiles).
type browserAccept struct{ rt http.RoundTripper }

func (b browserAccept) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Header.Get("Accept") == "" {
		r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	}
	return b.rt.RoundTrip(r)
}

func init() { http.DefaultTransport = browserAccept{http.DefaultTransport} }

func TestNonBrowserAndMachineFiles(t *testing.T) {
	s, solved := newServer(t)
	srv := httptest.NewServer(s)
	defer srv.Close()
	get := func(path, accept string) (int, string, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		req.Header.Set("Accept", accept)
		res, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res.StatusCode, string(b), res.Header.Get("Location")
	}
	// A script or API client: a plain 403, no CAPTCHA page or redirect.
	for _, p := range []string{"/sync-worker-v2.php", "/wp-json/wc/v3/orders", "/feed/"} {
		code, body, loc := get(p, "*/*")
		if code != 403 || loc != "" || !strings.Contains(body, "blocked by this server's firewall") {
			t.Fatalf("%s: %d %q %q", p, code, loc, body)
		}
	}
	// A browser still gets the check.
	if code, body, _ := get("/shop/", "text/html,*/*"); code != 403 || !strings.Contains(body, "Security check") {
		t.Fatalf("browser: %d", code)
	}
	// Machine files are never the CAPTCHA page (here no redirected
	// connection to serve them from: a 403, not a check).
	for _, p := range []string{"/robots.txt", "/sitemap.xml", "/sitemap_index.xml", "/sitemap.php", "/post-sitemap.xml", "/ads.txt", "/.well-known/acme-challenge/abc", "/favicon.ico"} {
		code, body, _ := get(p, "text/html,*/*")
		if !MachinePath(httptest.NewRequest(http.MethodGet, p, nil)) || strings.Contains(body, "Security check") {
			t.Fatalf("%s: %d is the CAPTCHA page", p, code)
		}
	}
	if MachinePath(httptest.NewRequest(http.MethodPost, "/robots.txt", nil)) || MachinePath(httptest.NewRequest(http.MethodGet, "/wp-content/sitemap.xml", nil)) {
		t.Fatal("only GET/HEAD of root machine files")
	}
	if len(*solved) != 0 {
		t.Fatal("nothing solved")
	}
}

func TestServeFromSite(t *testing.T) {
	// The website: answers robots.txt for its own name.
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "robots for "+r.Host+" xff="+r.Header.Get("X-Forwarded-For"))
	}))
	defer site.Close()
	ap := netip.MustParseAddrPort(strings.TrimPrefix(site.URL, "http://"))
	req := httptest.NewRequest(http.MethodGet, "http://shop.example/robots.txt", nil)
	req.RemoteAddr = "203.0.113.9:4444"
	// The redirected connection was going to port 80 of the site's address.
	req = req.WithContext(context.WithValue(req.Context(), origDstKey{}, netip.AddrPortFrom(ap.Addr(), 80)))
	rec := httptest.NewRecorder()
	if serveFromSite(rec, req) {
		// Port 80 is not the test site's port: it is proxied there and fails
		// cleanly (or whatever web server runs on port 80 answers), never
		// with the CAPTCHA page.
		if rec.Code != http.StatusBadGateway && !strings.Contains(rec.Body.String(), "robots for shop.example") && strings.Contains(strings.ToLower(rec.Body.String()), "captcha") {
			t.Fatalf("%d %s", rec.Code, rec.Body.String())
		}
	}
	// Only ports 80 and 443 are served from the site.
	req = req.WithContext(context.WithValue(req.Context(), origDstKey{}, ap))
	if serveFromSite(httptest.NewRecorder(), req) && ap.Port() != 80 && ap.Port() != 443 {
		t.Fatal("served from a port that is not a website")
	}
}

// Owner (2026-11-13): a link to the portal's check is valid five minutes and
// once solved, not again; a link reported to Netcraft expires by itself.
// The server signs the time into the link it builds (before "&u=", which
// the portal reads to the end).
func TestCentralRedirectSigned(t *testing.T) {
	s, _ := newServer(t)
	s.ServerID = "15d69a72-653a-47b6-90f6-fde737bce061"
	pub, priv, _ := ed25519.GenerateKey(nil)
	s.LinkSign = func(msg []byte) string { return base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, msg)) }
	s.Settings.Patch([]byte(`{"captcha":{"central":true,"central_url":"https://captcha.xpguard.org/v"}}`))
	r := httptest.NewRequest("GET", "/blog/?p=1", nil)
	r.Host = "shop.example.com"
	r.Header.Set("Accept", "text/html")
	r.RemoteAddr = "203.0.113.5:4000"
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	loc := w.Header().Get("Location")
	m := regexp.MustCompile(`&k=fw&t=(\d+)&sig=([A-Za-z0-9_-]+)&u=/blog/\?p=1$`).FindStringSubmatch(loc)
	if w.Code != 302 || m == nil {
		t.Fatalf("%d %q", w.Code, loc)
	}
	if ts, _ := strconv.ParseInt(m[1], 10, 64); time.Now().Unix()-ts > 5 {
		t.Fatalf("time %s", m[1])
	}
	sig, err := base64.RawURLEncoding.DecodeString(m[2])
	if err != nil || !ed25519.Verify(pub, protocol.CaptchaLinkPayload(s.ServerID, "203.0.113.5", "shop.example.com", m[1], "fw"), sig) {
		t.Fatalf("signature does not verify: %v", err)
	}
}

// business500, 2026-11-18: visitors the firewall sends here from cPanel,
// WHM or webmail come back from the portal's check without the port:
// cPanel's /cpanel, /whm and /webmail lead to the right one.
func TestCentralRedirectFromPanelPorts(t *testing.T) {
	s, _ := newServer(t)
	s.ServerID = "15d69a72-653a-47b6-90f6-fde737bce061"
	s.Settings.Patch([]byte(`{"captcha":{"central":true,"central_url":"https://captcha.xpguard.org/v"}}`))
	for host, u := range map[string]string{
		"business500.example.net:2083": "/cpanel", "business500.example.net:2082": "/cpanel",
		"business500.example.net:2087": "/whm", "webmail.shop.example.com:2096": "/webmail",
		"shop.example.com": "/frontend/x", "shop.example.com:8443": "/frontend/x",
	} {
		r := httptest.NewRequest("GET", "/frontend/x", nil)
		r.Host = host
		r.Header.Set("Accept", "text/html")
		r.RemoteAddr = "89.211.224.34:4000"
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		loc := w.Header().Get("Location")
		if w.Code != 302 || !strings.HasSuffix(loc, "&k=fw&u="+u) || strings.Contains(loc, ":20") {
			t.Errorf("%s: %d %q", host, w.Code, loc)
		}
	}
	if panelBack("x:443") != "" || panelBack("x") != "" {
		t.Fatal("panelBack on a website port")
	}
}
