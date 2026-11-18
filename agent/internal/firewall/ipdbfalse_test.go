package firewall

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/settings"
	"github.com/xmarthost/xmartguard/agent/internal/store"
)

func plainManager(t *testing.T) *Manager {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XG_STATE_DIR", filepath.Join(dir, "state"))
	t.Setenv("XG_CONFIG_DIR", filepath.Join(dir, "conf"))
	db, err := store.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	st, _ := settings.Load()
	if _, err := st.Patch([]byte(`{"ipdb":{"enabled":true}}`)); err != nil {
		t.Fatal(err)
	}
	return &Manager{DB: db, Settings: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), IPDB: &IPDB{}}
}

// Owner, 2026-11-18: two customers in Qatar were listed for the whole fleet
// after their mail apps failed logins on their own mailboxes (old
// passwords) and reconnected in bursts (DoS bans). Such bans stay on the
// server; only attacks are reported to the IPDB.
func TestMailPasswordAndDoSNotReported(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home", "shopuser")
	os.MkdirAll(filepath.Join(home, "etc", "shop.example.com"), 0o755)
	os.WriteFile(filepath.Join(home, "etc", "shop.example.com", "passwd"), []byte("info:x:1001:1001::"+home+"/mail/shop.example.com/info:/bin/false\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "userdomains"), []byte("shop.example.com: shopuser\n*: nobody\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "passwd"), []byte("shopuser:x:1001:1001::"+home+":/bin/bash\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "cpusers"), 0o755)
	os.WriteFile(filepath.Join(dir, "cpusers", "shopuser"), nil, 0o644)
	oldD, oldP, oldU := mailUserDomains, mailPasswd, mailCPUsers
	mailUserDomains, mailPasswd, mailCPUsers = filepath.Join(dir, "userdomains"), filepath.Join(dir, "passwd"), filepath.Join(dir, "cpusers")
	mailboxCache = &mailboxes{}
	defer func() { mailUserDomains, mailPasswd, mailCPUsers = oldD, oldP, oldU; mailboxCache = &mailboxes{} }()

	for line, want := range map[string]string{
		"Nov 16 18:16:01 h dovecot: imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<Info@shop.example.com>, method=PLAIN, rip=78.101.151.120, lip=1.2.3.4": "info@shop.example.com",
		"Nov 16 18:16:01 h dovecot: auth: passwd-file(info@shop.example.com,78.101.151.120,<x>): Password mismatch":                                                            "info@shop.example.com",
		"Nov 16 18:16:01 h dovecot: auth: passwd-file(admin@shop.example.com,198.51.100.7,<x>): unknown user":                                                                  "",
		"2026-11-16 18:16:01 dovecot_login authenticator failed for (x) [78.101.151.120]: 535 Incorrect authentication data (set_id=shopuser)":                                 "shopuser",
	} {
		if got := mailLoginUser(line); got != want {
			t.Errorf("%q: user %q, want %q", line, got, want)
		}
	}
	for user, want := range map[string]bool{"info@shop.example.com": true, "shopuser": true, "admin@shop.example.com": false,
		"info@other.example.com": false, "../../etc@shop.example.com": false, "": false} {
		if got := MailboxExists(user); got != want {
			t.Errorf("mailbox %q: %v", user, got)
		}
	}
	if !mailService("Mail (Dovecot)") || !mailService("Mail (Exim SMTP auth)") || mailService("SSH") || mailService("Mail (Exim abuse)") {
		t.Error("mailService")
	}

	m := plainManager(t)
	now := time.Now().Unix()
	for _, ev := range [][2]string{{"78.101.151.120", "dos"}, {"78.101.151.120", SourceMailPassword}, {"198.51.100.7", "bruteforce"}, {"198.51.100.8", "waf"}} {
		m.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES (?, 'x', ?, ?, ?, 'expired')`, ev[0], ev[1], now, now)
	}
	reps, err := m.IPDBReports(0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(reps) != 2 || reps[0].IP != "198.51.100.7" || reps[1].IP != "198.51.100.8" {
		t.Fatalf("reports %+v", reps)
	}
}

// Check IP on a server with a 570,000-entry IPDB took seconds: every entry
// was parsed again for every search (server100, 2026-11-18).
func TestCheckIPFastOnLargeIPDB(t *testing.T) {
	m := plainManager(t)
	items := make([]string, 0, 600001)
	for i := 0; i < 600000; i++ {
		items = append(items, fmt.Sprintf("%d.%d.%d.%d", 11+i>>16&0x3f, i>>8&255, i&255, 7))
	}
	items = append(items, "203.0.113.0/24 QA", "2001:db8:5::/48")
	if _, err := m.IPDB.Replace("v1", items); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		m.DB.Exec(`INSERT INTO fw_events (ip, reason, source, created_at, expires_at, status) VALUES ('198.51.100.20', 'DoS', 'dos', ?, 0, 'expired')`, time.Now().Unix())
	}
	m.ipdbView() // built once, as after every list update
	start := time.Now()
	for ip, want := range map[string]string{
		"11.0.5.7": "ipdb-blocked (11.0.5.7)", "203.0.113.9": "ipdb-blocked (203.0.113.0/24)",
		"2001:db8:5::1": "ipdb-blocked (2001:db8:5::/48)", "198.51.100.20": "none", "11.0.5.8": "none",
	} {
		r, err := m.Check(ip)
		if err != nil || r.Status != want {
			t.Errorf("%s: %q %v, want %q", ip, r.Status, err, want)
		}
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("5 checks took %s", d)
	}
	if r, _ := m.Check("198.51.100.20"); len(r.Events) != 20 {
		t.Fatalf("events %d", len(r.Events))
	}
	if evs, total, _ := m.Events(EventFilter{Query: "198.51.100.20"}); total != 50 || len(evs) != 50 {
		t.Fatalf("event search by address: %d of %d", len(evs), total)
	}
}

// The mail protection stays: the ban on the server is the same either way;
// only one mailbox's old password is kept from the fleet. A second
// mailbox, an unknown user, another service or a line without a user is
// an attack and is reported as before.
func TestOwnMailboxOnlyOneExistingMailbox(t *testing.T) {
	now := time.Unix(1794990000, 0)
	o := newOwnMailbox()
	o.now = func() time.Time { return now }
	o.exist = func(u string) bool { return u == "info@shop.example.com" || u == "sales@shop.example.com" }
	w := 10 * time.Minute
	// An old password in the customer's mail app: 5 of 5 on one mailbox.
	for i := 1; i <= 5; i++ {
		if got := o.failure("78.101.151.120", "info@shop.example.com", w); got != i {
			t.Fatalf("own failure %d counted %d", i, got)
		}
	}
	// A spray over two real mailboxes: an attack from then on in the window.
	o.failure("198.51.100.7", "info@shop.example.com", w)
	if o.failure("198.51.100.7", "sales@shop.example.com", w) != 0 || o.failure("198.51.100.7", "info@shop.example.com", w) != 0 {
		t.Fatal("two mailboxes counted as an old password")
	}
	// Unknown users, other services, lines without a user.
	for _, u := range []string{"admin@shop.example.com", ""} {
		if o.failure("198.51.100.8", u, w) != 0 {
			t.Fatalf("%q counted as own", u)
		}
	}
	if o.failure("198.51.100.8", "info@shop.example.com", w) != 0 {
		t.Fatal("own counting after an attack sign in the window")
	}
	// The window passes: the address starts again.
	now = now.Add(11 * time.Minute)
	if o.failure("198.51.100.8", "info@shop.example.com", w) != 1 {
		t.Fatal("did not start again after the window")
	}
}
