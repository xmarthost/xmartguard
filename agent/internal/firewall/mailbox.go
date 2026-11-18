package firewall

import (
	"bufio"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Failed mail logins on a mailbox that exists are, far more often than not,
// the owner's own phone or mail app with an old password, not an attack: the
// address is banned on this server as before, but not reported to the fleet
// IPDB (source "mailpass"). Owner, 2026-11-18: two customers in Qatar
// (78.101.151.120, 89.211.224.34) were listed for the whole fleet after
// their mail apps failed "5 Dovecot logins in 10 min" on their own server.
// Logins for users that do not exist (dictionary attacks) are still
// reported.

// SourceMailPassword marks a ban for wrong passwords on existing mailboxes.
const SourceMailPassword = "mailpass"

// Paths read to tell an existing mailbox (variables for tests).
var (
	mailUserDomains = "/etc/userdomains"
	mailPasswd      = "/etc/passwd"
	mailCPUsers     = "/var/cpanel/users"
)

var (
	reMailUserTag  = regexp.MustCompile(`\buser=<([^<>\s]{1,320})>`)
	reMailAuthUser = regexp.MustCompile(`\b[a-z-]+\(([^,()<>\s]{1,320}),`)
	reMailSetID    = regexp.MustCompile(`\(set_id=([^()\s]{1,320})\)`)
	reUnknownUser  = regexp.MustCompile(`(?i)unknown user|user unknown|no such user`)
)

// mailService reports the jails whose failures are mail logins.
func mailService(service string) bool {
	return strings.HasPrefix(service, "Mail (Dovecot)") || strings.HasPrefix(service, "Mail (Exim SMTP auth)") || strings.HasPrefix(service, "Mail (Postfix")
}

// mailLoginUser is the user name a failed mail login line names ("" when
// none, or when the line says the user does not exist).
func mailLoginUser(line string) string {
	if reUnknownUser.MatchString(line) {
		return ""
	}
	for _, re := range []*regexp.Regexp{reMailUserTag, reMailSetID, reMailAuthUser} {
		if m := re.FindStringSubmatch(line); m != nil {
			return strings.ToLower(strings.TrimSpace(m[1]))
		}
	}
	return ""
}

// mailboxes answers whether a mail user exists on this server, from
// cPanel's files, re-read every few minutes.
type mailboxes struct {
	mu      sync.Mutex
	at      time.Time
	domains map[string]string // domain -> cPanel user
	homes   map[string]string // cPanel user -> home
	known   map[string]bool   // answers already looked up
}

var mailboxCache = &mailboxes{}

func (mb *mailboxes) load() {
	if time.Since(mb.at) < 5*time.Minute && mb.domains != nil {
		return
	}
	mb.at = time.Now()
	mb.domains, mb.homes, mb.known = map[string]string{}, map[string]string{}, map[string]bool{}
	if f, err := os.Open(mailUserDomains); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			d, u, ok := strings.Cut(sc.Text(), ":")
			d, u = strings.ToLower(strings.TrimSpace(d)), strings.TrimSpace(u)
			if ok && d != "" && d != "*" && u != "" && u != "nobody" {
				mb.domains[d] = u
			}
		}
		f.Close()
	}
	if f, err := os.Open(mailPasswd); err == nil {
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			p := strings.Split(sc.Text(), ":")
			if len(p) >= 6 && p[5] != "" && p[5] != "/" {
				mb.homes[p[0]] = p[5]
			}
		}
		f.Close()
	}
}

// exists: "cpuser" (the account's own login) or "box@domain" with the box
// in the domain's mail passwd file.
func (mb *mailboxes) exists(user string) bool {
	if user == "" || strings.ContainsAny(user, "/\\\x00") || strings.Contains(user, "..") {
		return false
	}
	mb.mu.Lock()
	defer mb.mu.Unlock()
	mb.load()
	if v, ok := mb.known[user]; ok {
		return v
	}
	ok := false
	local, domain, hasAt := strings.Cut(user, "@")
	if !hasAt {
		if _, err := os.Stat(filepath.Join(mailCPUsers, user)); err == nil {
			ok = true
		}
	} else if owner := mb.domains[domain]; owner != "" && local != "" {
		if home := mb.homes[owner]; home != "" {
			if b, err := os.ReadFile(filepath.Join(home, "etc", domain, "passwd")); err == nil && len(b) < 8<<20 {
				for _, l := range strings.Split(string(b), "\n") {
					if name, _, found := strings.Cut(l, ":"); found && strings.EqualFold(name, local) {
						ok = true
						break
					}
				}
			}
		}
	}
	if len(mb.known) > 20000 {
		mb.known = map[string]bool{}
	}
	mb.known[user] = ok
	return ok
}

// MailboxExists reports a mail user of this server.
func MailboxExists(user string) bool { return mailboxCache.exists(user) }

// ownMailbox counts an address's failures while they are all on one
// mailbox that exists: what a mail app with an old password does. The
// local ban is the same either way (same threshold, same time); only the
// fleet report is left out. Anything else counts as an attack and is
// reported as before: a user that does not exist, a second mailbox (a
// password spray over the server's addresses), a failure on another
// service, or a line without a user name.
type ownMailbox struct {
	count Counter
	mu    sync.Mutex
	last  map[string]ownSeen
	exist func(string) bool
	now   func() time.Time
}

// ownSeen: the mailbox an address failed on ("" after an attack sign) and when.
type ownSeen struct {
	user string
	at   time.Time
}

func newOwnMailbox() *ownMailbox {
	o := &ownMailbox{last: map[string]ownSeen{}, exist: MailboxExists, now: time.Now}
	o.count.Now = func() time.Time { return o.now() }
	return o
}

// failure records one failed login (user "" for a non-mail service or a
// line without a user) and returns how many failures of the address in the
// window were all on its one existing mailbox (0 once anything else was
// seen in the window).
func (o *ownMailbox) failure(ip, user string, window time.Duration) int {
	now := o.now()
	o.mu.Lock()
	prev, seen := o.last[ip]
	if seen && now.Sub(prev.at) > window {
		seen = false // the window passed: start again
	}
	attack := user == "" || (seen && prev.user != user)
	o.mu.Unlock()
	if !attack && !o.exist(user) {
		attack = true
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.last) > 50000 {
		o.last = map[string]ownSeen{}
	}
	if attack {
		o.count.Reset(ip)
		o.last[ip] = ownSeen{"", now}
		return 0
	}
	o.last[ip] = ownSeen{user, now}
	return o.count.Hit(ip, window)
}

func (o *ownMailbox) reset(ip string) {
	o.count.Reset(ip)
	o.mu.Lock()
	delete(o.last, ip)
	o.mu.Unlock()
}
