package scanner

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// Accounts may live on several partitions (/home, /home2, /home3, …) and
// addon domains may have document roots outside public_html.
func TestUsersOnSeveralHomePartitions(t *testing.T) {
	dir := t.TempDir()
	h1, h2, h3 := filepath.Join(dir, "home", "alice"), filepath.Join(dir, "home2", "bob"), filepath.Join(dir, "home3", "carol")
	for _, h := range []string{h1, h2, h3} {
		os.MkdirAll(filepath.Join(h, "public_html"), 0o755)
	}
	addon := filepath.Join(h2, "addon.example")
	os.MkdirAll(addon, 0o755)
	passwd := filepath.Join(dir, "passwd")
	os.WriteFile(passwd, []byte("root:x:0:0::/root:/bin/bash\n"+
		"alice:x:1001:1001::"+h1+":/bin/bash\n"+
		"bob:x:1002:1002::"+h2+":/bin/bash\n"+
		"carol:x:1003:1003::"+h3+":/bin/bash\n"+
		"svc:x:1004:1004::/usr/lib/svc:/sbin/nologin\n"), 0o644)
	users := filepath.Join(dir, "cpusers")
	os.MkdirAll(users, 0o755)
	for _, u := range []string{"alice", "bob", "carol"} {
		os.WriteFile(filepath.Join(users, u), []byte("PLAN=default\n"), 0o644)
	}
	userdata := filepath.Join(dir, "userdata")
	os.MkdirAll(filepath.Join(userdata, "bob"), 0o755)
	os.WriteFile(filepath.Join(userdata, "bob", "addon.example"), []byte("---\ndocumentroot: "+addon+"\nservername: addon.example\n"), 0o644)
	os.WriteFile(filepath.Join(userdata, "bob", "main"), []byte("main_domain: bob.example\n"), 0o644)

	oldP, oldU, oldD := passwdFile, cpanelUsersDir, cpanelUserdata
	passwdFile, cpanelUsersDir, cpanelUserdata = passwd, users, userdata
	defer func() { passwdFile, cpanelUsersDir, cpanelUserdata = oldP, oldU, oldD }()

	got := map[string]string{}
	for _, u := range Users() {
		got[u.Name] = u.Home
	}
	if got["alice"] != h1 || got["bob"] != h2 || got["carol"] != h3 || len(got) != 3 {
		t.Fatalf("users %v", got)
	}
	roots := map[string]bool{}
	for _, r := range WebRoots() {
		roots[r] = true
	}
	for _, want := range []string{filepath.Join(h1, "public_html"), filepath.Join(h2, "public_html"), filepath.Join(h3, "public_html"), addon} {
		if !roots[want] {
			t.Errorf("web roots miss %s: %v", want, roots)
		}
	}

	// Without cPanel: any non-system home of a regular user counts.
	cpanelUsersDir = filepath.Join(dir, "none")
	got = map[string]string{}
	for _, u := range Users() {
		got[u.Name] = u.Home
	}
	if len(got) != 3 || got["svc"] != "" {
		t.Fatalf("plain users %v", got)
	}
}

func TestDevShmIsScanned(t *testing.T) {
	if systemPath("/dev/shm/x/y.php") || !systemPath("/dev/null") || !systemPath("/etc/passwd") {
		t.Fatal("systemPath")
	}
	if _, err := ValidateTarget("/dev/shm"); err != nil {
		t.Fatalf("/dev/shm rejected: %v", err)
	}
}

// Owner, 2026-11-14: realtime watches the websites as cPGuard does: every
// document root (public_html, addon and subdomains inside it or not), the
// Node.js / Python application folders and the temporary folders; not the
// rest of a home folder.
func TestRealtimeRootsWebsitesOnly(t *testing.T) {
	dir := t.TempDir()
	home := filepath.Join(dir, "home", "bob")
	pub := filepath.Join(home, "public_html")
	inside := filepath.Join(pub, "sub.example")     // subdomain inside public_html
	outside := filepath.Join(home, "addon.example") // addon domain outside it
	node := filepath.Join(home, "nodeapp")          // CloudLinux Node.js selector app
	py := filepath.Join(home, "pyapp")              // cPanel Application Manager app
	for _, d := range []string{inside, outside, node, py, filepath.Join(home, ".cache"), filepath.Join(home, "logs")} {
		os.MkdirAll(d, 0o755)
	}
	os.WriteFile(filepath.Join(pub, ".htaccess"), []byte("# DO NOT REMOVE. CLOUDLINUX PASSENGER CONFIGURATION BEGIN\nPassengerAppRoot \""+node+"\"\nPassengerBaseURI \"/\"\n"), 0o644)
	passwd := filepath.Join(dir, "passwd")
	os.WriteFile(passwd, []byte("bob:x:1002:1002::"+home+":/bin/bash\n"), 0o644)
	users := filepath.Join(dir, "cpusers")
	os.MkdirAll(users, 0o755)
	os.WriteFile(filepath.Join(users, "bob"), []byte("PLAN=default\n"), 0o644)
	userdata := filepath.Join(dir, "userdata")
	os.MkdirAll(filepath.Join(userdata, "bob"), 0o755)
	os.WriteFile(filepath.Join(userdata, "bob", "addon.example"), []byte("documentroot: "+outside+"\n"), 0o644)
	os.WriteFile(filepath.Join(userdata, "bob", "sub.example"), []byte("documentroot: "+inside+"\n"), 0o644)
	os.WriteFile(filepath.Join(userdata, "bob", "applications.json"), []byte(`{"pyapp":{"path":"pyapp","domain":"bob.example"},"evil":{"path":"/etc"}}`), 0o644)
	oldP, oldU, oldD, oldTTL := passwdFile, cpanelUsersDir, cpanelUserdata, RealtimeRootsTTL
	passwdFile, cpanelUsersDir, cpanelUserdata, RealtimeRootsTTL = passwd, users, userdata, 0
	defer func() { passwdFile, cpanelUsersDir, cpanelUserdata, RealtimeRootsTTL = oldP, oldU, oldD, oldTTL }()

	got := map[string]bool{}
	for _, r := range RealtimeRoots() {
		got[r] = true
	}
	for _, want := range []string{pub, outside, node, py} {
		if !got[want] {
			t.Errorf("missing %s: %v", want, got)
		}
	}
	for _, not := range []string{home, inside, filepath.Join(home, ".cache"), filepath.Join(home, "logs"), "/etc"} {
		if got[not] {
			t.Errorf("%s watched: %v", not, got)
		}
	}
}

// Fleet, 2026-11-16: cPanel keeps a "nobody" entry in /var/cpanel/users and
// its home is "/". A full scan took it for an account and walked every home
// a second time (business500: units stuck on "nobody" for hours while
// /home2 was scanned again). A home of "/", a system folder, or a folder
// holding other accounts' homes is never an account.
func TestUsersNeverRootOrParentHome(t *testing.T) {
	dir := t.TempDir()
	parent := filepath.Join(dir, "home")
	alice := filepath.Join(parent, "alice")
	os.MkdirAll(filepath.Join(alice, "public_html"), 0o755)
	passwd := filepath.Join(dir, "passwd")
	os.WriteFile(passwd, []byte("nobody:x:65534:65534::/:/sbin/nologin\n"+
		"alice:x:1001:1001::"+alice+":/bin/bash\n"+
		"bulk:x:1002:1002::"+parent+"/:/bin/bash\n"+
		"sys:x:1003:1003::/usr/share/sys:/bin/bash\n"), 0o644)
	users := filepath.Join(dir, "cpusers")
	os.MkdirAll(users, 0o755)
	for _, u := range []string{"nobody", "alice", "bulk", "sys"} {
		os.WriteFile(filepath.Join(users, u), []byte("PLAN=default\n"), 0o644)
	}
	oldP, oldU := passwdFile, cpanelUsersDir
	passwdFile, cpanelUsersDir = passwd, users
	defer func() { passwdFile, cpanelUsersDir = oldP, oldU }()

	got := Users()
	if len(got) != 1 || got[0].Name != "alice" || got[0].Home != alice {
		t.Fatalf("users %+v", got)
	}
	for _, r := range FullRoots() {
		if r == "/" || r == parent {
			t.Fatalf("full scan root %s", r)
		}
	}
	units := scanUnits([]string{alice, "/tmp"}, func(string, string, fs.DirEntry) bool { return false })
	for _, u := range units {
		if u.label == "nobody" {
			t.Fatalf("unit %+v", u)
		}
	}
}
