package settings

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSEOCrawlersJoinBotList(t *testing.T) {
	s := Defaults()
	s.WAF.SEOBots, s.WAF.BotBlocker = true, true
	normalize(&s)
	if s.WAF.SEOBots || !slices.Contains(s.WAF.BotList, "petalbot") {
		t.Fatalf("not merged: %v %v", s.WAF.SEOBots, s.WAF.BotList)
	}
	// AhrefsBot is already listed: no case-insensitive duplicate.
	n := 0
	for _, b := range s.WAF.BotList {
		if b == "AhrefsBot" || b == "ahrefsbot" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("duplicates: %v", s.WAF.BotList)
	}
	// With the blocker off the old switch stays, so nothing stops being blocked.
	s = Defaults()
	s.WAF.SEOBots, s.WAF.BotBlocker = true, false
	normalize(&s)
	if !s.WAF.SEOBots {
		t.Fatal("switched off while the blocker is off")
	}
}

// Real search engines and too-short parts of a User-Agent leave saved lists.
func TestRetiredBotsLeaveSavedLists(t *testing.T) {
	s := Defaults()
	// Audit A3 F16: very short entries and parts of browser User-Agents
	// would block every visitor.
	s.WAF.BotList = []string{"AhrefsBot", "Yandex", "XX", "user-agent", "Baidu", "Sogou", "MyScraper", "a", "bot", "Mozilla", "Chrome", "safari", "AppleWebKit", "Gecko", "Windows", "Android", "iPhone", "like"}
	normalize(&s)
	if !slices.Equal(s.WAF.BotList, []string{"AhrefsBot", "MyScraper"}) {
		t.Fatalf("got %v", s.WAF.BotList)
	}
}

// cPGuard's default scanner lists reach new and existing servers once; an
// entry the administrator removes is not added again.
func TestScannerListDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XG_CONFIG_DIR", dir)
	st, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	sc := st.Get().Scanner
	if strings.Join(sc.WhitelistPaths, ",") != "mysql.sock" || strings.Join(sc.BlacklistNames, ",") != "1.sh,libworker.so" {
		t.Fatalf("fresh: %v %v", sc.WhitelistPaths, sc.BlacklistNames)
	}
	// An existing server with its own entries and no marker.
	os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"scanner":{"whitelist_paths":["/home/u/cache"],"blacklist_names":["evil.php","1.sh"]}}`), 0o600)
	st, _ = Load()
	sc = st.Get().Scanner
	if strings.Join(sc.WhitelistPaths, ",") != "/home/u/cache,mysql.sock" || strings.Join(sc.BlacklistNames, ",") != "evil.php,1.sh,libworker.so" {
		t.Fatalf("existing: %v %v", sc.WhitelistPaths, sc.BlacklistNames)
	}
	// Removed by the administrator: stays removed.
	if _, err := st.Patch([]byte(`{"scanner":{"blacklist_names":["evil.php"]}}`)); err != nil {
		t.Fatal(err)
	}
	st, _ = Load()
	if strings.Join(st.Get().Scanner.BlacklistNames, ",") != "evil.php" {
		t.Fatalf("re-added: %v", st.Get().Scanner.BlacklistNames)
	}
}

// Old "allowed countries" become whitelisted countries.
func TestAllowedCountriesBecomeWhitelisted(t *testing.T) {
	s := Defaults()
	s.Firewall.AllowedCountries = []string{"pk", "AE"}
	s.Firewall.IgnoredCountries = []string{"PK"}
	normalize(&s)
	if len(s.Firewall.AllowedCountries) != 0 || strings.Join(s.Firewall.IgnoredCountries, ",") != "PK,AE" {
		t.Fatalf("%v %v", s.Firewall.AllowedCountries, s.Firewall.IgnoredCountries)
	}
}

// Audit A10 F6: whitelist ranges wider than the firewall accepts are
// refused, and IPv4-mapped addresses are stored as the IPv4 that matches.
func TestWhitelistAddresses(t *testing.T) {
	t.Setenv("XG_CONFIG_DIR", t.TempDir())
	st, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "10.0.0.0/7", "2001::/15", "999.1.1.1"} {
		for _, sec := range []string{"waf", "osm"} {
			if _, err := st.Patch([]byte(`{"` + sec + `":{"whitelist_ips":["` + bad + `"]}}`)); err == nil {
				t.Errorf("%s.whitelist_ips accepted %q", sec, bad)
			}
		}
	}
	s, err := st.Patch([]byte(`{"waf":{"whitelist_ips":["::ffff:192.0.2.7","192.0.2.9/24","::ffff:198.51.100.0/120","2001:db8::1"]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(s.WAF.WhitelistIPs, ","); got != "192.0.2.7,192.0.2.0/24,198.51.100.0/24,2001:db8::1" {
		t.Fatalf("stored %s", got)
	}
}

// Audit A10 F1: Patch decoded over the live struct, writing into the slice
// arrays that Get() copies share.
func TestPatchDoesNotWriteIntoSharedLists(t *testing.T) {
	t.Setenv("XG_CONFIG_DIR", t.TempDir())
	st, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Patch([]byte(`{"waf":{"rule_exclusions":[{"rule":942100,"domain":"a.example","path":"/x"}]},"firewall":{"blocked_countries":["CN"]}}`)); err != nil {
		t.Fatal(err)
	}
	before := st.Get()
	// 1. A new list element without domain/path stays for all websites.
	got, err := st.Patch([]byte(`{"waf":{"rule_exclusions":[{"rule":942200}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if ex := got.WAF.RuleExclusions; len(ex) != 1 || ex[0] != (RuleExclusion{Rule: 942200}) {
		t.Fatalf("stale fields merged: %+v", ex)
	}
	// 2. The caller's earlier copy keeps its values.
	if _, err := st.Patch([]byte(`{"firewall":{"blocked_countries":["RU"]}}`)); err != nil {
		t.Fatal(err)
	}
	if strings.Join(before.Firewall.BlockedCountries, ",") != "CN" || before.WAF.RuleExclusions[0].Domain != "a.example" {
		t.Fatalf("snapshot changed: %v %+v", before.Firewall.BlockedCountries, before.WAF.RuleExclusions)
	}
	// 3. A rejected patch leaves nothing behind.
	wl := strings.Join(st.Get().WAF.WhitelistIPs, ",")
	if _, err := st.Patch([]byte(`{"waf":{"whitelist_ips":["not-an-ip"]}}`)); err == nil {
		t.Fatal("invalid address accepted")
	}
	if strings.Join(st.Get().WAF.WhitelistIPs, ",") != wl {
		t.Fatalf("rejected value live: %v", st.Get().WAF.WhitelistIPs)
	}
	if _, err := st.Patch([]byte(`{"scanner":{"realtime":false}}`)); err != nil {
		t.Fatalf("later save fails: %v", err)
	}
	// Sections still merge field by field; null leaves a section alone.
	s, err := st.Patch([]byte(`{"waf":null,"firewall":{"dos":true}}`))
	if err != nil || strings.Join(s.Firewall.BlockedCountries, ",") != "RU" || !s.Firewall.DoS || s.WAF.Level == "" {
		t.Fatalf("merge: %v %v %v", err, s.Firewall.BlockedCountries, s.Firewall.DoS)
	}
	if _, err := st.Patch([]byte(`[1]`)); err == nil {
		t.Fatal("non-object accepted")
	}
}

// Audit A3 F6: login URLs that would add text to a WAF rule are refused.
func TestLoginURLsChecked(t *testing.T) {
	s := Defaults()
	s.WAF.LoginURLs = []string{"my-login.php"}
	normalize(&s)
	if err := validate(s); err != nil || s.WAF.LoginURLs[0] != "/my-login.php" {
		t.Fatalf("%v %v", err, s.WAF.LoginURLs)
	}
	for _, bad := range []string{`/a" "id:1,exec:/x`, "/b c", "/x|y"} {
		s.WAF.LoginURLs = []string{bad}
		if validate(s) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// Owner (2026-11-13): the trim limit's default goes from 20% to 50%. A saved
// 20 (the old default) is raised once; another value, or 20 chosen again
// afterwards, stays.
func TestTrimLimitDefaultRaisedOnce(t *testing.T) {
	if Defaults().Scanner.TrimMaxPercent != 50 {
		t.Fatalf("default %d", Defaults().Scanner.TrimMaxPercent)
	}
	for _, c := range []struct{ saved, version, want int }{{20, 0, 50}, {30, 0, 30}, {0, 0, 50}, {20, 1, 20}} {
		s := Defaults()
		s.Scanner.TrimMaxPercent, s.Scanner.TrimVersion = c.saved, c.version
		normalize(&s)
		if s.Scanner.TrimMaxPercent != c.want || s.Scanner.TrimVersion != 1 {
			t.Errorf("saved %d (version %d): %d, version %d", c.saved, c.version, s.Scanner.TrimMaxPercent, s.Scanner.TrimVersion)
		}
	}
}

// Owner, 2026-11-14: the daily + weekly scans of changed files stay as
// they were (0.24.73 had turned weekly off: turned back on), the chosen
// full-scan schedule is off by default, and one-time changes reach a
// settings file saved before them (loaded over Defaults).
func TestScheduleDefaultsAndMigrationOnSavedFile(t *testing.T) {
	for _, c := range []struct {
		saved      string
		wantWeekly bool
	}{
		{`{"scanner":{"enabled":true,"daily_scan":true,"weekly_scan":true,"trim_max_percent":20}}`, true},
		{`{"scanner":{"enabled":true,"daily_scan":true,"weekly_scan":false,"schedule_version":1,"trim_max_percent":20}}`, true},
		{`{"scanner":{"enabled":true,"daily_scan":true,"weekly_scan":false,"trim_max_percent":20}}`, false},
	} {
		t.Setenv("XG_CONFIG_DIR", t.TempDir())
		if err := os.WriteFile(filepath.Join(os.Getenv("XG_CONFIG_DIR"), "settings.json"), []byte(c.saved), 0o600); err != nil {
			t.Fatal(err)
		}
		st, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		sc := st.Get().Scanner
		if sc.WeeklyScan != c.wantWeekly || !sc.DailyScan || sc.TrimMaxPercent != 50 || sc.ScheduleVersion != 2 || sc.TrimVersion != 1 {
			t.Errorf("%s: weekly %v daily %v trim %d versions %d/%d", c.saved, sc.WeeklyScan, sc.DailyScan, sc.TrimMaxPercent, sc.ScheduleVersion, sc.TrimVersion)
		}
		if fs := sc.FullSchedule; fs.Enabled || fs.Every != "weekly" || fs.Time != "02:00" {
			t.Errorf("schedule default: %+v", fs)
		}
		// Turned off by the administrator, the weekly scan stays off.
		if _, err := st.Patch([]byte(`{"scanner":{"weekly_scan":false,"full_schedule":{"enabled":true,"every":"monthly","month_day":40,"time":"25:99"}}}`)); err != nil {
			t.Fatal(err)
		}
		st2, _ := Load()
		sc = st2.Get().Scanner
		if sc.WeeklyScan || sc.FullSchedule.MonthDay != 1 || sc.FullSchedule.Time != "02:00" || !sc.FullSchedule.Enabled || sc.FullSchedule.Every != "monthly" {
			t.Errorf("after patch: weekly %v %+v", sc.WeeklyScan, sc.FullSchedule)
		}
	}
}
