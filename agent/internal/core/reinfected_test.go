package core

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// Repeat Infections (owner, 2026-11-14): an account whose quarantined file
// is written back, or whose folder keeps getting new infected files over
// time, is listed; one scan's many finds at once, restored files and
// root/nobody are not.
func TestReinfectedAccounts(t *testing.T) {
	a := newTestAgent(t, `{"ai":{"enabled":false}}`)
	now := time.Now().Unix()
	add := func(path, owner, status string, created int64, repeats int) {
		a.DB.Exec(`INSERT INTO findings (source, path, owner, category, signature, status, sha256, created_at, updated_at, repeats) VALUES ('realtime',?,?,'virus','PHP.Test.Fixture',?,'',?,?,?)`,
			path, owner, status, created, now, repeats)
	}
	// Written back 1,677 times.
	add("/home/wellfull/public_html/wp-content/a.php", "wellfull", "quarantined", now-86400, 1677)
	// New files in one folder over two days.
	for i, d := range []int64{2 * 86400, 86400, 3600 * 2} {
		add("/home/dropzone/public_html/wp-content/uploads/x"+string(rune('a'+i))+".php", "dropzone", "quarantined", now-d, 0)
	}
	// Many files found by one scan at the same time: not "again and again".
	for i := 0; i < 20; i++ {
		add("/home/onescan/public_html/doorway/p"+string(rune('a'+i))+"/index.html", "onescan", "quarantined", now-500, 0)
		add("/home/onescan/public_html/doorway/q"+string(rune('a'+i))+".html", "onescan", "quarantined", now-500, 0)
	}
	// Restored (false positive), root's and nobody's files.
	add("/home/fp/public_html/x.php", "fp", "restored", now-86400, 50)
	add("/var/tmp/x", "nobody", "quarantined", now-86400, 50)
	// Older than the period.
	a.DB.Exec(`INSERT INTO findings (source, path, owner, category, signature, status, sha256, created_at, updated_at, repeats) VALUES ('realtime','/home/old/x.php','old','virus','S','quarantined','',?,?,99)`, now-90*86400, now-90*86400)

	raw, err := a.Handlers()["findings.reinfected"](context.Background(), []byte(`{"days":30}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(raw)
	var res struct {
		Accounts []ReinfectedAccount `json:"accounts"`
	}
	json.Unmarshal(b, &res)
	got := map[string]ReinfectedAccount{}
	for _, x := range res.Accounts {
		got[x.Owner] = x
	}
	if len(got) != 2 {
		t.Fatalf("accounts: %+v", res.Accounts)
	}
	if w := got["wellfull"]; w.Returns != 1677 || w.ReturnedFiles != 1 || len(w.Samples) == 0 {
		t.Errorf("wellfull: %+v", w)
	}
	if d := got["dropzone"]; d.NewFiles != 3 || len(d.Folders) != 1 {
		t.Errorf("dropzone: %+v", d)
	}
	if res.Accounts[0].Owner != "wellfull" {
		t.Errorf("order: %s first", res.Accounts[0].Owner)
	}
}
