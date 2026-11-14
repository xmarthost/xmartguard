package core

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/client"
)

// Accounts that keep getting malware back (owner, 2026-11-14): a file is
// quarantined and written again in the same place (the finding's repeats),
// or new infected files keep appearing in one folder over time (a dropper,
// a cron job or a plugin re-creating them under new names). Quarantine
// alone does not end either; the account needs cleaning.

// ReinfectedAccount is one account's record over the period.
type ReinfectedAccount struct {
	Owner         string         `json:"owner"`
	Score         int64          `json:"score"`
	Returns       int64          `json:"returns"`        // times quarantined files were written back
	ReturnedFiles int            `json:"returned_files"` // files that came back at least once
	NewFiles      int            `json:"new_files"`      // new infected files in folders hit again and again
	Folders       []RegenFolder  `json:"folders,omitempty"`
	Detections    int            `json:"detections"`
	Archives      int            `json:"archives"`
	FirstAt       int64          `json:"first_at"`
	LastAt        int64          `json:"last_at"`
	Signatures    map[string]int `json:"signatures"`
	Samples       []RegenSample  `json:"samples"`
	Hints         string         `json:"hints,omitempty"`
}

// RegenFolder is a folder where infected files keep being created.
type RegenFolder struct {
	Dir     string `json:"dir"`
	Files   int    `json:"files"`
	FirstAt int64  `json:"first_at"`
	LastAt  int64  `json:"last_at"`
}

// RegenSample is one of the account's returning or re-created files.
type RegenSample struct {
	ID        int64  `json:"id"`
	Path      string `json:"path"`
	Signature string `json:"signature"`
	Status    string `json:"status"`
	Repeats   int64  `json:"repeats"`
	At        int64  `json:"at"`
}

// Thresholds: what makes an account "keeps coming back".
const (
	reinfMinReturns  = 3           // a quarantined file written back 3 times
	reinfMinNewFiles = 3           // 3 new infected files in one folder...
	reinfMinSpan     = int64(3600) // ...created over more than an hour (not one scan's finds)
	reinfMaxAccounts = 200
	reinfMaxBytes    = 2 << 20 // the answer stays far below the portal's frame limit
)

type reinfRow struct {
	id               int64
	path, owner, sig string
	status           string
	created, updated int64
	repeats          int64
}

// reinfectedAccounts reads the findings of the last days and returns the
// accounts that keep getting malware back, the worst first.
func (a *Agent) reinfectedAccounts(days int, owner string, hints bool) ([]ReinfectedAccount, error) {
	if days <= 0 || days > 365 {
		days = 30
	}
	since := time.Now().Add(-time.Duration(days) * 24 * time.Hour).Unix()
	q := `SELECT id, path, owner, signature, status, created_at, updated_at, repeats FROM findings
		WHERE updated_at >= ? AND owner NOT IN ('', 'root', 'nobody')
		AND status NOT IN ('restored', 'cleared', 'ai_restored', 'ignored')`
	args := []any{since}
	if owner != "" {
		q += ` AND owner = ?`
		args = append(args, owner)
	}
	rows, err := a.DB.Query(q, args...)
	if err != nil {
		return nil, err
	}
	byOwner := map[string][]reinfRow{}
	for rows.Next() {
		var r reinfRow
		if rows.Scan(&r.id, &r.path, &r.owner, &r.sig, &r.status, &r.created, &r.updated, &r.repeats) == nil {
			byOwner[r.owner] = append(byOwner[r.owner], r)
		}
	}
	rows.Close()
	var out []ReinfectedAccount
	for o, list := range byOwner {
		if acc, ok := judgeReinfected(o, list); ok {
			out = append(out, acc)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].Owner < out[j].Owner
	})
	if len(out) > reinfMaxAccounts {
		out = out[:reinfMaxAccounts]
	}
	if hints {
		// Where it comes from (cron jobs, processes): only for the worst,
		// it reads crontabs and the process table.
		for i := range out {
			if i >= 20 || len(out[i].Samples) == 0 {
				break
			}
			out[i].Hints = clip(reinfectionHints(out[i].Owner, out[i].Samples[0].Path), 4000)
		}
	}
	// Never more than reinfMaxBytes: the least affected accounts go first.
	for len(out) > 1 {
		b, _ := json.Marshal(out)
		if len(b) <= reinfMaxBytes {
			break
		}
		out = out[:len(out)*3/4]
	}
	return out, nil
}

func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// topSignatures keeps the n most frequent signatures.
func topSignatures(m map[string]int, n int) map[string]int {
	if len(m) <= n {
		return m
	}
	type kv struct {
		k string
		v int
	}
	var l []kv
	for k, v := range m {
		l = append(l, kv{k, v})
	}
	sort.Slice(l, func(i, j int) bool { return l[i].v > l[j].v })
	out := make(map[string]int, n)
	for _, x := range l[:n] {
		out[clip(x.k, 120)] = x.v
	}
	return out
}

// judgeReinfected sums one account's findings; ok when the account keeps
// getting malware back.
func judgeReinfected(owner string, list []reinfRow) (ReinfectedAccount, bool) {
	acc := ReinfectedAccount{Owner: owner, Signatures: map[string]int{}, Detections: len(list)}
	type folder struct {
		paths       map[string]bool
		first, last int64
		rows        []reinfRow
	}
	dirs := map[string]*folder{}
	for _, r := range list {
		acc.Signatures[r.sig]++
		if r.repeats > 0 {
			acc.Returns += r.repeats
			acc.ReturnedFiles++
		}
		switch strings.ToLower(filepath.Ext(r.path)) {
		case ".zip", ".gz", ".tgz", ".rar", ".7z", ".tar":
			acc.Archives++
		}
		if acc.FirstAt == 0 || r.created < acc.FirstAt {
			acc.FirstAt = r.created
		}
		if r.updated > acc.LastAt {
			acc.LastAt = r.updated
		}
		d := filepath.Dir(r.path)
		f := dirs[d]
		if f == nil {
			f = &folder{paths: map[string]bool{}, first: r.created, last: r.created}
			dirs[d] = f
		}
		f.paths[r.path] = true
		f.rows = append(f.rows, r)
		f.first = min(f.first, r.created)
		f.last = max(f.last, r.created)
	}
	var hot []reinfRow
	for d, f := range dirs {
		if len(f.paths) >= reinfMinNewFiles && f.last-f.first > reinfMinSpan {
			acc.NewFiles += len(f.paths)
			acc.Folders = append(acc.Folders, RegenFolder{Dir: d, Files: len(f.paths), FirstAt: f.first, LastAt: f.last})
			hot = append(hot, f.rows...)
		}
	}
	if acc.Returns < reinfMinReturns && acc.NewFiles < reinfMinNewFiles {
		return acc, false
	}
	acc.Score = acc.Returns + int64(acc.NewFiles)
	sort.Slice(acc.Folders, func(i, j int) bool { return acc.Folders[i].Files > acc.Folders[j].Files })
	if len(acc.Folders) > 10 {
		acc.Folders = acc.Folders[:10]
	}
	for i := range acc.Folders {
		acc.Folders[i].Dir = clip(acc.Folders[i].Dir, 400)
	}
	acc.Signatures = topSignatures(acc.Signatures, 8)
	// Samples: the files that came back most, then the newest re-created.
	cand := make([]reinfRow, 0, len(list))
	for _, r := range list {
		if r.repeats > 0 {
			cand = append(cand, r)
		}
	}
	sort.Slice(cand, func(i, j int) bool { return cand[i].repeats > cand[j].repeats })
	sort.Slice(hot, func(i, j int) bool { return hot[i].created > hot[j].created })
	seen := map[int64]bool{}
	for _, r := range append(cand, hot...) {
		if len(acc.Samples) >= 8 {
			break
		}
		if seen[r.id] {
			continue
		}
		seen[r.id] = true
		acc.Samples = append(acc.Samples, RegenSample{ID: r.id, Path: clip(r.path, 400), Signature: clip(r.sig, 120), Status: r.status, Repeats: r.repeats, At: r.updated})
	}
	return acc, true
}

func (a *Agent) reinfectedHandlers(h map[string]client.Handler) {
	h["findings.reinfected"] = func(_ context.Context, p json.RawMessage) (any, error) {
		var req struct {
			Days  int    `json:"days"`
			Owner string `json:"owner"`
			Hints bool   `json:"hints"`
		}
		_ = json.Unmarshal(p, &req)
		list, err := a.reinfectedAccounts(req.Days, req.Owner, req.Hints)
		if err != nil {
			return nil, err
		}
		if list == nil {
			list = []ReinfectedAccount{}
		}
		if req.Days <= 0 || req.Days > 365 {
			req.Days = 30
		}
		return map[string]any{"days": req.Days, "accounts": list, "at": time.Now().Unix()}, nil
	}
}
