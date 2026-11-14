package scanner

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/xmarthost/xmartguard/agent/internal/settings"
	"github.com/xmarthost/xmartguard/agent/internal/store"
)

// Spike guard: a signature that suddenly quarantines very many files is
// more likely wrong than a real outbreak of that size (a bad rule once
// quarantined 51,000 files). After SpikeLimit files within an hour the
// signature is paused on this server: its new detections are only listed
// (status detected, nothing moved), the administrator is alerted, and
// unpausing (or a bulk action) quarantines them after review.

// SpikeLimit is how many files one signature may quarantine or disable
// within SpikeWindow before it is paused (0 = never paused).
var (
	SpikeLimit  = 500
	SpikeWindow = time.Hour
)

// NotePaused marks detections listed while their signature was paused.
const NotePaused = "Signature paused: it quarantined too many files at once. Review it, then unpause it or quarantine these files."

const kvPaused = "scanner.paused_signatures"

// kvConfirmed: signatures an administrator reviewed (quarantined their
// waiting files in bulk, or unpaused them): never paused again here
// (owner, 2026-11-14: the pause came back for the same .htaccess kit).
const kvConfirmed = "scanner.confirmed_signatures"

// neverPaused: kits that write into every folder of an account by design;
// many files at once is what they do, not a sign of a wrong rule.
var neverPaused = map[string]bool{"Htaccess.Hacked.PHPLock": true}

// Confirm marks a signature as reviewed: its quarantines are never paused
// on this server again.
func (s *Scanner) Confirm(sig string) {
	if sig == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(store.GetKV(s.DB, kvConfirmed)), &m)
	m[sig] = store.Now()
	b, _ := json.Marshal(m)
	_ = store.SetKV(s.DB, kvConfirmed, string(b))
}

func (s *Scanner) confirmed(sig string) bool {
	if neverPaused[sig] {
		return true
	}
	m := map[string]int64{}
	_ = json.Unmarshal([]byte(store.GetKV(s.DB, kvConfirmed)), &m)
	_, ok := m[sig]
	return ok
}

type spikeCount struct {
	start  int64
	n      int
	owners map[string]int
}

// PausedSignature is a signature whose quarantine is paused.
type PausedSignature struct {
	Signature string `json:"signature"`
	At        int64  `json:"at"`
	Files     int    `json:"files"`
}

func (s *Scanner) pausedMap() map[string]PausedSignature {
	m := map[string]PausedSignature{}
	_ = json.Unmarshal([]byte(store.GetKV(s.DB, kvPaused)), &m)
	return m
}

// Paused lists the paused signatures with how many files wait for review.
func (s *Scanner) Paused() []PausedSignature {
	s.mu.Lock()
	m := s.pausedMap()
	s.mu.Unlock()
	out := make([]PausedSignature, 0, len(m))
	for _, p := range m {
		if s.confirmed(p.Signature) {
			continue
		}
		_ = s.DB.QueryRow(`SELECT count(*) FROM findings WHERE signature = ? AND status = 'detected'`, p.Signature).Scan(&p.Files)
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At > out[j].At })
	return out
}

// Unpause lets a signature quarantine again (its waiting files stay
// listed; quarantine them with a bulk action).
func (s *Scanner) Unpause(sig string) {
	s.Confirm(sig)
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.pausedMap()
	delete(m, sig)
	b, _ := json.Marshal(m)
	_ = store.SetKV(s.DB, kvPaused, string(b))
	delete(s.spikes, sig)
}

// spikeAllows counts one quarantine of sig in owner's files and reports
// whether it may go ahead; it pauses the signature when the limit is passed
// (paused = true the first time, for the alert). One account cannot pause a
// signature for the whole server: only files outside the account with the
// most hits count toward the limit, and an account passing the limit on its
// own has only its further files listed instead of quarantined (for the
// window).
func (s *Scanner) spikeAllows(sig, owner string) (ok, paused bool) {
	if SpikeLimit <= 0 {
		return true, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.confirmed(sig) {
		return true, false
	}
	m := s.pausedMap()
	if _, on := m[sig]; on {
		return false, false
	}
	if s.spikes == nil {
		s.spikes = map[string]*spikeCount{}
	}
	now := store.Now()
	c := s.spikes[sig]
	if c == nil || now-c.start >= int64(SpikeWindow/time.Second) {
		c = &spikeCount{start: now, owners: map[string]int{}}
		s.spikes[sig] = c
	}
	c.owners[owner]++
	if c.owners[owner] > SpikeLimit {
		return false, false
	}
	c.n++
	top := 0
	for _, n := range c.owners {
		top = max(top, min(n, SpikeLimit))
	}
	if c.n-top < SpikeLimit {
		return true, false
	}
	m[sig] = PausedSignature{Signature: sig, At: now}
	b, _ := json.Marshal(m)
	_ = store.SetKV(s.DB, kvPaused, string(b))
	return false, true
}

// ReleasePaused quarantines what was left listed while a signature that is
// never paused now (neverPaused, or confirmed by an administrator) was
// paused, and drops those signatures from the paused list. Returns the
// files quarantined.
func (s *Scanner) ReleasePaused() int {
	s.mu.Lock()
	m := s.pausedMap()
	for sig := range m {
		if s.confirmed(sig) {
			delete(m, sig)
		}
	}
	b, _ := json.Marshal(m)
	_ = store.SetKV(s.DB, kvPaused, string(b))
	s.mu.Unlock()
	rows, err := s.DB.Query(`SELECT id, path, signature, category, owner FROM findings WHERE status = 'detected' AND note = ?`, NotePaused)
	if err != nil {
		return 0
	}
	type item struct {
		id                    int64
		path, sig, cat, owner string
	}
	var list []item
	for rows.Next() {
		var it item
		if rows.Scan(&it.id, &it.path, &it.sig, &it.cat, &it.owner) == nil {
			list = append(list, it)
		}
	}
	rows.Close()
	n := 0
	for _, it := range list {
		// Only where the configured action is quarantine.
		if !s.confirmed(it.sig) || s.actionFor(it.cat, it.owner) != settings.ActionQuarantine || s.Quarantine(it.id) != nil {
			continue
		}
		_, _ = s.DB.Exec(`UPDATE findings SET note = '' WHERE id = ?`, it.id)
		n++
		// A site's own .htaccess goes back without the attack's lines.
		if strings.HasPrefix(it.sig, "Htaccess.") && filepath.Base(it.path) == ".htaccess" && isWPRoot(filepath.Dir(it.path)) {
			if err := s.CleanHackedHtaccess(it.id); err != nil {
				s.Log.Warn("cleaning .htaccess failed", "path", it.path, "err", err)
			}
		}
	}
	return n
}
