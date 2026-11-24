package scanner

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
)

// RecheckItem is a quarantined or detected script the current engine no
// longer flags.
type RecheckItem struct {
	ID        int64  `json:"id"`
	Path      string `json:"path"`
	Owner     string `json:"owner"`
	Signature string `json:"signature"`
	Status    string `json:"status"` // quarantined or detected
}

// RecheckReport: how many quarantined scripts were judged again and which
// the current engine (later false-positive fixes) no longer flags.
// NextBeforeID pages on to older findings (0 when there are none).
type RecheckReport struct {
	Checked      int           `json:"checked"`
	Still        int           `json:"still_flagged"`
	Skipped      int           `json:"skipped"`
	Clean        []RecheckItem `json:"no_longer_flagged"`
	NextBeforeID int64         `json:"next_before_id,omitempty"`
}

// RecheckFilter picks the quarantined findings to judge again: one
// signature (or all), older than BeforeID (paging), or exactly IDs.
type RecheckFilter struct {
	Signature string
	BeforeID  int64
	IDs       []int64
	Limit     int
}

// Recheck runs the current engine on the newest quarantined scripts the
// filter picks. keep reports content that must stay in quarantine whatever
// the engine says (an AI or administrator verdict of malicious). Nothing is
// restored here.
func (s *Scanner) Recheck(f RecheckFilter, keep func(sha string) bool) (RecheckReport, error) {
	var rep RecheckReport
	limit := f.Limit
	if limit <= 0 || limit > 5000 {
		limit = 500
	}
	// Also the detected ones (reported, never moved): a signature paused
	// for quarantining too many files left thousands of them behind
	// (superfast 9,290, business800 6,598, business500 1,410 Mac
	// "__MACOSX/._*.php" metadata files since 2026-10-27), which nothing
	// could judge again (2026-11-24).
	q := `SELECT id, path, owner, signature, qpath, status FROM findings WHERE ((status = 'quarantined' AND qpath != '' AND qpath NOT LIKE 'link:%') OR status = 'detected')`
	args := []any{}
	if f.Signature != "" {
		q += ` AND signature = ?`
		args = append(args, f.Signature)
	}
	if f.BeforeID > 0 {
		q += ` AND id < ?`
		args = append(args, f.BeforeID)
	}
	if len(f.IDs) > 0 {
		q += ` AND id IN (?` + strings.Repeat(`,?`, len(f.IDs)-1) + `)`
		for _, id := range f.IDs {
			args = append(args, id)
		}
	}
	rows, err := s.DB.Query(q+` ORDER BY id DESC LIMIT ?`, append(args, limit)...)
	if err != nil {
		return rep, err
	}
	var items []struct {
		RecheckItem
		qpath string
	}
	for rows.Next() {
		var it struct {
			RecheckItem
			qpath string
		}
		if rows.Scan(&it.ID, &it.Path, &it.Owner, &it.Signature, &it.qpath, &it.Status) == nil {
			items = append(items, it)
		}
	}
	rows.Close()
	if len(items) == limit && len(f.IDs) == 0 {
		rep.NextBeforeID = items[len(items)-1].ID
	}
	for _, it := range items {
		ext := extOf(filepath.Base(it.Path))
		var content []byte
		var err error
		if it.Status == "detected" {
			var cut bool
			content, cut, err = ReadFileLimit(it.Path, 8<<20) // the live file
			if err == nil && cut {
				rep.Skipped++ // not judged on part of it
				continue
			}
		} else {
			content, err = os.ReadFile(it.qpath)
		}
		// A zip is judged by its members, like the scan does (extension
		// packages caught by a rule fixed since: business600 joomlash, Akeeba
		// Backup Pro's and JExtStore's zips, 2026-11-03).
		zipped := ext == ".zip" && strings.HasPrefix(it.Signature, "Archive.")
		if err != nil || (!ScriptExts[ext] && !zipped) {
			rep.Skipped++
			continue
		}
		rep.Checked++
		sum := sha256.Sum256(content)
		if keep != nil && keep(hex.EncodeToString(sum[:])) {
			rep.Still++
			continue
		}
		// Judged by where the file was (its copies may be quarantined by
		// now), not by its content: stays, unless the content is what the
		// place rules leave alone today (a Mac AppleDouble "._name.php"
		// metadata file, or PHP that runs nothing).
		if strings.HasPrefix(it.Signature, "PHP.Planted.") {
			if appleDouble(content) || inertPHP(content) {
				rep.Clean = append(rep.Clean, it.RecheckItem)
				continue
			}
			rep.Still++
			continue
		}
		if zipped {
			if scanZip(it.qpath, int64(len(content))) != nil {
				rep.Still++
				continue
			}
			rep.Clean = append(rep.Clean, it.RecheckItem)
			continue
		}
		if d := s.checkContent(it.Path, ext, content); d != nil {
			rep.Still++
			continue
		}
		rep.Clean = append(rep.Clean, it.RecheckItem)
	}
	return rep, nil
}

// checkContent is the content part of checkFile for a script whose bytes
// are at hand (a quarantined copy) and whose original path is known.
func (s *Scanner) checkContent(path, ext string, content []byte) *Detection {
	d, _ := s.contentVerdict(path, ext, content)
	if d != nil {
		d = applyOverride(d)
	}
	return d
}

// Malicious reports whether the file at path is malware (category virus):
// the cron monitor asks it for the file a cron job runs.
func (s *Scanner) Malicious(path string) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 8<<20 {
		return false
	}
	b, _, err := ReadFileLimit(path, 8<<20)
	if err != nil {
		return false
	}
	d := s.checkContent(path, extOf(path), b)
	return d != nil && d.Category == CatVirus
}
