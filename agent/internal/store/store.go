// Package store is the agent's local SQLite database. Detailed security data
// (scans, findings, firewall rules and events) stays on the server; the portal
// fetches it on demand.
package store

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/xmarthost/xmartguard/agent/internal/layout"
)

// Install layout (mirrors /etc/<product> + /opt/<product>):
//
//	/etc/xpguard            agent.json, identity.key, settings.json
//	/opt/xpguard/bin        the agent binary
//	/opt/xpguard/data       local database, signatures, IPDB list, quarantine
//	/opt/xpguard/logs       agent and install logs
//
// DefaultStateDir can be overridden with XG_STATE_DIR (tests).
const (
	HomeDir         = layout.HomeDir
	DefaultStateDir = HomeDir + "/data"
	// LegacyStateDir is where agents before 0.3.0 kept their data.
	LegacyStateDir = "/var/lib/xmartguard"
)

// StateDir returns the agent state directory.
func StateDir() string {
	if d := os.Getenv("XG_STATE_DIR"); d != "" {
		return d
	}
	if stateOverride != "" {
		return stateOverride
	}
	// A server not yet moved from /opt/xmartguard keeps using it.
	return layout.Pick(DefaultStateDir, layout.OldHomeDir+"/data", "agent.db")
}

// stateOverride keeps a legacy install on /var/lib/xmartguard when its data
// cannot be moved (e.g. /opt is a different filesystem).
var stateOverride string

const schema = `
CREATE TABLE IF NOT EXISTS scans (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT NOT NULL,           -- full | quick | path | daily | weekly
  target      TEXT NOT NULL,
  status      TEXT NOT NULL,           -- queued | running | completed | failed | stopped
  files       INTEGER NOT NULL DEFAULT 0,
  infected    INTEGER NOT NULL DEFAULT 0,
  initiator   TEXT NOT NULL DEFAULT '',
  started_at  INTEGER NOT NULL,
  finished_at INTEGER NOT NULL DEFAULT 0,
  error       TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS findings (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id     INTEGER NOT NULL DEFAULT 0,
  source      TEXT NOT NULL,           -- manual | scheduled | realtime
  path        TEXT NOT NULL,
  owner       TEXT NOT NULL DEFAULT '',
  category    TEXT NOT NULL,           -- virus | suspicious | binary
  signature   TEXT NOT NULL,
  sha256      TEXT NOT NULL DEFAULT '',
  size        INTEGER NOT NULL DEFAULT 0,
  status      TEXT NOT NULL,           -- detected | quarantined | disabled | restored | deleted | ignored
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  qpath       TEXT NOT NULL DEFAULT '',
  orig_mode   INTEGER NOT NULL DEFAULT 0,
  orig_uid    INTEGER NOT NULL DEFAULT -1,
  orig_gid    INTEGER NOT NULL DEFAULT -1
);
CREATE INDEX IF NOT EXISTS findings_created ON findings(created_at);
CREATE INDEX IF NOT EXISTS findings_updated ON findings(updated_at);
CREATE INDEX IF NOT EXISTS findings_path ON findings(path);
CREATE TABLE IF NOT EXISTS cms_vulns (
  key        TEXT PRIMARY KEY,
  body       TEXT NOT NULL,
  fetched_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS monitor_events (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  at      INTEGER NOT NULL,
  kind    TEXT NOT NULL,               -- process | cron | rootkit
  user    TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  reason  TEXT NOT NULL DEFAULT '',
  action  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS monitor_events_at ON monitor_events(at);
CREATE TABLE IF NOT EXISTS ai_verdicts (
  sha256     TEXT PRIMARY KEY,
  verdict    TEXT NOT NULL,             -- malicious | suspicious | clean | error
  confidence INTEGER NOT NULL DEFAULT 0,
  reason     TEXT NOT NULL DEFAULT '',
  model      TEXT NOT NULL DEFAULT '',
  at         INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS fw_rules (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  kind        TEXT NOT NULL,           -- allow | deny | tempban | tempallow | ignore
  cidr        TEXT NOT NULL,
  comment     TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL DEFAULT 0,
  UNIQUE(kind, cidr)
);
CREATE TABLE IF NOT EXISTS fw_events (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  ip          TEXT NOT NULL,
  reason      TEXT NOT NULL,
  source      TEXT NOT NULL,           -- bruteforce | dos | manual
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL DEFAULT 0,
  status      TEXT NOT NULL            -- blocked | unblocked | expired
);
CREATE INDEX IF NOT EXISTS fw_events_created ON fw_events(created_at);
CREATE INDEX IF NOT EXISTS fw_events_ip ON fw_events(ip);
CREATE TABLE IF NOT EXISTS ipdb_hits (
  entry       TEXT PRIMARY KEY,        -- IPDB list entry (IP or CIDR) that matched
  country     TEXT NOT NULL DEFAULT '',
  hits        INTEGER NOT NULL DEFAULT 0,
  pending     INTEGER NOT NULL DEFAULT 0, -- not yet sent to the portal
  first_seen  INTEGER NOT NULL,
  last_seen   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ipdb_hits_last ON ipdb_hits(last_seen);
CREATE TABLE IF NOT EXISTS ipdb_solved (   -- IPDB-listed visitors who solved the CAPTCHA, not yet sent to the portal
  ip  TEXT PRIMARY KEY,
  at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS ipdb_country (
  day      TEXT NOT NULL,
  country  TEXT NOT NULL,
  hits     INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, country)
);
CREATE TABLE IF NOT EXISTS conn_log (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  at        INTEGER NOT NULL,
  kind      TEXT NOT NULL,           -- ipdb | deny | tempban | country
  src       TEXT NOT NULL,
  src_port  INTEGER NOT NULL DEFAULT 0,
  dst       TEXT NOT NULL DEFAULT '',
  dst_port  INTEGER NOT NULL DEFAULT 0,
  proto     TEXT NOT NULL DEFAULT '',
  country   TEXT NOT NULL DEFAULT '',
  entry     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS conn_log_kind ON conn_log(kind, id);
CREATE TABLE IF NOT EXISTS drop_stats (
  minute   INTEGER NOT NULL,
  kind     TEXT NOT NULL,
  packets  INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (minute, kind)
);
CREATE TABLE IF NOT EXISTS waf_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  ip         TEXT NOT NULL,
  method     TEXT NOT NULL DEFAULT '',
  host       TEXT NOT NULL DEFAULT '',
  uri        TEXT NOT NULL DEFAULT '',
  rule_id    INTEGER NOT NULL DEFAULT 0,
  msg        TEXT NOT NULL DEFAULT '',
  category   TEXT NOT NULL DEFAULT '',   -- waf | bot | login
  action     TEXT NOT NULL DEFAULT '',
  user       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS waf_events_at ON waf_events(at);
CREATE INDEX IF NOT EXISTS waf_events_cat ON waf_events(category, id);
CREATE TABLE IF NOT EXISTS cms_latest (
  kind        TEXT NOT NULL,
  slug        TEXT NOT NULL,
  version     TEXT NOT NULL DEFAULT '',
  checked_at  INTEGER NOT NULL,
  PRIMARY KEY (kind, slug)
);
CREATE TABLE IF NOT EXISTS cms_sites (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  type              TEXT NOT NULL,
  path              TEXT NOT NULL UNIQUE,
  user              TEXT NOT NULL DEFAULT '',
  domain            TEXT NOT NULL DEFAULT '',
  version           TEXT NOT NULL DEFAULT '',
  latest            TEXT NOT NULL DEFAULT '',
  plugins           TEXT NOT NULL DEFAULT '[]',
  themes            TEXT NOT NULL DEFAULT '[]',
  mu_plugins        TEXT NOT NULL DEFAULT '[]',
  outdated_plugins  INTEGER NOT NULL DEFAULT 0,
  outdated_themes   INTEGER NOT NULL DEFAULT 0,
  core              TEXT NOT NULL DEFAULT '{}',
  core_issues       INTEGER NOT NULL DEFAULT 0,
  db_issues         INTEGER NOT NULL DEFAULT 0,
  risk              TEXT NOT NULL DEFAULT 'ok',
  scanned_at        INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS db_findings (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          INTEGER NOT NULL,
  site_path   TEXT NOT NULL,
  user        TEXT NOT NULL DEFAULT '',
  db_name     TEXT NOT NULL,
  tbl         TEXT NOT NULL,
  row_ref     TEXT NOT NULL,
  signature   TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'detected',
  UNIQUE(site_path, tbl, row_ref, signature)
);
-- Values the DB cleaner replaced, so a cleaned row can be put back.
CREATE TABLE IF NOT EXISTS db_clean_backup (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id  INTEGER NOT NULL,
  at          INTEGER NOT NULL,
  site_path   TEXT NOT NULL,
  db_name     TEXT NOT NULL,
  tbl         TEXT NOT NULL,
  key_col     TEXT NOT NULL,
  key_val     TEXT NOT NULL,
  col         TEXT NOT NULL,
  old_value   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS db_clean_backup_finding ON db_clean_backup(finding_id);
-- A WordPress site's administrators when xPGuard first read them: later
-- ones are new (admin watch, cms/admins.go).
CREATE TABLE IF NOT EXISTS cms_admins (
  site_path   TEXT NOT NULL,
  user_id     INTEGER NOT NULL,
  PRIMARY KEY(site_path, user_id)
);
-- A WordPress site's plugin folders when xPGuard first listed them (plugin
-- watch, cms/pluginwatch.go).
CREATE TABLE IF NOT EXISTS cms_plugin_base (
  site_path   TEXT NOT NULL,
  slug        TEXT NOT NULL,
  PRIMARY KEY(site_path, slug)
);
CREATE TABLE IF NOT EXISTS osm_events (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  at        INTEGER NOT NULL,
  msg_id    TEXT NOT NULL DEFAULT '',
  sender    TEXT NOT NULL,
  source    TEXT NOT NULL DEFAULT '',
  remarks   TEXT NOT NULL DEFAULT '',
  interval  TEXT NOT NULL DEFAULT '',
  count     INTEGER NOT NULL DEFAULT 0,
  action    TEXT NOT NULL DEFAULT '',
  user      TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS domain_reputation (
  domain      TEXT PRIMARY KEY,
  user        TEXT NOT NULL DEFAULT '',
  status      TEXT NOT NULL,           -- clean | listed | error
  reasons     TEXT NOT NULL DEFAULT '',
  checked_at  INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS suspensions (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  user       TEXT NOT NULL,
  reason     TEXT NOT NULL,
  status     TEXT NOT NULL,           -- suspended | lifted | failed
  lifted_at  INTEGER NOT NULL DEFAULT 0
);
-- What the fast response did on each site for each advisory, until the
-- portal has it (Master » Plugin Vulnerabilities report).
CREATE TABLE IF NOT EXISTS cms_rapid_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  at          INTEGER NOT NULL,
  advisory    TEXT NOT NULL,
  title       TEXT NOT NULL DEFAULT '',
  cvss        REAL NOT NULL DEFAULT 0,
  path        TEXT NOT NULL,
  domain      TEXT NOT NULL DEFAULT '',
  user        TEXT NOT NULL DEFAULT '',
  kind        TEXT NOT NULL,
  slug        TEXT NOT NULL,
  version     TEXT NOT NULL,
  action      TEXT NOT NULL,
  to_version  TEXT NOT NULL DEFAULT '',
  detail      TEXT NOT NULL DEFAULT '',
  reported    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS cms_rapid_log_reported ON cms_rapid_log(reported, id);
CREATE TABLE IF NOT EXISTS kv (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS settings_history (   -- the settings before each change, for rollback
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  at       INTEGER NOT NULL,
  summary  TEXT NOT NULL,
  before   TEXT NOT NULL
);
`

// Open opens (and migrates) the database at <state>/agent.db.
func Open() (*sql.DB, error) {
	dir := StateDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	moved := false
	if dir == DefaultStateDir {
		var ok bool
		if moved, ok = migrateLegacy(dir); !ok {
			stateOverride, dir = LegacyStateDir, LegacyStateDir
		}
	}
	db, err := OpenPath(filepath.Join(dir, "agent.db"))
	if err == nil && dir == DefaultStateDir {
		// Records of files quarantined before /opt/xmartguard was renamed.
		_, _ = db.Exec(`UPDATE findings SET qpath = ? || substr(qpath, ?) WHERE qpath LIKE ?`,
			HomeDir, len(layout.OldHomeDir)+1, layout.OldHomeDir+"/%")
	}
	if err == nil && moved {
		// Quarantined files keep their records: point them at the new location.
		_, _ = db.Exec(`UPDATE findings SET qpath = ? || substr(qpath, ?) WHERE qpath LIKE ?`,
			dir, len(LegacyStateDir)+1, LegacyStateDir+"/%")
	}
	return db, err
}

// migrateLegacy moves data from the pre-0.3.0 location (/var/lib/xmartguard)
// into the data directory once. The install manifest stays where it is so
// the uninstaller that shipped with that install still works.
func migrateLegacy(dir string) (moved, ok bool) {
	if _, err := os.Stat(filepath.Join(dir, "agent.db")); err == nil {
		return false, true
	}
	if _, err := os.Stat(filepath.Join(LegacyStateDir, "agent.db")); err != nil {
		return false, true
	}
	for _, name := range []string{"agent.db", "agent.db-wal", "agent.db-shm", "quarantine", "sigs", "geo"} {
		src := filepath.Join(LegacyStateDir, name)
		if _, err := os.Lstat(src); err != nil {
			continue
		}
		if err := os.Rename(src, filepath.Join(dir, name)); err != nil && name == "agent.db" {
			return false, false
		}
	}
	return true, true
}

// OpenPath opens a database file directly.
func OpenPath(path string) (*sql.DB, error) {
	// synchronous NORMAL: with WAL a crash of the agent loses nothing, and
	// a power cut only the last moments; FULL (the default) waited for the
	// disk on every write of the WAF and connection logs.
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite: serialize writers
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: migrate: %w", err)
	}
	// Columns added after a table was first released ("duplicate column"
	// errors mean the column already exists).
	for _, stmt := range columnMigrations {
		addColumn(db, stmt)
	}
	_ = os.Chmod(path, 0o600)
	return db, nil
}

var columnMigrations = []string{
	// AI verdicts: injected code that can be trimmed, and where the verdict came from.
	`ALTER TABLE ai_verdicts ADD COLUMN injected INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE ai_verdicts ADD COLUMN cut TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE ai_verdicts ADD COLUMN source TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE ai_verdicts ADD COLUMN size INTEGER NOT NULL DEFAULT 0`,
	// Scan progress: files to check (counted while the scan runs) and path now.
	`ALTER TABLE scans ADD COLUMN total INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scans ADD COLUMN current TEXT NOT NULL DEFAULT ''`,
	// A quarantined file written again: counted on its finding.
	`ALTER TABLE findings ADD COLUMN repeats INTEGER NOT NULL DEFAULT 0`,
	// How a file was cleaned ("replaced with the official WordPress 6.6.2 file").
	`ALTER TABLE findings ADD COLUMN note TEXT NOT NULL DEFAULT ''`,
	// Scan progress in accounts (or folders), not counted files.
	`ALTER TABLE scans ADD COLUMN units INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scans ADD COLUMN units_done INTEGER NOT NULL DEFAULT 0`,
	`ALTER TABLE scans ADD COLUMN unit TEXT NOT NULL DEFAULT ''`,
	// WAF hits: what the rule matched ("justification"), HTTP version.
	`ALTER TABLE waf_events ADD COLUMN detail TEXT NOT NULL DEFAULT ''`,
	// DB scanner: which column matched, the kind of injection, the matching
	// text and when the row was first seen infected.
	`ALTER TABLE db_findings ADD COLUMN column_name TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE db_findings ADD COLUMN category TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE db_findings ADD COLUMN snippet TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE db_findings ADD COLUMN first_seen INTEGER NOT NULL DEFAULT 0`,
	// How a database finding was handled ("cleaned by xPGuard …").
	`ALTER TABLE db_findings ADD COLUMN note TEXT NOT NULL DEFAULT ''`,
	// Whitelist advanced options: protocol, ports and direction.
	`ALTER TABLE fw_rules ADD COLUMN proto TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE fw_rules ADD COLUMN ports TEXT NOT NULL DEFAULT ''`,
	`ALTER TABLE fw_rules ADD COLUMN dir TEXT NOT NULL DEFAULT ''`,
	// Live monitor: IPDB web visitors sent to the CAPTCHA instead of dropped.
	`ALTER TABLE conn_log ADD COLUMN action TEXT NOT NULL DEFAULT ''`,
}

// addColumn runs one ALTER TABLE ... ADD COLUMN. "duplicate column" means
// it is there already; anything else (the database busy while another
// process of an updating agent still writes) is retried, so a column the
// code reads is never missing.
func addColumn(db *sql.DB, stmt string) {
	for i := 0; i < 10; i++ {
		_, err := db.Exec(stmt)
		if err == nil || strings.Contains(err.Error(), "duplicate column") || strings.Contains(err.Error(), "no such table") {
			return
		}
		time.Sleep(time.Duration(i+1) * 500 * time.Millisecond)
	}
}

// Now is the clock used for timestamps (overridable in tests).
var Now = func() int64 { return time.Now().Unix() }

// GetKV reads a key; missing keys return "".
func GetKV(db *sql.DB, key string) string {
	var v string
	_ = db.QueryRow(`SELECT value FROM kv WHERE key = ?`, key).Scan(&v)
	return v
}

// SetKV upserts a key.
func SetKV(db *sql.DB, key, value string) error {
	_, err := db.Exec(`INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}
