package main

import (
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"

	_ "modernc.org/sqlite"
)

var db *sql.DB

const schema = `
CREATE TABLE IF NOT EXISTS requests(
  id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, ip TEXT, method TEXT, path TEXT,
  status INTEGER, bytes INTEGER, ua TEXT);
CREATE INDEX IF NOT EXISTS idx_req_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS idx_req_ip ON requests(ip, ts);

CREATE TABLE IF NOT EXISTS events(
  id INTEGER PRIMARY KEY, uid TEXT UNIQUE, ts INTEGER NOT NULL, ip TEXT, country TEXT,
  method TEXT, uri TEXT, host TEXT, http_version TEXT, ua TEXT, status INTEGER,
  action TEXT, score_in INTEGER, score_out INTEGER, category TEXT, rule_id TEXT,
  rules TEXT, req_headers TEXT, req_body TEXT, replay INTEGER DEFAULT 0);
CREATE INDEX IF NOT EXISTS idx_ev_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_ev_ip ON events(ip, ts);

CREATE TABLE IF NOT EXISTS event_rules(event_id INTEGER, ts INTEGER, rule_id TEXT, prefix TEXT);
CREATE INDEX IF NOT EXISTS idx_er_prefix ON event_rules(prefix, ts);
CREATE INDEX IF NOT EXISTS idx_er_event ON event_rules(event_id);

CREATE TABLE IF NOT EXISTS rl_hits(
  id INTEGER PRIMARY KEY, ts INTEGER, ip TEXT, rule TEXT, status TEXT, method TEXT, uri TEXT);
CREATE INDEX IF NOT EXISTS idx_rl_ts ON rl_hits(ts);

CREATE TABLE IF NOT EXISTS ip_list(
  id INTEGER PRIMARY KEY, kind TEXT, cidr TEXT, country TEXT, reason TEXT, source TEXT,
  expires_at INTEGER, created_at INTEGER, UNIQUE(kind, cidr));

CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY, v TEXT);

CREATE TABLE IF NOT EXISTS config_history(
  id INTEGER PRIMARY KEY, ts INTEGER, label TEXT, ok INTEGER, error TEXT, snapshot TEXT, revision INTEGER);

CREATE TABLE IF NOT EXISTS replays(
  id INTEGER PRIMARY KEY, ts INTEGER, batch TEXT, event_id INTEGER, method TEXT, uri TEXT, body TEXT,
  before_action TEXT, before_status INTEGER, after_action TEXT, after_status INTEGER,
  verdict TEXT, latency_ms REAL, policy TEXT, error TEXT);

CREATE TABLE IF NOT EXISTS challenges(
  id INTEGER PRIMARY KEY, key TEXT UNIQUE, name TEXT, category TEXT, difficulty INTEGER,
  description TEXT, hint TEXT, tags TEXT, disabled TEXT, solved INTEGER, solved_at INTEGER, updated_at INTEGER);

CREATE TABLE IF NOT EXISTS reports(
  id INTEGER PRIMARY KEY, created_at INTEGER, kind TEXT, period_from INTEGER, period_to INTEGER,
  format TEXT, size INTEGER, path TEXT, sections TEXT);

CREATE TABLE IF NOT EXISTS schedules(
  id INTEGER PRIMARY KEY, freq TEXT, hour INTEGER, format TEXT, enabled INTEGER, last_run INTEGER);
`

func openDB(path string) error {
	var err error
	db, err = sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(8000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(0)")
	if err != nil {
		return err
	}
	db.SetMaxOpenConns(4)
	if _, err = db.Exec(schema); err != nil {
		return err
	}
	s := loadSettings()
	setJournalMode(s.WAL)
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM schedules`).Scan(&n)
	if n == 0 {
		_, _ = db.Exec(`INSERT INTO schedules(freq,hour,format,enabled,last_run) VALUES
		 ('daily',9,'html',1,0),('weekly',9,'csv',1,0),('monthly',9,'html',0,0)`)
	}
	return nil
}

func setJournalMode(wal bool) {
	mode := "DELETE"
	if wal {
		mode = "WAL"
	}
	_, _ = db.Exec("PRAGMA journal_mode=" + mode)
}

func kvGet(k string) (string, bool) {
	var v string
	if err := db.QueryRow(`SELECT v FROM kv WHERE k=?`, k).Scan(&v); err != nil {
		return "", false
	}
	return v, true
}

func kvSet(k, v string) {
	_, _ = db.Exec(`INSERT INTO kv(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v`, k, v)
}

func kvGetJSON(k string, out any) bool {
	v, ok := kvGet(k)
	if !ok {
		return false
	}
	return json.Unmarshal([]byte(v), out) == nil
}

func kvSetJSON(k string, v any) {
	b, _ := json.Marshal(v)
	kvSet(k, string(b))
}

// ---- small helpers -----------------------------------------------------

func atoiDef(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return def
	}
	return n
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	// avoid cutting a UTF-8 sequence in half
	for n > 0 && n < len(s) && (s[n]&0xC0) == 0x80 {
		n--
	}
	return s[:n]
}
