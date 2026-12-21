package main

import (
	"context"
	"os"
	"time"
)

// Settings are dashboard-side preferences (not WAF config).
type Settings struct {
	RetentionDays int    `json:"retention_days"`
	MaxRows       int    `json:"max_rows"`
	WAL           bool   `json:"wal"`
	RefreshSec    int    `json:"refresh_sec"`
	Timezone      string `json:"timezone"`
	HighlightNew  bool   `json:"highlight_new"`
	SoundOnBlock  bool   `json:"sound_on_block"`
}

func defaultSettings() Settings {
	return Settings{RetentionDays: 30, MaxRows: 1000000, WAL: true, RefreshSec: 1, Timezone: "Asia/Tokyo", HighlightNew: true}
}

func loadSettings() Settings {
	s := defaultSettings()
	kvGetJSON("settings", &s)
	s.RetentionDays = clampInt(s.RetentionDays, 1, 365)
	s.MaxRows = clampInt(s.MaxRows, 10000, 50000000)
	if s.RefreshSec != 1 && s.RefreshSec != 5 && s.RefreshSec != 10 {
		s.RefreshSec = 1
	}
	if _, err := time.LoadLocation(s.Timezone); err != nil || s.Timezone == "" {
		s.Timezone = "Asia/Tokyo"
	}
	return s
}

func settingsLocation() *time.Location {
	loc, err := time.LoadLocation(loadSettings().Timezone)
	if err != nil {
		return time.UTC
	}
	return loc
}

// runMaintenance purges old rows daily at 03:00 (settings timezone) and
// enforces the max-row cap every 10 minutes.
func runMaintenance(ctx context.Context) {
	t := time.NewTicker(10 * time.Minute)
	defer t.Stop()
	lastPurgeDay := ""
	purge(false)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now().In(settingsLocation())
			day := now.Format("2006-01-02")
			full := now.Hour() == 3 && day != lastPurgeDay
			if full {
				lastPurgeDay = day
			}
			purge(full)
		}
	}
}

func purge(byAge bool) {
	s := loadSettings()
	if byAge {
		cut := time.Now().Add(-time.Duration(s.RetentionDays) * 24 * time.Hour).UnixMilli()
		_, _ = db.Exec(`DELETE FROM requests WHERE ts < ?`, cut)
		_, _ = db.Exec(`DELETE FROM event_rules WHERE ts < ?`, cut)
		_, _ = db.Exec(`DELETE FROM events WHERE ts < ?`, cut)
		_, _ = db.Exec(`DELETE FROM rl_hits WHERE ts < ?`, cut)
		_, _ = db.Exec(`DELETE FROM replays WHERE ts < ?`, cut)
		cutReports := time.Now().Add(-30 * 24 * time.Hour).UnixMilli()
		rows, err := db.Query(`SELECT path FROM reports WHERE created_at < ?`, cutReports)
		if err == nil {
			var paths []string
			for rows.Next() {
				var p string
				if rows.Scan(&p) == nil {
					paths = append(paths, p)
				}
			}
			rows.Close()
			for _, p := range paths {
				_ = os.Remove(p)
			}
			_, _ = db.Exec(`DELETE FROM reports WHERE created_at < ?`, cutReports)
		}
	}
	for _, tbl := range []string{"requests", "events"} {
		var n int
		_ = db.QueryRow(`SELECT COUNT(*) FROM ` + tbl).Scan(&n)
		if n > s.MaxRows {
			_, _ = db.Exec(`DELETE FROM `+tbl+` WHERE id IN (SELECT id FROM `+tbl+` ORDER BY id LIMIT ?)`, n-s.MaxRows)
		}
	}
	_, _ = db.Exec(`DELETE FROM event_rules WHERE event_id NOT IN (SELECT id FROM events)`)
}

func dbSizeBytes() int64 {
	var total int64
	for _, suf := range []string{"", "-wal", "-shm"} {
		if st, err := os.Stat(cfg.DataDir + "/waf.db" + suf); err == nil {
			total += st.Size()
		}
	}
	return total
}
