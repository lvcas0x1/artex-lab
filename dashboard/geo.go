package main

import (
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

// GeoIP uses the free DB-IP "IP to Country Lite" database (CC BY 4.0,
// https://db-ip.com/db/download/ip-to-country-lite), which is MMDB-compatible
// with MaxMind GeoLite2-Country and can be read by ModSecurity's @geoLookup.

var (
	geoMu    sync.RWMutex
	geoDB    *maxminddb.Reader
	geoCache = map[string]string{}
	geoInfo  = map[string]any{}
)

func geoPath() string { return cfg.ConfigDir + "/geoip/country.mmdb" }

func loadGeoDB() {
	geoMu.Lock()
	defer geoMu.Unlock()
	if geoDB != nil {
		_ = geoDB.Close()
		geoDB = nil
	}
	geoCache = map[string]string{}
	r, err := maxminddb.Open(geoPath())
	if err != nil {
		geoInfo = map[string]any{"loaded": false}
		return
	}
	geoDB = r
	built := time.Unix(int64(r.Metadata.BuildEpoch), 0).UTC().Format("2006-01-02")
	geoInfo = map[string]any{"loaded": true, "type": r.Metadata.DatabaseType, "built": built, "source": "DB-IP Lite"}
}

func geoStatus() map[string]any {
	geoMu.RLock()
	defer geoMu.RUnlock()
	out := map[string]any{}
	for k, v := range geoInfo {
		out[k] = v
	}
	return out
}

// countryOf returns an ISO country code, "--" for private/unknown addresses.
func countryOf(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "--"
	}
	if addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsUnspecified() {
		return "--"
	}
	geoMu.RLock()
	if c, ok := geoCache[ip]; ok {
		geoMu.RUnlock()
		return c
	}
	r := geoDB
	geoMu.RUnlock()
	if r == nil {
		return "--"
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
	}
	cc := "--"
	if err := r.Lookup(addr).Decode(&rec); err == nil && rec.Country.ISOCode != "" {
		cc = rec.Country.ISOCode
	}
	geoMu.Lock()
	if len(geoCache) > 200000 {
		geoCache = map[string]string{}
	}
	geoCache[ip] = cc
	geoMu.Unlock()
	return cc
}

// updateGeoDB downloads the current month's DB-IP country lite database.
func updateGeoDB() error {
	now := time.Now().UTC()
	var lastErr error
	for i := 0; i < 2; i++ {
		month := now.AddDate(0, -i, 0).Format("2006-01")
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz", month)
		if err := downloadGz(url, geoPath()); err != nil {
			lastErr = err
			continue
		}
		loadGeoDB()
		_, _ = db.Exec(`UPDATE events SET country='--' WHERE country IS NULL`)
		return nil
	}
	return lastErr
}

func downloadGz(url, dst string) error {
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()
	if err := os.MkdirAll(cfg.ConfigDir+"/geoip", 0o777); err != nil {
		return err
	}
	tmp := dst + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, io.LimitReader(gz, 512<<20)); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	f.Close()
	if r, err := maxminddb.Open(tmp); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("downloaded file is not a valid MMDB: %w", err)
	} else {
		r.Close()
	}
	_ = os.Chmod(tmp, 0o644)
	return os.Rename(tmp, dst)
}
