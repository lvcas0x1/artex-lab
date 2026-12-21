package main

import (
	"encoding/json"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

type CatalogRule struct {
	ID  string `json:"id"`
	Msg string `json:"msg"`
	Sev string `json:"sev"`
}

type CatalogRuleset struct {
	Prefix    string        `json:"prefix"`
	File      string        `json:"file"`
	Direction string        `json:"direction"`
	RuleCount int           `json:"rule_count"`
	Rules     []CatalogRule `json:"rules"`
}

type Catalog struct {
	CRSVersion     string           `json:"crs_version"`
	NginxVersion   string           `json:"nginx_version"`
	ModsecVersion  string           `json:"modsec_version"`
	GeoIPSupported bool             `json:"geoip_supported"`
	Rulesets       []CatalogRuleset `json:"rulesets"`
}

// RulesetMeta: display name (English; the UI translates by category key) and category key.
var rulesetMeta = map[string][2]string{
	"911": {"Method Enforcement", "Method"},
	"913": {"Scanner Detection", "Scanner"},
	"920": {"Protocol Enforcement", "Protocol"},
	"921": {"Protocol Attack", "Protocol"},
	"922": {"Multipart Attack", "Multipart"},
	"930": {"Local File Inclusion (LFI)", "LFI"},
	"931": {"Remote File Inclusion (RFI)", "RFI"},
	"932": {"Remote Code Execution (RCE)", "RCE"},
	"933": {"PHP Injection", "PHP"},
	"934": {"Generic Attack", "Generic"},
	"941": {"Cross Site Scripting (XSS)", "XSS"},
	"942": {"SQL Injection (SQLi)", "SQLi"},
	"943": {"Session Fixation", "Session"},
	"944": {"Java Attack", "Java"},
	"950": {"Data Leakages", "Leakage"},
	"951": {"SQL Data Leakages", "Leakage"},
	"952": {"Java Data Leakages", "Leakage"},
	"953": {"PHP Data Leakages", "Leakage"},
	"954": {"IIS Data Leakages", "Leakage"},
	"955": {"Web Shells", "WebShell"},
	"956": {"Ruby Data Leakages", "Leakage"},
}

var (
	catalogMu sync.RWMutex
	catalog   Catalog
	ruleSev   = map[string]string{} // rule id -> severity name
	ruleMsg   = map[string]string{}
	catLoaded time.Time
)

func loadCatalog() {
	b, err := os.ReadFile(cfg.ConfigDir + "/rulesets-catalog.json")
	var c Catalog
	if err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if len(c.Rulesets) == 0 {
		// WAF not up yet: fall back to the static list so the UI still works.
		keys := make([]string, 0, len(rulesetMeta))
		for k := range rulesetMeta {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			dir := "inbound"
			if k >= "950" {
				dir = "outbound"
			}
			c.Rulesets = append(c.Rulesets, CatalogRuleset{Prefix: k, Direction: dir})
		}
	}
	sev := map[string]string{}
	msg := map[string]string{}
	for _, rs := range c.Rulesets {
		for _, r := range rs.Rules {
			sev[r.ID] = r.Sev
			msg[r.ID] = r.Msg
		}
	}
	catalogMu.Lock()
	catalog = c
	ruleSev = sev
	ruleMsg = msg
	if err == nil && len(sev) > 0 {
		catLoaded = time.Now()
	}
	catalogMu.Unlock()
}

// getCatalog reloads the catalog file lazily (the WAF regenerates it on start).
func getCatalog() Catalog {
	catalogMu.RLock()
	loaded := catLoaded
	catalogMu.RUnlock()
	if loaded.IsZero() || time.Since(loaded) > 60*time.Second {
		loadCatalog()
	}
	catalogMu.RLock()
	defer catalogMu.RUnlock()
	return catalog
}

func rulesetPrefixes() []string {
	c := getCatalog()
	out := []string{}
	for _, rs := range c.Rulesets {
		if _, ok := rulesetMeta[rs.Prefix]; ok {
			out = append(out, rs.Prefix)
		}
	}
	return out
}

// categoryForRule maps a rule id to a category key used throughout the UI.
func categoryForRule(id string) string {
	switch {
	case id == "199910":
		return "IPBlock"
	case id == "199920":
		return "GeoIP"
	case strings.HasPrefix(id, "1999"):
		return "Policy"
	case len(id) == 6 && id >= "100000" && id < "199000":
		return "Custom"
	}
	if len(id) >= 3 {
		if m, ok := rulesetMeta[id[:3]]; ok {
			return m[1]
		}
	}
	return "Other"
}

func rulePrefix(id string) string {
	if len(id) == 6 && id >= "100000" && id < "199000" {
		return "custom"
	}
	if len(id) >= 3 {
		if _, ok := rulesetMeta[id[:3]]; ok {
			return id[:3]
		}
	}
	return ""
}

// anomalyPoints returns the CRS anomaly score contribution for a severity.
// Accepts both names (CRITICAL) and ModSecurity numeric levels ("2").
func anomalyPoints(sev string) int {
	switch strings.ToUpper(strings.TrimSpace(sev)) {
	case "0", "1", "2", "EMERGENCY", "ALERT", "CRITICAL":
		return 5
	case "3", "ERROR":
		return 4
	case "4", "WARNING":
		return 3
	case "5", "NOTICE":
		return 2
	}
	return 0
}

func severityName(sev string) string {
	switch strings.TrimSpace(sev) {
	case "0":
		return "EMERGENCY"
	case "1":
		return "ALERT"
	case "2":
		return "CRITICAL"
	case "3":
		return "ERROR"
	case "4":
		return "WARNING"
	case "5":
		return "NOTICE"
	case "6":
		return "INFO"
	case "7":
		return "DEBUG"
	}
	return strings.ToUpper(sev)
}
