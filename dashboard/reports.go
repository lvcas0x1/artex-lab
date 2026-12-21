package main

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"sort"
	"strings"
	"time"
)

// ---- report data -----------------------------------------------------------

type ReportData struct {
	From       int64            `json:"from"`
	To         int64            `json:"to"`
	Generated  int64            `json:"generated_at"`
	Summary    map[string]int   `json:"summary,omitempty"`
	Categories []kvCount        `json:"categories,omitempty"`
	TopIPs     []kvCount        `json:"top_ips,omitempty"`
	Countries  []kvCount        `json:"countries,omitempty"`
	Rules      []map[string]any `json:"rules,omitempty"`
	Juice      map[string]any   `json:"juice_shop,omitempty"`
	History    []map[string]any `json:"policy_history,omitempty"`
}

func buildReport(from, to int64, sections map[string]bool) ReportData {
	d := ReportData{From: from, To: to, Generated: time.Now().UnixMilli()}
	if sections["summary"] {
		var req, det, blk, ips int
		_ = db.QueryRow(`SELECT COUNT(*) FROM requests WHERE ts>=? AND ts<?`, from, to).Scan(&req)
		_ = db.QueryRow(`SELECT COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? AND action!='BLOCK'`, from, to).Scan(&det)
		_ = db.QueryRow(`SELECT COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? AND action='BLOCK'`, from, to).Scan(&blk)
		_ = db.QueryRow(`SELECT COUNT(DISTINCT ip) FROM events WHERE replay=0 AND ts>=? AND ts<?`, from, to).Scan(&ips)
		d.Summary = map[string]int{"requests": req, "detected": det, "blocked": blk, "attacker_ips": ips}
	}
	if sections["categories"] {
		d.Categories = groupCount(`SELECT category, COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY category ORDER BY 2 DESC`, from, to)
	}
	if sections["top"] {
		d.TopIPs = groupCount(`SELECT ip, COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY ip ORDER BY 2 DESC LIMIT 20`, from, to)
		d.Countries = groupCount(`SELECT COALESCE(country,'--'), COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY 1 ORDER BY 2 DESC LIMIT 20`, from, to)
	}
	if sections["rules"] {
		rows := groupCount(`SELECT rule_id, COUNT(*) FROM event_rules WHERE ts>=? AND ts<? GROUP BY rule_id ORDER BY 2 DESC LIMIT 30`, from, to)
		for _, r := range rows {
			catalogMu.RLock()
			msg := ruleMsg[r.Key]
			catalogMu.RUnlock()
			d.Rules = append(d.Rules, map[string]any{"rule_id": r.Key, "count": r.Count, "category": categoryForRule(r.Key), "msg": msg})
		}
	}
	if sections["juice"] {
		var total, solved int
		_ = db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(solved),0) FROM challenges WHERE disabled=''`).Scan(&total, &solved)
		var inPeriod int
		_ = db.QueryRow(`SELECT COUNT(*) FROM challenges WHERE solved=1 AND solved_at>=? AND solved_at<?`, from, to).Scan(&inPeriod)
		d.Juice = map[string]any{"total": total, "solved": solved, "solved_in_period": inPeriod}
	}
	if sections["history"] {
		rows, err := db.Query(`SELECT ts,label,ok FROM config_history WHERE ts>=? AND ts<? ORDER BY ts DESC LIMIT 200`, from, to)
		if err == nil {
			for rows.Next() {
				var ts int64
				var lbl string
				var ok int
				if rows.Scan(&ts, &lbl, &ok) == nil {
					d.History = append(d.History, map[string]any{"ts": ts, "label": labelText(lbl), "ok": ok == 1})
				}
			}
			rows.Close()
		}
	}
	return d
}

func groupCount(q string, args ...any) []kvCount {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []kvCount{}
	for rows.Next() {
		var k string
		var n int
		if rows.Scan(&k, &n) == nil {
			out = append(out, kvCount{k, n})
		}
	}
	return out
}

// labelText renders a stored history label in English (used by reports).
func labelText(raw string) string {
	var l histLabel
	if json.Unmarshal([]byte(raw), &l) != nil {
		return raw
	}
	parts := []string{l.K}
	keys := make([]string, 0, len(l.P))
	for k := range l.P {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts = append(parts, k+"="+l.P[k])
	}
	return strings.Join(parts, " ")
}

func renderReport(d ReportData, format string) ([]byte, string) {
	switch format {
	case "json":
		b, _ := json.MarshalIndent(d, "", "  ")
		return b, "application/json"
	case "csv":
		var buf bytes.Buffer
		w := csv.NewWriter(&buf)
		loc := settingsLocation()
		_ = w.Write([]string{"WAF Console report", time.UnixMilli(d.From).In(loc).Format("2006-01-02 15:04"), time.UnixMilli(d.To).In(loc).Format("2006-01-02 15:04")})
		if d.Summary != nil {
			_ = w.Write([]string{})
			_ = w.Write([]string{"section", "metric", "value"})
			for _, k := range []string{"requests", "detected", "blocked", "attacker_ips"} {
				_ = w.Write([]string{"summary", k, fmt.Sprint(d.Summary[k])})
			}
		}
		writeKV := func(sec string, rows []kvCount) {
			if rows == nil {
				return
			}
			_ = w.Write([]string{})
			_ = w.Write([]string{"section", "key", "count"})
			for _, r := range rows {
				_ = w.Write([]string{sec, r.Key, fmt.Sprint(r.Count)})
			}
		}
		writeKV("category", d.Categories)
		writeKV("top_ip", d.TopIPs)
		writeKV("country", d.Countries)
		if d.Rules != nil {
			_ = w.Write([]string{})
			_ = w.Write([]string{"section", "rule_id", "count", "category", "message"})
			for _, r := range d.Rules {
				_ = w.Write([]string{"rule", fmt.Sprint(r["rule_id"]), fmt.Sprint(r["count"]), fmt.Sprint(r["category"]), fmt.Sprint(r["msg"])})
			}
		}
		if d.Juice != nil {
			_ = w.Write([]string{})
			_ = w.Write([]string{"juice_shop", "solved", fmt.Sprint(d.Juice["solved"]), "total", fmt.Sprint(d.Juice["total"])})
		}
		for _, h := range d.History {
			_ = w.Write([]string{"policy_history", time.UnixMilli(h["ts"].(int64)).In(loc).Format(time.RFC3339), fmt.Sprint(h["label"]), fmt.Sprint(h["ok"])})
		}
		w.Flush()
		return buf.Bytes(), "text/csv"
	}
	return renderReportHTML(d), "text/html"
}

func renderReportHTML(d ReportData) []byte {
	loc := settingsLocation()
	var b strings.Builder
	esc := html.EscapeString
	b.WriteString(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>WAF Console report</title><style>
body{background:#eff1f5;color:#4c4f69;font-family:"IBM Plex Sans","Segoe UI",sans-serif;margin:32px;}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}
.sub{color:#6c6f85;font-size:13px}.kpis{display:flex;gap:12px;flex-wrap:wrap;margin-top:16px}
.kpi{background:#e6e9ef;border:1px solid #ccd0da;border-radius:10px;padding:12px 16px;min-width:150px}
.kpi b{display:block;font-size:24px;font-family:"IBM Plex Mono",monospace}
table{border-collapse:collapse;width:100%;background:#e6e9ef;border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid #ccd0da;font-size:13px}th{background:#dce0e8;color:#5c5f77}
td.n{text-align:right;font-family:"IBM Plex Mono",monospace}
</style></head><body>`)
	fmt.Fprintf(&b, "<h1>WAF Console report</h1><div class=sub>%s – %s · generated %s</div>",
		time.UnixMilli(d.From).In(loc).Format("2006-01-02 15:04"), time.UnixMilli(d.To).In(loc).Format("2006-01-02 15:04"),
		time.UnixMilli(d.Generated).In(loc).Format("2006-01-02 15:04"))
	if d.Summary != nil {
		b.WriteString(`<div class=kpis>`)
		for _, k := range []string{"requests", "detected", "blocked", "attacker_ips"} {
			fmt.Fprintf(&b, `<div class=kpi>%s<b>%d</b></div>`, esc(k), d.Summary[k])
		}
		b.WriteString(`</div>`)
	}
	table := func(title, col string, rows []kvCount) {
		if rows == nil {
			return
		}
		fmt.Fprintf(&b, "<h2>%s</h2><table><tr><th>%s</th><th>Count</th></tr>", esc(title), esc(col))
		for _, r := range rows {
			fmt.Fprintf(&b, "<tr><td>%s</td><td class=n>%d</td></tr>", esc(r.Key), r.Count)
		}
		b.WriteString("</table>")
	}
	table("Attack categories", "Category", d.Categories)
	table("Top attacker IPs", "IP", d.TopIPs)
	table("Countries", "Country", d.Countries)
	if d.Rules != nil {
		b.WriteString("<h2>Rule hits</h2><table><tr><th>Rule</th><th>Category</th><th>Message</th><th>Count</th></tr>")
		for _, r := range d.Rules {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td class=n>%v</td></tr>", esc(fmt.Sprint(r["rule_id"])), esc(fmt.Sprint(r["category"])), esc(fmt.Sprint(r["msg"])), r["count"])
		}
		b.WriteString("</table>")
	}
	if d.Juice != nil {
		fmt.Fprintf(&b, "<h2>Juice Shop progress</h2><div class=kpis><div class=kpi>solved<b>%v / %v</b></div><div class=kpi>solved in period<b>%v</b></div></div>",
			d.Juice["solved"], d.Juice["total"], d.Juice["solved_in_period"])
	}
	if d.History != nil {
		b.WriteString("<h2>Policy history</h2><table><tr><th>Time</th><th>Change</th><th>nginx -t</th></tr>")
		for _, h := range d.History {
			ok := "OK"
			if h["ok"] != true {
				ok = "failed"
			}
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td></tr>", time.UnixMilli(h["ts"].(int64)).In(loc).Format("01-02 15:04:05"), esc(fmt.Sprint(h["label"])), ok)
		}
		b.WriteString("</table>")
	}
	b.WriteString("</body></html>")
	return []byte(b.String())
}

var allSections = map[string]bool{"summary": true, "categories": true, "top": true, "rules": true, "juice": true, "history": false}

func createReport(kind string, from, to int64, format string, sections map[string]bool) (int64, error) {
	if format != "csv" && format != "json" {
		format = "html"
	}
	d := buildReport(from, to, sections)
	content, _ := renderReport(d, format)
	now := time.Now()
	path := fmt.Sprintf("%s/reports/report-%s-%d.%s", cfg.DataDir, kind, now.UnixNano(), format)
	if err := os.WriteFile(path, content, 0o644); err != nil {
		return 0, err
	}
	secs := []string{}
	for k, v := range sections {
		if v {
			secs = append(secs, k)
		}
	}
	sort.Strings(secs)
	res, err := db.Exec(`INSERT INTO reports(created_at,kind,period_from,period_to,format,size,path,sections) VALUES(?,?,?,?,?,?,?,?)`,
		now.UnixMilli(), kind, from, to, format, len(content), path, strings.Join(secs, ","))
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

// periodFor returns the default period for a report kind ending before `now` (settings timezone).
func periodFor(kind string, now time.Time) (int64, int64) {
	loc := settingsLocation()
	n := now.In(loc)
	today := time.Date(n.Year(), n.Month(), n.Day(), 0, 0, 0, 0, loc)
	switch kind {
	case "weekly":
		wd := (int(today.Weekday()) + 6) % 7 // Monday=0
		start := today.AddDate(0, 0, -wd-7)
		return start.UnixMilli(), start.AddDate(0, 0, 7).UnixMilli()
	case "monthly":
		first := time.Date(n.Year(), n.Month(), 1, 0, 0, 0, 0, loc)
		return first.AddDate(0, -1, 0).UnixMilli(), first.UnixMilli()
	}
	return today.AddDate(0, 0, -1).UnixMilli(), today.UnixMilli()
}

func runScheduler(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		loc := settingsLocation()
		now := time.Now().In(loc)
		rows, err := db.Query(`SELECT id,freq,hour,format,last_run FROM schedules WHERE enabled=1`)
		if err != nil {
			continue
		}
		type sch struct {
			id         int64
			freq, fmt_ string
			hour       int
			last       int64
		}
		var due []sch
		for rows.Next() {
			var s sch
			if rows.Scan(&s.id, &s.freq, &s.hour, &s.fmt_, &s.last) != nil {
				continue
			}
			if now.Hour() != s.hour {
				continue
			}
			if s.freq == "weekly" && now.Weekday() != time.Monday {
				continue
			}
			if s.freq == "monthly" && now.Day() != 1 {
				continue
			}
			if s.last > 0 && now.Sub(time.UnixMilli(s.last)) < 23*time.Hour {
				continue
			}
			due = append(due, s)
		}
		rows.Close()
		for _, s := range due {
			from, to := periodFor(s.freq, now)
			if _, err := createReport(s.freq, from, to, s.fmt_, allSections); err == nil {
				_, _ = db.Exec(`UPDATE schedules SET last_run=? WHERE id=?`, time.Now().UnixMilli(), s.id)
			}
		}
	}
}

// ---- config export / import ---------------------------------------------------

type ConfigExport struct {
	Format      string        `json:"format"`
	ExportedAt  string        `json:"exported_at"`
	Rulesets    *rulesetsPart `json:"rulesets,omitempty"`
	CustomRules []CustomRule  `json:"custom_rules,omitempty"`
	RateLimits  []RateLimit   `json:"rate_limits,omitempty"`
	Settings    *settingsPart `json:"settings,omitempty"`
	IPList      []IPEntry     `json:"ip_list,omitempty"`
	GeoBlock    []string      `json:"geo_block,omitempty"`
	Logs        []map[string]any `json:"logs,omitempty"`
}

type rulesetsPart struct {
	Paranoia          int               `json:"paranoia"`
	InboundThreshold  int               `json:"inbound_threshold"`
	OutboundThreshold int               `json:"outbound_threshold"`
	Modes             map[string]string `json:"modes"`
}

type settingsPart struct {
	Dashboard   Settings `json:"dashboard"`
	Engine      string   `json:"engine"`
	AuditEngine string   `json:"audit_engine"`
	BodyLimitMB int      `json:"body_limit_mb"`
}

func buildExport(sections map[string]bool) ConfigExport {
	p := loadPolicy()
	e := ConfigExport{Format: "waf-console/v1", ExportedAt: time.Now().UTC().Format(time.RFC3339)}
	if sections["rulesets"] {
		e.Rulesets = &rulesetsPart{p.Paranoia, p.InboundThreshold, p.OutboundThreshold, p.Rulesets}
	}
	if sections["custom_rules"] {
		e.CustomRules = p.CustomRules
	}
	if sections["rate_limits"] {
		e.RateLimits = p.RateLimits
	}
	if sections["settings"] {
		e.Settings = &settingsPart{loadSettings(), p.Engine, p.AuditEngine, p.BodyLimitMB}
	}
	if sections["ip_list"] {
		e.IPList = listIPs("")
		e.GeoBlock = p.GeoBlock
	}
	if sections["logs"] {
		rows, err := db.Query(`SELECT ts,ip,method,uri,status,action,category,rule_id,score_in FROM events WHERE replay=0 ORDER BY id DESC LIMIT 50000`)
		if err == nil {
			for rows.Next() {
				var ts int64
				var ip, m, u, a, c, r string
				var st, sc int
				if rows.Scan(&ts, &ip, &m, &u, &st, &a, &c, &r, &sc) == nil {
					e.Logs = append(e.Logs, map[string]any{"ts": ts, "ip": ip, "method": m, "uri": u, "status": st, "action": a, "category": c, "rule_id": r, "score": sc})
				}
			}
			rows.Close()
		}
	}
	return e
}

type diffLine struct {
	Op string            `json:"op"` // ~ + -
	K  string            `json:"k"`
	P  map[string]string `json:"p"`
}

func diffImport(e ConfigExport) []diffLine {
	p := loadPolicy()
	out := []diffLine{}
	add := func(op, k string, kv ...string) {
		l := label(k, kv...)
		out = append(out, diffLine{op, l.K, l.P})
	}
	if r := e.Rulesets; r != nil {
		if r.Paranoia != 0 && r.Paranoia != p.Paranoia {
			add("~", "diff.paranoia", "from", fmt.Sprint(p.Paranoia), "to", fmt.Sprint(r.Paranoia))
		}
		if r.InboundThreshold != 0 && r.InboundThreshold != p.InboundThreshold {
			add("~", "diff.inbound", "from", fmt.Sprint(p.InboundThreshold), "to", fmt.Sprint(r.InboundThreshold))
		}
		if r.OutboundThreshold != 0 && r.OutboundThreshold != p.OutboundThreshold {
			add("~", "diff.outbound", "from", fmt.Sprint(p.OutboundThreshold), "to", fmt.Sprint(r.OutboundThreshold))
		}
		keys := make([]string, 0, len(r.Modes))
		for k := range r.Modes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if _, ok := rulesetMeta[k]; ok && r.Modes[k] != p.Rulesets[k] {
				add("~", "diff.ruleset", "id", k, "name", rulesetMeta[k][0], "from", p.Rulesets[k], "to", r.Modes[k])
			}
		}
	}
	if e.CustomRules != nil {
		cur := map[int]CustomRule{}
		for _, r := range p.CustomRules {
			cur[r.ID] = r
		}
		inc := map[int]bool{}
		for _, r := range e.CustomRules {
			inc[r.ID] = true
			if c, ok := cur[r.ID]; !ok {
				add("+", "diff.custom_add", "id", fmt.Sprint(r.ID), "name", r.Name)
			} else if c.Text != r.Text || c.Enabled != r.Enabled || c.Name != r.Name {
				add("~", "diff.custom_change", "id", fmt.Sprint(r.ID), "name", r.Name)
			}
		}
		for _, r := range p.CustomRules {
			if !inc[r.ID] {
				add("-", "diff.custom_remove", "id", fmt.Sprint(r.ID), "name", r.Name)
			}
		}
	}
	if e.RateLimits != nil {
		cur := map[string]bool{}
		for _, r := range p.RateLimits {
			cur[r.Name] = true
		}
		inc := map[string]bool{}
		for _, r := range e.RateLimits {
			inc[r.Name] = true
			if !cur[r.Name] {
				add("+", "diff.rl_add", "name", r.Name)
			}
		}
		for _, r := range p.RateLimits {
			if !inc[r.Name] {
				add("-", "diff.rl_remove", "name", r.Name)
			}
		}
	}
	if e.IPList != nil {
		n := 0
		for _, ip := range e.IPList {
			if !isListed(ip.Kind, ip.CIDR) {
				n++
			}
		}
		if n > 0 {
			add("+", "diff.ip_add", "n", fmt.Sprint(n))
		}
		if strings.Join(e.GeoBlock, ",") != strings.Join(p.GeoBlock, ",") {
			add("~", "diff.geo", "from", strings.Join(p.GeoBlock, ","), "to", strings.Join(e.GeoBlock, ","))
		}
	}
	if s := e.Settings; s != nil {
		if s.Engine != "" && s.Engine != p.Engine {
			add("~", "diff.engine", "from", p.Engine, "to", s.Engine)
		}
		if s.Dashboard != loadSettings() {
			add("~", "diff.settings")
		}
	}
	return out
}

func applyImport(e ConfigExport) ApplyResult {
	p := loadPolicy()
	if r := e.Rulesets; r != nil {
		if r.Paranoia != 0 {
			p.Paranoia = r.Paranoia
		}
		if r.InboundThreshold != 0 {
			p.InboundThreshold = r.InboundThreshold
		}
		if r.OutboundThreshold != 0 {
			p.OutboundThreshold = r.OutboundThreshold
		}
		for k, v := range r.Modes {
			p.Rulesets[k] = v
		}
	}
	if e.CustomRules != nil {
		p.CustomRules = e.CustomRules
	}
	if e.RateLimits != nil {
		p.RateLimits = e.RateLimits
	}
	if s := e.Settings; s != nil {
		if s.Engine != "" {
			p.Engine = s.Engine
		}
		if s.AuditEngine != "" {
			p.AuditEngine = s.AuditEngine
		}
		if s.BodyLimitMB > 0 {
			p.BodyLimitMB = s.BodyLimitMB
		}
		kvSetJSON("settings", s.Dashboard)
		setJournalMode(loadSettings().WAL)
	}
	if e.IPList != nil {
		for _, ip := range e.IPList {
			if (ip.Kind == "deny" || ip.Kind == "allow") && validCIDR(ip.CIDR) {
				_, _ = db.Exec(`INSERT OR IGNORE INTO ip_list(kind,cidr,country,reason,source,expires_at,created_at) VALUES(?,?,?,?,?,?,?)`,
					ip.Kind, ip.CIDR, countryOf(ip.CIDR), ip.Reason, "import", ip.ExpiresAt, time.Now().UnixMilli())
			}
		}
		p.GeoBlock = e.GeoBlock
	}
	l := label("hist.import")
	res := applyPolicy(p, &l)
	ipListSig.Store(currentIPSig())
	return res
}
