package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}

func readBody(r *http.Request, v any) error {
	b, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func rangeMillis(s string) int64 {
	switch s {
	case "15m":
		return 15 * 60 * 1000
	case "24h":
		return 24 * 3600 * 1000
	case "7d":
		return 7 * 24 * 3600 * 1000
	case "30d":
		return 30 * 24 * 3600 * 1000
	case "all":
		return 3650 * 24 * 3600 * 1000
	}
	return 3600 * 1000
}

func registerAPI(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/status", apiStatus)
	mux.HandleFunc("GET /api/policy", apiPolicy)
	mux.HandleFunc("POST /api/policy/rulesets", apiPolicyRulesets)
	mux.HandleFunc("POST /api/policy/engine", apiPolicyEngine)
	mux.HandleFunc("GET /api/dashboard", apiDashboard)
	mux.HandleFunc("GET /api/events/recent", apiEventsRecent)
	mux.HandleFunc("GET /api/events", apiEvents)
	mux.HandleFunc("GET /api/events.csv", apiEventsCSV)
	mux.HandleFunc("GET /api/events/{id}", apiEventDetail)
	mux.HandleFunc("GET /api/rulesets", apiRulesets)
	mux.HandleFunc("GET /api/custom-rules", apiCustomRules)
	mux.HandleFunc("POST /api/custom-rules", apiCustomRuleSave)
	mux.HandleFunc("POST /api/custom-rules/check", apiCustomRuleCheck)
	mux.HandleFunc("POST /api/custom-rules/{id}/toggle", apiCustomRuleToggle)
	mux.HandleFunc("DELETE /api/custom-rules/{id}", apiCustomRuleDelete)
	mux.HandleFunc("GET /api/settings", apiSettingsGet)
	mux.HandleFunc("POST /api/settings", apiSettingsSave)
	mux.HandleFunc("POST /api/system/vacuum", apiVacuum)
	mux.HandleFunc("POST /api/system/reload", apiReload)
	mux.HandleFunc("GET /api/history", apiHistory)
	mux.HandleFunc("POST /api/history/{id}/rollback", apiRollback)
	mux.HandleFunc("GET /api/bots", apiBots)
	mux.HandleFunc("GET /api/replays", apiReplays)
	mux.HandleFunc("POST /api/replays", apiReplayRun)
	mux.HandleFunc("POST /api/replays/probe", apiReplayProbe)
	mux.HandleFunc("DELETE /api/replays", apiReplayClear)
	mux.HandleFunc("GET /api/ip", apiIPList)
	mux.HandleFunc("POST /api/ip", apiIPAdd)
	mux.HandleFunc("DELETE /api/ip/{id}", apiIPDelete)
	mux.HandleFunc("GET /api/geo", apiGeo)
	mux.HandleFunc("POST /api/geo/block", apiGeoBlock)
	mux.HandleFunc("POST /api/geo/update", apiGeoUpdate)
	mux.HandleFunc("GET /api/ratelimits", apiRateLimits)
	mux.HandleFunc("POST /api/ratelimits", apiRateLimitsSave)
	mux.HandleFunc("POST /api/ratelimits/preview", apiRateLimitPreview)
	mux.HandleFunc("GET /api/reports", apiReports)
	mux.HandleFunc("POST /api/reports", apiReportCreate)
	mux.HandleFunc("POST /api/reports/preview", apiReportPreview)
	mux.HandleFunc("GET /api/reports/{id}/download", apiReportDownload)
	mux.HandleFunc("GET /api/schedules", apiSchedules)
	mux.HandleFunc("POST /api/schedules", apiScheduleSave)
	mux.HandleFunc("DELETE /api/schedules/{id}", apiScheduleDelete)
	mux.HandleFunc("GET /api/config/export", apiConfigExport)
	mux.HandleFunc("POST /api/config/diff", apiConfigDiff)
	mux.HandleFunc("POST /api/config/import", apiConfigImport)
	mux.HandleFunc("GET /api/juice", apiJuice)
	mux.HandleFunc("POST /api/juice/sync", apiJuiceSync)
	mux.HandleFunc("GET /api/juice/{key}", apiJuiceDetail)
}

// ---- status / policy ------------------------------------------------------

func wafReachable() bool {
	c := &http.Client{Timeout: 1500 * time.Millisecond}
	resp, err := c.Get(cfg.WAFURL + "/healthz")
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == 200
}

func apiStatus(w http.ResponseWriter, r *http.Request) {
	p := loadPolicy()
	cat := getCatalog()
	juiceMu.RLock()
	jok, jlast, jerr := juiceOK, juiceLastSync, juiceErr
	juiceMu.RUnlock()
	var ws map[string]any
	if b, err := os.ReadFile(cfg.ConfigDir + "/waf-status.json"); err == nil {
		_ = json.Unmarshal(b, &ws)
	}
	jl := int64(0)
	if !jlast.IsZero() {
		jl = jlast.UnixMilli()
	}
	writeJSON(w, 200, map[string]any{
		"waf_up": wafReachable(), "upstream": strings.TrimPrefix(cfg.JuiceURL, "http://"),
		"crs_version": cat.CRSVersion, "nginx_version": cat.NginxVersion, "modsec_version": cat.ModsecVersion,
		"paranoia": p.Paranoia, "threshold": p.InboundThreshold, "engine": p.Engine,
		"summary": policySummary(p), "applied": readApplied(), "waf_status": ws,
		"juice": map[string]any{"ok": jok, "last_sync": jl, "error": jerr, "public_url": cfg.JuicePublic},
		"settings": loadSettings(), "now": time.Now().UnixMilli(),
	})
}

func apiPolicy(w http.ResponseWriter, r *http.Request) {
	p := loadPolicy()
	s := policySummary(p)
	writeJSON(w, 200, map[string]any{"policy": p, "summary": s, "effective_mode": s["effective_mode"], "applied": readApplied()})
}

func apiPolicyRulesets(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Paranoia          int               `json:"paranoia"`
		InboundThreshold  int               `json:"inbound_threshold"`
		OutboundThreshold int               `json:"outbound_threshold"`
		Rulesets          map[string]string `json:"rulesets"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := loadPolicy()
	changes := []string{}
	if in.Paranoia != 0 && in.Paranoia != p.Paranoia {
		changes = append(changes, fmt.Sprintf("PL%d", in.Paranoia))
		p.Paranoia = in.Paranoia
	}
	if in.InboundThreshold != 0 && in.InboundThreshold != p.InboundThreshold {
		changes = append(changes, fmt.Sprintf("in=%d", in.InboundThreshold))
		p.InboundThreshold = in.InboundThreshold
	}
	if in.OutboundThreshold != 0 && in.OutboundThreshold != p.OutboundThreshold {
		changes = append(changes, fmt.Sprintf("out=%d", in.OutboundThreshold))
		p.OutboundThreshold = in.OutboundThreshold
	}
	keys := make([]string, 0, len(in.Rulesets))
	for k := range in.Rulesets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := strings.ToLower(in.Rulesets[k])
		if _, ok := rulesetMeta[k]; ok && (v == "count" || v == "block") && p.Rulesets[k] != v {
			changes = append(changes, k+"="+strings.Title(v))
			p.Rulesets[k] = v
		}
	}
	l := label("hist.rulesets", "changes", strings.Join(changes, ", "))
	res := applyPolicy(p, &l)
	writeJSON(w, 200, map[string]any{"result": res, "policy": loadPolicy()})
}

func apiPolicyEngine(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Engine      string `json:"engine"`
		AuditEngine string `json:"audit_engine"`
		BodyLimitMB int    `json:"body_limit_mb"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := loadPolicy()
	p.Engine, p.AuditEngine, p.BodyLimitMB = in.Engine, in.AuditEngine, in.BodyLimitMB
	p = normalizePolicy(p)
	l := label("hist.engine", "engine", p.Engine, "audit", p.AuditEngine, "body", fmt.Sprint(p.BodyLimitMB))
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

// ---- dashboard -----------------------------------------------------------------

func bucketFor(rng string) int64 {
	switch rng {
	case "15m":
		return 30 * 1000
	case "24h":
		return 30 * 60 * 1000
	case "7d":
		return 4 * 3600 * 1000
	}
	return 60 * 1000
}

func apiDashboard(w http.ResponseWriter, r *http.Request) {
	rng := r.URL.Query().Get("range")
	span := rangeMillis(rng)
	bucket := bucketFor(rng)
	now := time.Now().UnixMilli()
	end := (now/bucket + 1) * bucket
	start := end - span
	prevStart := start - span
	n := int(span / bucket)

	series := func(q string) []int {
		out := make([]int, n)
		rows, err := db.Query(q, start, bucket, start, end)
		if err != nil {
			return out
		}
		defer rows.Close()
		for rows.Next() {
			var b, c int
			if rows.Scan(&b, &c) == nil && b >= 0 && b < n {
				out[b] = c
			}
		}
		return out
	}
	reqS := series(`SELECT (ts-?)/? AS b, COUNT(*) FROM requests WHERE ts>=? AND ts<? GROUP BY b`)
	detS := series(`SELECT (ts-?)/? AS b, COUNT(*) FROM events WHERE replay=0 AND action!='BLOCK' AND ts>=? AND ts<? GROUP BY b`)
	blkS := series(`SELECT (ts-?)/? AS b, COUNT(*) FROM events WHERE replay=0 AND action='BLOCK' AND ts>=? AND ts<? GROUP BY b`)
	ipS := series(`SELECT (ts-?)/? AS b, COUNT(DISTINCT ip) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY b`)

	count := func(q string, a, b int64) int {
		var c int
		_ = db.QueryRow(q, a, b).Scan(&c)
		return c
	}
	kpi := func(q string) map[string]int {
		return map[string]int{"value": count(q, start, end), "prev": count(q, prevStart, start)}
	}
	cats := groupCount(`SELECT category, COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY category ORDER BY 2 DESC`, start, end)
	tops := groupCount(`SELECT ip, COUNT(*) FROM events WHERE replay=0 AND ts>=? AND ts<? GROUP BY ip ORDER BY 2 DESC LIMIT 5`, start, end)
	topIPs := []map[string]any{}
	for _, t := range tops {
		topIPs = append(topIPs, map[string]any{"ip": t.Key, "count": t.Count, "country": countryOf(t.Key)})
	}
	labels := make([]int64, n)
	for i := range labels {
		labels[i] = start + int64(i)*bucket
	}
	writeJSON(w, 200, map[string]any{
		"range": rng, "bucket_ms": bucket, "labels": labels,
		"kpi": map[string]any{
			"requests":     kpi(`SELECT COUNT(*) FROM requests WHERE ts>=? AND ts<?`),
			"detected":     kpi(`SELECT COUNT(*) FROM events WHERE replay=0 AND action!='BLOCK' AND ts>=? AND ts<?`),
			"blocked":      kpi(`SELECT COUNT(*) FROM events WHERE replay=0 AND action='BLOCK' AND ts>=? AND ts<?`),
			"attacker_ips": kpi(`SELECT COUNT(DISTINCT ip) FROM events WHERE replay=0 AND ts>=? AND ts<?`),
		},
		"series":     map[string]any{"requests": reqS, "detected": detS, "blocked": blkS, "attacker_ips": ipS},
		"categories": cats, "top_ips": topIPs,
	})
}

// ---- events ---------------------------------------------------------------------

type EventRow struct {
	ID       int64  `json:"id"`
	TS       int64  `json:"ts"`
	IP       string `json:"ip"`
	Country  string `json:"country"`
	Method   string `json:"method"`
	URI      string `json:"uri"`
	Status   int    `json:"status"`
	Action   string `json:"action"`
	Score    int    `json:"score"`
	Category string `json:"category"`
	RuleID   string `json:"rule_id"`
	UA       string `json:"ua"`
}

const eventCols = `id,ts,ip,COALESCE(country,'--'),method,uri,status,action,score_in+score_out,category,rule_id,ua`

func scanEvents(rows interface {
	Next() bool
	Scan(...any) error
}) []EventRow {
	out := []EventRow{}
	for rows.Next() {
		var e EventRow
		if rows.Scan(&e.ID, &e.TS, &e.IP, &e.Country, &e.Method, &e.URI, &e.Status, &e.Action, &e.Score, &e.Category, &e.RuleID, &e.UA) == nil {
			e.URI = truncate(e.URI, 400)
			out = append(out, e)
		}
	}
	return out
}

func apiEventsRecent(w http.ResponseWriter, r *http.Request) {
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	limit := clampInt(atoiDef(r.URL.Query().Get("limit"), 20), 1, 200)
	rows, err := db.Query(`SELECT `+eventCols+` FROM events WHERE replay=0 AND id>? ORDER BY id DESC LIMIT ?`, after, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	writeJSON(w, 200, map[string]any{"events": scanEvents(rows)})
}

func eventFilter(r *http.Request) (string, []any) {
	q := r.URL.Query()
	where := []string{"replay=0"}
	args := []any{}
	if rng := q.Get("range"); rng != "" {
		where = append(where, "ts>=?")
		args = append(args, time.Now().UnixMilli()-rangeMillis(rng))
	}
	if a := strings.ToUpper(q.Get("action")); a == "BLOCK" || a == "COUNT" || a == "PASS" {
		where = append(where, "action=?")
		args = append(args, a)
	}
	if c := q.Get("category"); c != "" {
		where = append(where, "category=?")
		args = append(args, c)
	}
	if ip := q.Get("ip"); ip != "" {
		where = append(where, "ip=?")
		args = append(args, ip)
	}
	if s := strings.TrimSpace(q.Get("q")); s != "" {
		like := "%" + strings.ReplaceAll(strings.ReplaceAll(s, "%", `\%`), "_", `\_`) + "%"
		where = append(where, `(ip LIKE ? ESCAPE '\' OR uri LIKE ? ESCAPE '\' OR rule_id LIKE ? ESCAPE '\' OR id IN (SELECT event_id FROM event_rules WHERE rule_id=?))`)
		args = append(args, like, like, like, s)
	}
	return strings.Join(where, " AND "), args
}

func apiEvents(w http.ResponseWriter, r *http.Request) {
	where, args := eventFilter(r)
	per := clampInt(atoiDef(r.URL.Query().Get("per"), 13), 1, 500)
	page := clampInt(atoiDef(r.URL.Query().Get("page"), 1), 1, 1000000)
	var total int
	_ = db.QueryRow(`SELECT COUNT(*) FROM events WHERE `+where, args...).Scan(&total)
	rows, err := db.Query(`SELECT `+eventCols+` FROM events WHERE `+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, append(args, per, (page-1)*per)...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	cats := groupCount(`SELECT category, COUNT(*) FROM events WHERE replay=0 GROUP BY category ORDER BY 2 DESC`)
	writeJSON(w, 200, map[string]any{"events": scanEvents(rows), "total": total, "page": page, "per": per, "categories": cats})
}

func apiEventsCSV(w http.ResponseWriter, r *http.Request) {
	where, args := eventFilter(r)
	rows, err := db.Query(`SELECT `+eventCols+` FROM events WHERE `+where+` ORDER BY id DESC LIMIT 200000`, args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="waf-events-%s.csv"`, time.Now().Format("20060102-150405")))
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"id", "time_utc", "ip", "country", "method", "uri", "status", "action", "score", "category", "rule_id", "user_agent"})
	for _, e := range scanEvents(rows) {
		_ = cw.Write([]string{fmt.Sprint(e.ID), time.UnixMilli(e.TS).UTC().Format(time.RFC3339), e.IP, e.Country, e.Method, e.URI,
			fmt.Sprint(e.Status), e.Action, fmt.Sprint(e.Score), e.Category, e.RuleID, e.UA})
	}
	cw.Flush()
}

func apiEventDetail(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var e EventRow
	var host, ver, rules, hdrs, body, uid string
	var sIn, sOut int
	err := db.QueryRow(`SELECT `+eventCols+`,host,http_version,rules,req_headers,req_body,uid,score_in,score_out FROM events WHERE id=?`, id).
		Scan(&e.ID, &e.TS, &e.IP, &e.Country, &e.Method, &e.URI, &e.Status, &e.Action, &e.Score, &e.Category, &e.RuleID, &e.UA,
			&host, &ver, &rules, &hdrs, &body, &uid, &sIn, &sOut)
	if err != nil {
		writeErr(w, 404, "event not found")
		return
	}
	var h map[string]string
	_ = json.Unmarshal([]byte(hdrs), &h)
	p := loadPolicy()
	writeJSON(w, 200, map[string]any{
		"event": e, "host": host, "http_version": ver, "rules": decodeRules(rules), "headers": h, "body": body, "unique_id": uid,
		"score_in": sIn, "score_out": sOut, "threshold_in": p.InboundThreshold, "threshold_out": p.OutboundThreshold,
		"deny_listed": isListed("deny", e.IP),
	})
}

// ---- rulesets / custom rules ------------------------------------------------------

func apiRulesets(w http.ResponseWriter, r *http.Request) {
	p := loadPolicy()
	cat := getCatalog()
	since := time.Now().Add(-24 * time.Hour).UnixMilli()
	hits := map[string]int{}
	last := map[string]int64{}
	rows, err := db.Query(`SELECT prefix, COUNT(DISTINCT event_id), MAX(ts) FROM event_rules WHERE ts>=? GROUP BY prefix`, since)
	if err == nil {
		for rows.Next() {
			var pf string
			var c int
			var mx int64
			if rows.Scan(&pf, &c, &mx) == nil {
				hits[pf], last[pf] = c, mx
			}
		}
		rows.Close()
	}
	out := []map[string]any{}
	for _, rs := range cat.Rulesets {
		meta, ok := rulesetMeta[rs.Prefix]
		if !ok {
			continue
		}
		var lastAny int64
		if last[rs.Prefix] == 0 {
			_ = db.QueryRow(`SELECT COALESCE(MAX(ts),0) FROM event_rules WHERE prefix=?`, rs.Prefix).Scan(&lastAny)
		} else {
			lastAny = last[rs.Prefix]
		}
		out = append(out, map[string]any{
			"prefix": rs.Prefix, "name": meta[0], "category": meta[1], "file": strings.TrimSuffix(rs.File, ".conf"),
			"direction": rs.Direction, "rule_count": rs.RuleCount, "hits_24h": hits[rs.Prefix], "last_hit": lastAny,
			"mode": p.Rulesets[rs.Prefix],
		})
	}
	writeJSON(w, 200, map[string]any{"rulesets": out, "policy": p, "crs_version": cat.CRSVersion})
}

func customRuleView(r CustomRule) map[string]any {
	return map[string]any{"id": r.ID, "name": r.Name, "text": r.Text, "enabled": r.Enabled, "updated_at": r.UpdatedAt,
		"action": customRuleAction(r.Text), "phase": customRulePhase(r.Text), "summary": customRuleSummary(r.Text)}
}

func apiCustomRules(w http.ResponseWriter, r *http.Request) {
	p := loadPolicy()
	list := []map[string]any{}
	rules := append([]CustomRule{}, p.CustomRules...)
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })
	next := 100001
	for _, cr := range rules {
		list = append(list, customRuleView(cr))
		if cr.ID >= next {
			next = cr.ID + 1
		}
	}
	writeJSON(w, 200, map[string]any{"rules": list, "next_id": next})
}

func apiCustomRuleSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rule       CustomRule `json:"rule"`
		OriginalID int        `json:"original_id"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := loadPolicy()
	others := []CustomRule{}
	for _, cr := range p.CustomRules {
		if cr.ID != in.OriginalID && cr.ID != in.Rule.ID {
			others = append(others, cr)
		} else if cr.ID == in.Rule.ID && in.OriginalID != in.Rule.ID && in.OriginalID != 0 {
			writeErr(w, 400, fmt.Sprintf("rule id %d already exists", in.Rule.ID))
			return
		}
	}
	if err := validateCustomRule(in.Rule, others); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in.Rule.UpdatedAt = time.Now().UnixMilli()
	newList := append(others, in.Rule)
	sort.Slice(newList, func(i, j int) bool { return newList[i].ID < newList[j].ID })
	key := "hist.custom_save"
	if in.OriginalID == 0 {
		key = "hist.custom_add"
	}
	p.CustomRules = newList
	l := label(key, "id", fmt.Sprint(in.Rule.ID), "name", in.Rule.Name)
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

func apiCustomRuleCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rule       CustomRule `json:"rule"`
		OriginalID int        `json:"original_id"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	p := loadPolicy()
	others := []CustomRule{}
	for _, cr := range p.CustomRules {
		if cr.ID != in.OriginalID && cr.ID != in.Rule.ID {
			others = append(others, cr)
		}
	}
	if err := validateCustomRule(in.Rule, others); err != nil {
		writeJSON(w, 200, CheckResult{OK: false, Output: err.Error()})
		return
	}
	in.Rule.Enabled = true
	p.CustomRules = append(others, in.Rule)
	writeJSON(w, 200, checkPolicy(p))
}

func apiCustomRuleToggle(w http.ResponseWriter, r *http.Request) {
	id := atoiDef(r.PathValue("id"), 0)
	var in struct {
		Enabled bool `json:"enabled"`
	}
	_ = readBody(r, &in)
	p := loadPolicy()
	found := false
	for i := range p.CustomRules {
		if p.CustomRules[i].ID == id {
			p.CustomRules[i].Enabled = in.Enabled
			found = true
		}
	}
	if !found {
		writeErr(w, 404, "rule not found")
		return
	}
	k := "hist.custom_disable"
	if in.Enabled {
		k = "hist.custom_enable"
	}
	l := label(k, "id", fmt.Sprint(id))
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

func apiCustomRuleDelete(w http.ResponseWriter, r *http.Request) {
	id := atoiDef(r.PathValue("id"), 0)
	p := loadPolicy()
	out := []CustomRule{}
	for _, cr := range p.CustomRules {
		if cr.ID != id {
			out = append(out, cr)
		}
	}
	p.CustomRules = out
	l := label("hist.custom_delete", "id", fmt.Sprint(id))
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

// ---- settings / system ----------------------------------------------------------

func apiSettingsGet(w http.ResponseWriter, r *http.Request) {
	var rows int
	_ = db.QueryRow(`SELECT COUNT(*) FROM events`).Scan(&rows)
	var reqs int
	_ = db.QueryRow(`SELECT COUNT(*) FROM requests`).Scan(&reqs)
	p := loadPolicy()
	writeJSON(w, 200, map[string]any{"settings": loadSettings(), "db_size": dbSizeBytes(), "event_rows": rows, "request_rows": reqs,
		"engine": p.Engine, "audit_engine": p.AuditEngine, "body_limit_mb": p.BodyLimitMB, "waf_up": wafReachable()})
}

func apiSettingsSave(w http.ResponseWriter, r *http.Request) {
	s := loadSettings()
	if err := readBody(r, &s); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	kvSetJSON("settings", s)
	s = loadSettings()
	kvSetJSON("settings", s)
	setJournalMode(s.WAL)
	writeJSON(w, 200, map[string]any{"ok": true, "settings": s})
}

func apiVacuum(w http.ResponseWriter, r *http.Request) {
	before := dbSizeBytes()
	_, _ = db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	_, err := db.Exec(`VACUUM`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "before": before, "after": dbSizeBytes()})
}

func apiReload(w http.ResponseWriter, r *http.Request) {
	b, _ := os.ReadFile(cfg.ConfigDir + "/reload-request")
	n := atoiDef(string(b), 0) + 1
	if err := atomicWrite(cfg.ConfigDir+"/reload-request", fmt.Sprintf("%d\n", n)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	time.Sleep(1500 * time.Millisecond)
	var ws map[string]any
	if b, err := os.ReadFile(cfg.ConfigDir + "/waf-status.json"); err == nil {
		_ = json.Unmarshal(b, &ws)
	}
	writeJSON(w, 200, map[string]any{"ok": wafReachable(), "waf_status": ws})
}

func apiHistory(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT id,ts,label,ok,error,revision FROM config_history ORDER BY id DESC LIMIT 100`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	currentSet := false
	for rows.Next() {
		var id, ts int64
		var lbl, errs string
		var ok, rev int
		if rows.Scan(&id, &ts, &lbl, &ok, &errs, &rev) != nil {
			continue
		}
		var l histLabel
		_ = json.Unmarshal([]byte(lbl), &l)
		cur := false
		if ok == 1 && !currentSet {
			cur, currentSet = true, true
		}
		out = append(out, map[string]any{"id": id, "ts": ts, "label": l, "ok": ok == 1, "error": errs, "revision": rev, "current": cur})
	}
	writeJSON(w, 200, map[string]any{"history": out})
}

func apiRollback(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var snap string
	var ts int64
	if err := db.QueryRow(`SELECT snapshot, ts FROM config_history WHERE id=? AND ok=1`, id).Scan(&snap, &ts); err != nil {
		writeErr(w, 404, "snapshot not found")
		return
	}
	var p Policy
	if err := json.Unmarshal([]byte(snap), &p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	l := label("hist.rollback", "id", fmt.Sprint(id), "ts", fmt.Sprint(ts))
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

// ---- bots / fingerprints ------------------------------------------------------------

var (
	scannerUA = regexp.MustCompile(`(?i)sqlmap|nikto|nuclei|masscan|zgrab|gobuster|ffuf|dirbuster|dirb/|wpscan|nmap|acunetix|burp|owasp.?zap|wfuzz|feroxbuster|whatweb|httpx|openvas|nessus|arachni|skipfish|commix|xsstrike|dalfox|jaeles|katana`)
	scriptUA  = regexp.MustCompile(`(?i)curl|wget|python|go-http|java/|okhttp|axios|node-fetch|undici|node\.js|libwww|httpie|headless|playwright|puppeteer|selenium|phantomjs|aiohttp|httpclient|ruby|perl|php/|powershell|postman|claude|gpt|anthropic|openai|bot\b|crawler|spider|scrapy`)
)

func apiBots(w http.ResponseWriter, r *http.Request) {
	since := time.Now().UnixMilli() - rangeMillis(r.URL.Query().Get("range"))
	type agg struct {
		IP                       string
		Req, Paths, NotFound     int
		First, Last              int64
		UA                       string
		WAF, Scanner913, Blocked int
	}
	m := map[string]*agg{}
	rows, err := db.Query(`SELECT ip, COUNT(*), COUNT(DISTINCT path), SUM(CASE WHEN status=404 THEN 1 ELSE 0 END), MIN(ts), MAX(ts)
		FROM requests WHERE ts>=? GROUP BY ip ORDER BY 2 DESC LIMIT 300`, since)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for rows.Next() {
		a := &agg{}
		if rows.Scan(&a.IP, &a.Req, &a.Paths, &a.NotFound, &a.First, &a.Last) == nil {
			m[a.IP] = a
		}
	}
	rows.Close()
	rows, err = db.Query(`SELECT ip, ua, COUNT(*) c FROM requests WHERE ts>=? GROUP BY ip, ua ORDER BY ip, c DESC`, since)
	if err == nil {
		for rows.Next() {
			var ip, ua string
			var c int
			if rows.Scan(&ip, &ua, &c) == nil {
				if a := m[ip]; a != nil && a.UA == "" {
					a.UA = ua
				}
			}
		}
		rows.Close()
	}
	rows, err = db.Query(`SELECT ip, COUNT(*), SUM(CASE WHEN action='BLOCK' THEN 1 ELSE 0 END),
		SUM(CASE WHEN id IN (SELECT event_id FROM event_rules WHERE prefix='913') THEN 1 ELSE 0 END)
		FROM events WHERE replay=0 AND ts>=? GROUP BY ip`, since)
	if err == nil {
		for rows.Next() {
			var ip string
			var c, b, s int
			if rows.Scan(&ip, &c, &b, &s) == nil {
				if a := m[ip]; a != nil {
					a.WAF, a.Blocked, a.Scanner913 = c, b, s
				}
			}
		}
		rows.Close()
	}
	out := []map[string]any{}
	summary := map[string]int{"scanner": 0, "script": 0, "suspicious": 0, "normal": 0}
	for _, a := range m {
		mins := float64(a.Last-a.First)/60000.0 + 1
		rate := float64(a.Req) / mins
		wafRate := 0.0
		if a.Req > 0 {
			wafRate = float64(a.WAF) / float64(a.Req)
			if wafRate > 1 {
				wafRate = 1
			}
		}
		nfRate := float64(a.NotFound) / float64(max(a.Req, 1))
		rateF := rate / 30
		if rateF > 1 {
			rateF = 1
		}
		risk := wafRate*60 + nfRate*20 + rateF*20
		class := "normal"
		switch {
		case scannerUA.MatchString(a.UA) || a.Scanner913 > 0:
			class = "scanner"
			risk = 85 + wafRate*15
		case scriptUA.MatchString(a.UA) || a.UA == "-" || a.UA == "":
			class = "script"
			risk += 25
		case wafRate >= 0.5 || risk >= 50:
			class = "suspicious"
		}
		if risk > 100 {
			risk = 100
		}
		summary[class]++
		out = append(out, map[string]any{
			"ip": a.IP, "country": countryOf(a.IP), "class": class, "risk": int(risk + 0.5), "requests": a.Req,
			"rate_per_min": rate, "unique_paths": a.Paths, "not_found_rate": nfRate, "waf_hits": a.WAF, "waf_rate": wafRate,
			"blocked": a.Blocked, "ua": a.UA, "first": a.First, "last": a.Last, "denied": isListed("deny", a.IP),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["risk"].(int) > out[j]["risk"].(int) })
	writeJSON(w, 200, map[string]any{"clients": out, "summary": summary})
}

// ---- replay ---------------------------------------------------------------------------

func apiReplays(w http.ResponseWriter, r *http.Request) {
	q := `SELECT id,ts,batch,event_id,method,uri,body,before_action,before_status,after_action,after_status,verdict,latency_ms,policy,error FROM replays`
	args := []any{}
	switch r.URL.Query().Get("verdict") {
	case "blocked":
		q += ` WHERE verdict='BLOCKED'`
	case "passed":
		q += ` WHERE verdict='PASSED'`
	}
	q += ` ORDER BY id DESC LIMIT 300`
	rows, err := db.Query(q, args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	list := []ReplayRow{}
	for rows.Next() {
		var x ReplayRow
		if rows.Scan(&x.ID, &x.TS, &x.Batch, &x.EventID, &x.Method, &x.URI, &x.Body, &x.BeforeAction, &x.BeforeStatus,
			&x.AfterAction, &x.AfterStatus, &x.Verdict, &x.LatencyMS, &x.Policy, &x.Error) == nil {
			list = append(list, x)
		}
	}
	// latest batch summary
	var batch string
	_ = db.QueryRow(`SELECT batch FROM replays ORDER BY id DESC LIMIT 1`).Scan(&batch)
	sum := map[string]any{"batch": batch}
	if batch != "" {
		var ts int64
		var n int
		_ = db.QueryRow(`SELECT MAX(ts), COUNT(*) FROM replays WHERE batch=?`, batch).Scan(&ts, &n)
		sum["ts"], sum["count"] = ts, n
		before := map[string]int{}
		after := map[string]int{}
		verdict := map[string]int{}
		rs, err := db.Query(`SELECT before_action, after_action, verdict FROM replays WHERE batch=?`, batch)
		if err == nil {
			for rs.Next() {
				var b, a, v string
				if rs.Scan(&b, &a, &v) == nil {
					before[b]++
					after[a]++
					verdict[v]++
				}
			}
			rs.Close()
		}
		sum["before"], sum["after"], sum["verdict"] = before, after, verdict
	}
	var selected int
	writeJSON(w, 200, map[string]any{"replays": list, "summary": sum, "selected": selected, "waf_target": strings.TrimPrefix(cfg.WAFURL, "http://") + " → " + strings.TrimPrefix(cfg.JuiceURL, "http://")})
}

func apiReplayRun(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Mode string  `json:"mode"` // counted | all | ids
		IDs  []int64 `json:"ids"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	ids := in.IDs
	if in.Mode != "ids" {
		q := `SELECT id FROM events WHERE replay=0 AND action!='BLOCK' ORDER BY id DESC LIMIT 10`
		if in.Mode == "all" {
			q = `SELECT id FROM events WHERE replay=0 ORDER BY id DESC LIMIT 10`
		}
		ids = nil
		rows, err := db.Query(q)
		if err == nil {
			for rows.Next() {
				var id int64
				if rows.Scan(&id) == nil {
					ids = append(ids, id)
				}
			}
			rows.Close()
		}
	}
	if len(ids) > 100 {
		ids = ids[:100]
	}
	batch := fmt.Sprintf("b%d", time.Now().UnixNano())
	writeJSON(w, 200, map[string]any{"results": replayEvents(ids, batch), "batch": batch})
}

func apiReplayProbe(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method string `json:"method"`
		Path   string `json:"path"`
		Body   string `json:"body"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	batch := fmt.Sprintf("p%d", time.Now().UnixNano())
	row := doReplay(replayInput{Method: in.Method, URI: in.Path, Body: in.Body, BeforeAction: "PROBE",
		Headers: map[string]string{"User-Agent": "WAF-Console-Probe/1.0"}}, batch)
	writeJSON(w, 200, map[string]any{"result": row})
}

func apiReplayClear(w http.ResponseWriter, r *http.Request) {
	_, _ = db.Exec(`DELETE FROM replays`)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// ---- IP lists / GeoIP --------------------------------------------------------------------

func listIPs(kind string) []IPEntry {
	q := `SELECT id,kind,cidr,COALESCE(country,'--'),COALESCE(reason,''),COALESCE(source,''),expires_at,created_at FROM ip_list WHERE (expires_at=0 OR expires_at>?)`
	args := []any{time.Now().UnixMilli()}
	if kind != "" {
		q += ` AND kind=?`
		args = append(args, kind)
	}
	q += ` ORDER BY created_at DESC`
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []IPEntry{}
	for rows.Next() {
		var e IPEntry
		if rows.Scan(&e.ID, &e.Kind, &e.CIDR, &e.Country, &e.Reason, &e.Source, &e.ExpiresAt, &e.CreatedAt) == nil {
			out = append(out, e)
		}
	}
	return out
}

func apiIPList(w http.ResponseWriter, r *http.Request) {
	deny := listIPs("deny")
	allow := listIPs("allow")
	auto := 0
	for _, e := range deny {
		if e.Source == "auto" || e.Source == "fingerprint" {
			auto++
		}
	}
	writeJSON(w, 200, map[string]any{"deny": deny, "allow": allow, "auto_count": auto})
}

func apiIPAdd(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Kind     string  `json:"kind"`
		CIDR     string  `json:"cidr"`
		TTLHours float64 `json:"ttl_hours"`
		Reason   string  `json:"reason"`
		Source   string  `json:"source"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in.CIDR = strings.TrimSpace(in.CIDR)
	if in.Kind != "allow" {
		in.Kind = "deny"
	}
	if !validCIDR(in.CIDR) {
		writeErr(w, 400, "invalid IP or CIDR")
		return
	}
	switch in.Source {
	case "auto", "fingerprint", "logs", "manual":
	default:
		in.Source = "manual"
	}
	now := time.Now()
	exp := int64(0)
	if in.TTLHours > 0 {
		exp = now.Add(time.Duration(in.TTLHours * float64(time.Hour))).UnixMilli()
	}
	_, err := db.Exec(`INSERT INTO ip_list(kind,cidr,country,reason,source,expires_at,created_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(kind,cidr) DO UPDATE SET reason=excluded.reason,source=excluded.source,expires_at=excluded.expires_at,created_at=excluded.created_at`,
		in.Kind, in.CIDR, countryOf(strings.Split(in.CIDR, "/")[0]), truncate(in.Reason, 200), in.Source, exp, now.UnixMilli())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	l := label("hist.ip_add", "kind", in.Kind, "ip", in.CIDR)
	res := applyPolicy(loadPolicy(), &l)
	ipListSig.Store(currentIPSig())
	writeJSON(w, 200, map[string]any{"result": res})
}

func apiIPDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var kind, cidr string
	_ = db.QueryRow(`SELECT kind,cidr FROM ip_list WHERE id=?`, id).Scan(&kind, &cidr)
	_, _ = db.Exec(`DELETE FROM ip_list WHERE id=?`, id)
	l := label("hist.ip_remove", "kind", kind, "ip", cidr)
	res := applyPolicy(loadPolicy(), &l)
	ipListSig.Store(currentIPSig())
	writeJSON(w, 200, map[string]any{"result": res})
}

func apiGeo(w http.ResponseWriter, r *http.Request) {
	since := time.Now().Add(-24 * time.Hour).UnixMilli()
	reqs := map[string]int{}
	attacks := map[string]int{}
	total := 0
	rows, err := db.Query(`SELECT ip, COUNT(*) FROM requests WHERE ts>=? GROUP BY ip`, since)
	if err == nil {
		for rows.Next() {
			var ip string
			var c int
			if rows.Scan(&ip, &c) == nil {
				reqs[countryOf(ip)] += c
				total += c
			}
		}
		rows.Close()
	}
	rows, err = db.Query(`SELECT ip, COUNT(*) FROM events WHERE replay=0 AND ts>=? GROUP BY ip`, since)
	if err == nil {
		for rows.Next() {
			var ip string
			var c int
			if rows.Scan(&ip, &c) == nil {
				attacks[countryOf(ip)] += c
			}
		}
		rows.Close()
	}
	p := loadPolicy()
	blocked := map[string]bool{}
	for _, c := range p.GeoBlock {
		blocked[c] = true
	}
	list := []map[string]any{}
	seen := map[string]bool{}
	for cc, n := range reqs {
		seen[cc] = true
		list = append(list, map[string]any{"country": cc, "requests": n, "attacks": attacks[cc], "blocked": blocked[cc]})
	}
	for cc, n := range attacks {
		if !seen[cc] {
			seen[cc] = true
			list = append(list, map[string]any{"country": cc, "requests": 0, "attacks": n, "blocked": blocked[cc]})
		}
	}
	for cc := range blocked {
		if !seen[cc] {
			list = append(list, map[string]any{"country": cc, "requests": 0, "attacks": 0, "blocked": true})
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i]["requests"].(int) > list[j]["requests"].(int) })
	unknown := 0.0
	if total > 0 {
		unknown = float64(reqs["--"]) / float64(total)
	}
	writeJSON(w, 200, map[string]any{"countries": list, "geo_block": p.GeoBlock, "geoip": geoStatus(),
		"geoip_supported": getCatalog().GeoIPSupported, "unknown_rate": unknown})
}

func apiGeoBlock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Country string `json:"country"`
		Block   bool   `json:"block"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cc := strings.ToUpper(strings.TrimSpace(in.Country))
	if !reCC.MatchString(cc) {
		writeErr(w, 400, "invalid country code")
		return
	}
	if in.Block && !fileExists(geoPath()) {
		writeErr(w, 400, "GeoIP database is not installed yet; update it first")
		return
	}
	p := loadPolicy()
	out := []string{}
	for _, c := range p.GeoBlock {
		if c != cc {
			out = append(out, c)
		}
	}
	if in.Block {
		out = append(out, cc)
	}
	p.GeoBlock = out
	k := "hist.geo_unblock"
	if in.Block {
		k = "hist.geo_block"
	}
	l := label(k, "country", cc)
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l)})
}

func apiGeoUpdate(w http.ResponseWriter, r *http.Request) {
	if err := updateGeoDB(); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "geoip": geoStatus()})
}

// ---- rate limits ----------------------------------------------------------------------

func apiRateLimits(w http.ResponseWriter, r *http.Request) {
	p := loadPolicy()
	now := time.Now()
	hour := now.Add(-time.Hour).UnixMilli()
	var last, prev, limited int
	_ = db.QueryRow(`SELECT COUNT(*) FROM requests WHERE status=429 AND ts>=?`, hour).Scan(&last)
	_ = db.QueryRow(`SELECT COUNT(*) FROM requests WHERE status=429 AND ts>=? AND ts<?`, now.Add(-2*time.Hour).UnixMilli(), hour).Scan(&prev)
	_ = db.QueryRow(`SELECT COUNT(DISTINCT ip) FROM rl_hits WHERE ts>=?`, now.Add(-5*time.Minute).UnixMilli()).Scan(&limited)
	var bans int
	_ = db.QueryRow(`SELECT COUNT(*) FROM ip_list WHERE kind='deny' AND source='auto' AND (expires_at=0 OR expires_at>?)`, now.UnixMilli()).Scan(&bans)
	hits := map[string]int{}
	rows, err := db.Query(`SELECT rule, COUNT(*) FROM rl_hits WHERE ts>=? GROUP BY rule`, now.Add(-24*time.Hour).UnixMilli())
	if err == nil {
		for rows.Next() {
			var k string
			var c int
			if rows.Scan(&k, &c) == nil {
				hits[k] = c
			}
		}
		rows.Close()
	}
	writeJSON(w, 200, map[string]any{"rules": p.RateLimits, "hits_24h": hits,
		"stats": map[string]int{"rejected_1h": last, "rejected_prev_1h": prev, "limited_clients": limited, "auto_bans": bans}})
}

func apiRateLimitsSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rules []RateLimit `json:"rules"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	for i := range in.Rules {
		if in.Rules[i].ID == "" {
			in.Rules[i].ID = fmt.Sprintf("rl%d", time.Now().UnixNano()+int64(i))
		}
		if err := validateRateLimit(in.Rules[i]); err != nil {
			writeErr(w, 400, in.Rules[i].Name+": "+err.Error())
			return
		}
	}
	p := loadPolicy()
	p.RateLimits = in.Rules
	l := label("hist.ratelimits", "n", fmt.Sprint(len(in.Rules)))
	writeJSON(w, 200, map[string]any{"result": applyPolicy(p, &l), "rules": loadPolicy().RateLimits})
}

func apiRateLimitPreview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Rule RateLimit `json:"rule"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if in.Rule.ID == "" {
		in.Rule.ID = "preview"
	}
	in.Rule.Enabled = true
	p := normalizePolicy(Policy{RateLimits: []RateLimit{in.Rule}})
	if err := validateRateLimit(p.RateLimits[0]); err != nil {
		writeJSON(w, 200, map[string]any{"text": "# " + err.Error()})
		return
	}
	hc, lc := renderRateLimits(p.RateLimits)
	strip := func(s string) string {
		lines := strings.Split(s, "\n")
		out := []string{}
		for _, l := range lines {
			if strings.HasPrefix(l, "#") || strings.HasPrefix(l, "log_format") || strings.HasPrefix(l, "map ") {
				continue
			}
			out = append(out, l)
		}
		return strings.TrimSpace(strings.Join(out, "\n"))
	}
	writeJSON(w, 200, map[string]any{"text": strip(hc) + "\n\n" + strip(lc)})
}

// ---- reports / schedules / config export --------------------------------------------------

func parseSections(list []string) map[string]bool {
	m := map[string]bool{}
	for _, s := range list {
		m[s] = true
	}
	return m
}

type reportReq struct {
	Kind     string   `json:"kind"`
	From     int64    `json:"from"`
	To       int64    `json:"to"`
	Format   string   `json:"format"`
	Sections []string `json:"sections"`
}

func (rr *reportReq) period() (int64, int64) {
	if rr.Kind == "custom" && rr.From > 0 && rr.To > rr.From {
		return rr.From, rr.To
	}
	f, t := periodFor(rr.Kind, time.Now())
	if rr.Kind == "daily" || rr.Kind == "" {
		// include today so far for an on-demand daily report
		f, t = t, time.Now().UnixMilli()
	}
	return f, t
}

func apiReports(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT id,created_at,kind,period_from,period_to,format,size FROM reports ORDER BY id DESC LIMIT 100`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, c, f, t, size int64
		var kind, format string
		if rows.Scan(&id, &c, &kind, &f, &t, &format, &size) == nil {
			out = append(out, map[string]any{"id": id, "created_at": c, "kind": kind, "from": f, "to": t, "format": format, "size": size})
		}
	}
	writeJSON(w, 200, map[string]any{"reports": out, "dir": cfg.DataDir + "/reports"})
}

func apiReportCreate(w http.ResponseWriter, r *http.Request) {
	var in reportReq
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f, t := in.period()
	id, err := createReport(in.Kind, f, t, in.Format, parseSections(in.Sections))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func apiReportPreview(w http.ResponseWriter, r *http.Request) {
	var in reportReq
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	f, t := in.period()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(renderReportHTML(buildReport(f, t, parseSections(in.Sections))))
}

func apiReportDownload(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var path, format, kind string
	var created int64
	if err := db.QueryRow(`SELECT path,format,kind,created_at FROM reports WHERE id=?`, id).Scan(&path, &format, &kind, &created); err != nil {
		writeErr(w, 404, "report not found")
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		writeErr(w, 404, "report file missing")
		return
	}
	ct := map[string]string{"html": "text/html", "csv": "text/csv", "json": "application/json"}[format]
	w.Header().Set("Content-Type", ct+"; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="waf-report-%s-%s.%s"`, kind, time.UnixMilli(created).Format("20060102-1504"), format))
	_, _ = w.Write(b)
}

func apiSchedules(w http.ResponseWriter, r *http.Request) {
	rows, err := db.Query(`SELECT id,freq,hour,format,enabled,last_run FROM schedules ORDER BY id`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, last int64
		var freq, format string
		var hour, en int
		if rows.Scan(&id, &freq, &hour, &format, &en, &last) == nil {
			out = append(out, map[string]any{"id": id, "freq": freq, "hour": hour, "format": format, "enabled": en == 1, "last_run": last})
		}
	}
	writeJSON(w, 200, map[string]any{"schedules": out, "dir": cfg.DataDir + "/reports"})
}

func apiScheduleSave(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID      int64  `json:"id"`
		Freq    string `json:"freq"`
		Hour    int    `json:"hour"`
		Format  string `json:"format"`
		Enabled bool   `json:"enabled"`
	}
	if err := readBody(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if in.Freq != "weekly" && in.Freq != "monthly" {
		in.Freq = "daily"
	}
	if in.Format != "csv" && in.Format != "json" {
		in.Format = "html"
	}
	in.Hour = clampInt(in.Hour, 0, 23)
	en := 0
	if in.Enabled {
		en = 1
	}
	if in.ID > 0 {
		_, _ = db.Exec(`UPDATE schedules SET freq=?,hour=?,format=?,enabled=? WHERE id=?`, in.Freq, in.Hour, in.Format, en, in.ID)
	} else {
		_, _ = db.Exec(`INSERT INTO schedules(freq,hour,format,enabled,last_run) VALUES(?,?,?,?,0)`, in.Freq, in.Hour, in.Format, en)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func apiScheduleDelete(w http.ResponseWriter, r *http.Request) {
	_, _ = db.Exec(`DELETE FROM schedules WHERE id=?`, r.PathValue("id"))
	writeJSON(w, 200, map[string]any{"ok": true})
}

func apiConfigExport(w http.ResponseWriter, r *http.Request) {
	secs := parseSections(strings.Split(r.URL.Query().Get("sections"), ","))
	e := buildExport(secs)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="waf-config-%s.json"`, time.Now().In(settingsLocation()).Format("2006-01-02")))
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(e)
}

func apiConfigDiff(w http.ResponseWriter, r *http.Request) {
	var e ConfigExport
	if err := readBody(r, &e); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"diff": diffImport(e)})
}

func apiConfigImport(w http.ResponseWriter, r *http.Request) {
	var e ConfigExport
	if err := readBody(r, &e); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	for _, cr := range e.CustomRules {
		if err := validateCustomRule(cr, nil); err != nil {
			writeErr(w, 400, fmt.Sprintf("custom rule %d: %v", cr.ID, err))
			return
		}
	}
	writeJSON(w, 200, map[string]any{"result": applyImport(e)})
}

// ---- Juice Shop ------------------------------------------------------------------------

type chRow struct {
	ID          int    `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Difficulty  int    `json:"difficulty"`
	Description string `json:"description"`
	Hint        string `json:"hint"`
	Tags        string `json:"tags"`
	Disabled    string `json:"disabled"`
	Solved      bool   `json:"solved"`
	SolvedAt    int64  `json:"solved_at"`
	Class       string `json:"class"`
	WAF         string `json:"waf"`      // BLOCK | COUNT | PASS | NONE
	Attempts    int    `json:"attempts"` // correlated WAF events
	LastAttempt int64  `json:"last_attempt"`
}

func loadChallenges() []chRow {
	rows, err := db.Query(`SELECT id,key,name,category,difficulty,description,hint,tags,disabled,solved,solved_at FROM challenges ORDER BY difficulty, name`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []chRow{}
	for rows.Next() {
		var c chRow
		var solved int
		if rows.Scan(&c.ID, &c.Key, &c.Name, &c.Category, &c.Difficulty, &c.Description, &c.Hint, &c.Tags, &c.Disabled, &solved, &c.SolvedAt) == nil {
			c.Solved = solved == 1
			c.Description = stripTags(c.Description)
			c.Hint = stripTags(c.Hint)
			c.Class = defenseClass(c.Category)
			out = append(out, c)
		}
	}
	return out
}

type corrEvent struct {
	EventRow
	Relevant bool          `json:"relevant"`
	Rules    []MatchedRule `json:"rules"`
	Body     string        `json:"body"`
}

// correlate returns WAF events related to a challenge: for solved ones the 60s
// before the solve; for unsolved ones recent events on the challenge's known path.
func correlate(c chRow, limit int) []corrEvent {
	prefixes := map[string]bool{}
	for _, p := range categoryPrefixes[c.Category] {
		prefixes[p] = true
	}
	re := challengePaths[c.Key]
	var rows interface {
		Next() bool
		Scan(...any) error
		Close() error
	}
	var err error
	cols := eventCols + `,rules,req_body`
	if c.Solved && c.SolvedAt > 0 {
		rows, err = db.Query(`SELECT `+cols+` FROM events WHERE replay=0 AND ts>=? AND ts<=? ORDER BY id DESC LIMIT 200`, c.SolvedAt-60000, c.SolvedAt+3000)
	} else if re != nil {
		rows, err = db.Query(`SELECT ` + cols + ` FROM events WHERE replay=0 ORDER BY id DESC LIMIT 5000`)
	} else {
		return []corrEvent{}
	}
	if err != nil {
		return []corrEvent{}
	}
	defer rows.Close()
	out := []corrEvent{}
	for rows.Next() {
		var e corrEvent
		var rules string
		if rows.Scan(&e.ID, &e.TS, &e.IP, &e.Country, &e.Method, &e.URI, &e.Status, &e.Action, &e.Score, &e.Category, &e.RuleID, &e.UA, &rules, &e.Body) != nil {
			continue
		}
		e.Rules = decodeRules(rules)
		pathHit := re != nil && re.MatchString(e.URI)
		prefHit := false
		for _, r := range e.Rules {
			if prefixes[r.Prefix] {
				prefHit = true
			}
		}
		e.Relevant = pathHit || prefHit
		if !c.Solved && !pathHit {
			continue
		}
		e.URI = truncate(e.URI, 300)
		e.Body = truncate(e.Body, 300)
		out = append(out, e)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func wafVerdict(evs []corrEvent) string {
	v := "NONE"
	for _, e := range evs {
		if !e.Relevant {
			continue
		}
		switch e.Action {
		case "BLOCK":
			return "BLOCK"
		case "COUNT":
			v = "COUNT"
		case "PASS":
			if v == "NONE" {
				v = "PASS"
			}
		}
	}
	return v
}

func apiJuice(w http.ResponseWriter, r *http.Request) {
	list := loadChallenges()
	byDiff := map[int][2]int{}
	byCat := map[string][2]int{}
	classTotals := map[string][2]int{}
	solved, total, detected, wafBlocked := 0, 0, 0, 0
	recent := []map[string]any{}
	timeline := []int64{}
	for i := range list {
		c := &list[i]
		if c.Disabled != "" {
			continue
		}
		total++
		evs := correlate(*c, 50)
		c.WAF = wafVerdict(evs)
		for _, e := range evs {
			if e.Relevant {
				c.Attempts++
				if e.TS > c.LastAttempt {
					c.LastAttempt = e.TS
				}
			}
		}
		d := byDiff[c.Difficulty]
		k := byCat[c.Category]
		ct := classTotals[c.Class]
		d[1]++
		k[1]++
		ct[1]++
		if c.Solved {
			solved++
			d[0]++
			k[0]++
			ct[0]++
			if c.WAF == "COUNT" || c.WAF == "BLOCK" || c.WAF == "PASS" {
				detected++
			}
			timeline = append(timeline, c.SolvedAt)
		} else if c.WAF == "BLOCK" {
			wafBlocked++
		}
		byDiff[c.Difficulty], byCat[c.Category], classTotals[c.Class] = d, k, ct
	}
	sort.Slice(timeline, func(i, j int) bool { return timeline[i] < timeline[j] })
	solvedList := []chRow{}
	for _, c := range list {
		if c.Solved && c.Disabled == "" {
			solvedList = append(solvedList, c)
		}
	}
	sort.Slice(solvedList, func(i, j int) bool { return solvedList[i].SolvedAt > solvedList[j].SolvedAt })
	for i, c := range solvedList {
		if i >= 8 {
			break
		}
		recent = append(recent, map[string]any{"key": c.Key, "name": c.Name, "solved_at": c.SolvedAt})
	}
	diffOut := []map[string]any{}
	for dlev := 1; dlev <= 6; dlev++ {
		diffOut = append(diffOut, map[string]any{"difficulty": dlev, "solved": byDiff[dlev][0], "total": byDiff[dlev][1]})
	}
	catOut := []map[string]any{}
	for k, v := range byCat {
		catOut = append(catOut, map[string]any{"category": k, "solved": v[0], "total": v[1]})
	}
	sort.Slice(catOut, func(i, j int) bool { return catOut[i]["category"].(string) < catOut[j]["category"].(string) })
	classOut := map[string]any{}
	for k, v := range classTotals {
		classOut[k] = map[string]int{"solved": v[0], "total": v[1]}
	}
	juiceMu.RLock()
	jok, jlast, jerr := juiceOK, juiceLastSync, juiceErr
	juiceMu.RUnlock()
	jl := int64(0)
	if !jlast.IsZero() {
		jl = jlast.UnixMilli()
	}
	writeJSON(w, 200, map[string]any{
		"challenges": list, "solved": solved, "total": total, "by_difficulty": diffOut, "by_category": catOut,
		"by_class": classOut, "detected": detected, "waf_blocked": wafBlocked, "recent": recent, "timeline": timeline,
		"juice": map[string]any{"ok": jok, "last_sync": jl, "error": jerr, "public_url": cfg.JuicePublic},
	})
}

func apiJuiceSync(w http.ResponseWriter, r *http.Request) {
	syncJuice()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func apiJuiceDetail(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	var c *chRow
	for _, x := range loadChallenges() {
		if x.Key == key {
			xx := x
			c = &xx
			break
		}
	}
	if c == nil {
		writeErr(w, 404, "challenge not found")
		return
	}
	evs := correlate(*c, 20)
	c.WAF = wafVerdict(evs)
	// Suggestion: which Count rulesets would have produced a block.
	p := loadPolicy()
	var sugg map[string]any
	for _, e := range evs {
		if !e.Relevant || e.Action == "BLOCK" {
			continue
		}
		score := 0
		pfx := map[string]int{}
		for _, r := range e.Rules {
			if r.Prefix != "" && r.Prefix != "custom" && r.Prefix < "950" {
				score += r.Score
				pfx[r.Prefix] += r.Score
			}
		}
		if score == 0 {
			continue
		}
		prefList := []map[string]any{}
		ids := []string{}
		for k, v := range pfx {
			prefList = append(prefList, map[string]any{"prefix": k, "name": rulesetMeta[k][0], "score": v, "mode": p.Rulesets[k]})
			ids = append(ids, k)
		}
		sort.Strings(ids)
		sort.Slice(prefList, func(i, j int) bool { return prefList[i]["score"].(int) > prefList[j]["score"].(int) })
		ruleIDs := []string{}
		for _, r := range e.Rules {
			if r.Score > 0 {
				ruleIDs = append(ruleIDs, fmt.Sprintf("%s +%d", r.ID, r.Score))
			}
		}
		sugg = map[string]any{"event_id": e.ID, "rulesets": prefList, "prefixes": ids, "score": score,
			"threshold": p.InboundThreshold, "would_block": score >= p.InboundThreshold, "rules": ruleIDs}
		break
	}
	writeJSON(w, 200, map[string]any{"challenge": c, "events": evs, "suggestion": sugg})
}
