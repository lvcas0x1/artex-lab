package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

type CustomRule struct {
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Text      string `json:"text"`
	Enabled   bool   `json:"enabled"`
	UpdatedAt int64  `json:"updated_at"`
}

type RateLimit struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Paths        []string `json:"paths"`
	Key          string   `json:"key"` // ip | ip_path | header
	Header       string   `json:"header"`
	Rate         int      `json:"rate"`
	Unit         string   `json:"unit"` // r/s | r/m
	Burst        int      `json:"burst"`
	Action       string   `json:"action"` // count | block
	NoDelay      bool     `json:"nodelay"`
	Enabled      bool     `json:"enabled"`
	BanEnabled   bool     `json:"ban_enabled"`
	BanCount     int      `json:"ban_count"`
	BanWindowMin int      `json:"ban_window_min"`
	BanMinutes   int      `json:"ban_minutes"`
}

type Policy struct {
	Paranoia          int               `json:"paranoia"`
	InboundThreshold  int               `json:"inbound_threshold"`
	OutboundThreshold int               `json:"outbound_threshold"`
	Rulesets          map[string]string `json:"rulesets"` // prefix -> count|block
	Engine            string            `json:"engine"`   // On | DetectionOnly | Off
	AuditEngine       string            `json:"audit_engine"`
	BodyLimitMB       int               `json:"body_limit_mb"`
	CustomRules       []CustomRule      `json:"custom_rules"`
	RateLimits        []RateLimit       `json:"rate_limits"`
	GeoBlock          []string          `json:"geo_block"`
}

var (
	policyMu sync.Mutex // guards apply / check sequences
	reCRID   = regexp.MustCompile(`\bid:\s*'?(\d+)`)
	rePhase  = regexp.MustCompile(`\bphase:\s*'?(\d)`)
	rePath   = regexp.MustCompile(`^/[A-Za-z0-9._~%/\-]*$`)
	reHeader = regexp.MustCompile(`^[A-Za-z0-9\-]{1,64}$`)
	reCC     = regexp.MustCompile(`^[A-Z]{2}$`)
)

func defaultPolicy() Policy {
	rs := map[string]string{}
	for k := range rulesetMeta {
		rs[k] = "count"
	}
	engine := "On"
	return Policy{
		Paranoia: cfg.InitParanoia, InboundThreshold: 5, OutboundThreshold: 4,
		Rulesets: rs, Engine: engine, AuditEngine: "RelevantOnly", BodyLimitMB: 13,
		CustomRules: []CustomRule{}, RateLimits: []RateLimit{}, GeoBlock: []string{},
	}
}

func normalizePolicy(p Policy) Policy {
	d := defaultPolicy()
	p.Paranoia = clampInt(p.Paranoia, 1, 4)
	if p.InboundThreshold <= 0 {
		p.InboundThreshold = d.InboundThreshold
	}
	if p.OutboundThreshold <= 0 {
		p.OutboundThreshold = d.OutboundThreshold
	}
	p.InboundThreshold = clampInt(p.InboundThreshold, 1, 1000)
	p.OutboundThreshold = clampInt(p.OutboundThreshold, 1, 1000)
	rs := map[string]string{}
	for k := range rulesetMeta {
		v := strings.ToLower(p.Rulesets[k])
		if v != "block" {
			v = "count"
		}
		rs[k] = v
	}
	p.Rulesets = rs
	switch p.Engine {
	case "On", "DetectionOnly", "Off":
	default:
		p.Engine = d.Engine
	}
	switch p.AuditEngine {
	case "On", "RelevantOnly", "Off":
	default:
		p.AuditEngine = d.AuditEngine
	}
	if p.BodyLimitMB <= 0 {
		p.BodyLimitMB = d.BodyLimitMB
	}
	p.BodyLimitMB = clampInt(p.BodyLimitMB, 1, 1024)
	if p.CustomRules == nil {
		p.CustomRules = []CustomRule{}
	}
	if p.RateLimits == nil {
		p.RateLimits = []RateLimit{}
	}
	for i := range p.RateLimits {
		r := &p.RateLimits[i]
		if r.Key != "ip_path" && r.Key != "header" {
			r.Key = "ip"
		}
		if r.Unit != "r/s" {
			r.Unit = "r/m"
		}
		r.Rate = clampInt(r.Rate, 1, 100000)
		r.Burst = clampInt(r.Burst, 0, 100000)
		if r.Action != "block" {
			r.Action = "count"
		}
		if r.BanCount <= 0 {
			r.BanCount = 5
		}
		if r.BanWindowMin <= 0 {
			r.BanWindowMin = 10
		}
		if r.BanMinutes <= 0 {
			r.BanMinutes = 60
		}
	}
	geo := []string{}
	seen := map[string]bool{}
	for _, c := range p.GeoBlock {
		c = strings.ToUpper(strings.TrimSpace(c))
		if reCC.MatchString(c) && !seen[c] {
			seen[c] = true
			geo = append(geo, c)
		}
	}
	sort.Strings(geo)
	p.GeoBlock = geo
	return p
}

func loadPolicy() Policy {
	p := defaultPolicy()
	kvGetJSON("policy", &p)
	return normalizePolicy(p)
}

func savePolicy(p Policy) { kvSetJSON("policy", p) }

// ---- validation ---------------------------------------------------------

func validateCustomRule(r CustomRule, others []CustomRule) error {
	if strings.TrimSpace(r.Text) == "" {
		return fmt.Errorf("rule text is empty")
	}
	if r.ID < 100000 || r.ID >= 199000 {
		return fmt.Errorf("rule id must be in 100000-198999")
	}
	for _, m := range reCRID.FindAllStringSubmatch(r.Text, -1) {
		n := atoiDef(m[1], 0)
		if n < 100000 || n >= 199000 {
			return fmt.Errorf("id:%d is outside 100000-198999", n)
		}
		for _, o := range others {
			if o.ID == r.ID {
				continue
			}
			for _, om := range reCRID.FindAllStringSubmatch(o.Text, -1) {
				if atoiDef(om[1], 0) == n {
					return fmt.Errorf("id:%d is already used by rule %d", n, o.ID)
				}
			}
		}
	}
	return nil
}

func validateRateLimit(r RateLimit) error {
	if strings.TrimSpace(r.Name) == "" {
		return fmt.Errorf("name is required")
	}
	if len(r.Paths) == 0 {
		return fmt.Errorf("at least one path is required")
	}
	for _, p := range r.Paths {
		if p == "/" || !rePath.MatchString(p) {
			return fmt.Errorf("invalid path %q (must start with / and not be just /)", p)
		}
	}
	if r.Key == "header" && !reHeader.MatchString(r.Header) {
		return fmt.Errorf("invalid header name")
	}
	return nil
}

func customRuleAction(text string) string {
	t := strings.ToLower(text)
	switch {
	case strings.Contains(t, "deny") || strings.Contains(t, "drop") || strings.Contains(t, "redirect:"):
		return "block"
	case strings.Contains(t, "allow") || strings.Contains(t, "ruleengine=off") || strings.Contains(t, "ctl:ruleremove"):
		return "pass"
	}
	return "count"
}

func customRulePhase(text string) int {
	if m := rePhase.FindStringSubmatch(text); m != nil {
		return atoiDef(m[1], 2)
	}
	return 2
}

func customRuleSummary(text string) string {
	line := strings.TrimSpace(strings.SplitN(strings.TrimSpace(text), "\n", 2)[0])
	line = strings.TrimSuffix(line, "\\")
	line = strings.TrimPrefix(line, "SecRule ")
	line = strings.ReplaceAll(line, `"`, "")
	return truncate(strings.TrimSpace(line), 120)
}

// isDirectiveRule reports custom text that must load after CRS (it references CRS rules).
func isDirectiveRule(text string) bool {
	t := strings.TrimSpace(text)
	return strings.HasPrefix(t, "SecRuleRemove") || strings.HasPrefix(t, "SecRuleUpdate")
}

// ---- rendering ----------------------------------------------------------

type IPEntry struct {
	ID        int64  `json:"id"`
	Kind      string `json:"kind"`
	CIDR      string `json:"cidr"`
	Country   string `json:"country"`
	Reason    string `json:"reason"`
	Source    string `json:"source"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

func activeIPs(kind string) []string {
	now := time.Now().UnixMilli()
	rows, err := db.Query(`SELECT cidr FROM ip_list WHERE kind=? AND (expires_at=0 OR expires_at>?) ORDER BY cidr`, kind, now)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil && validCIDR(c) {
			out = append(out, c)
		}
	}
	return out
}

func validCIDR(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	_, _, err := net.ParseCIDR(s)
	return err == nil
}

const geoDBPath = "/waf-config/geoip/country.mmdb"

func renderAll(p Policy) map[string]string {
	files := map[string]string{}

	// override.conf: engine-level settings
	var ov strings.Builder
	ov.WriteString("# Auto-generated by WAF Console. Do not edit by hand.\n")
	fmt.Fprintf(&ov, "SecRuleEngine %s\n", p.Engine)
	fmt.Fprintf(&ov, "SecAuditEngine %s\n", p.AuditEngine)
	fmt.Fprintf(&ov, "SecRequestBodyLimit %d\n", p.BodyLimitMB*1024*1024)
	files["override.conf"] = ov.String()

	// before-crs.conf: PL/thresholds, IP lists, GeoIP, custom SecRules
	var bf strings.Builder
	bf.WriteString("# Auto-generated by WAF Console. Do not edit by hand.\n")
	fmt.Fprintf(&bf, "SecAction \"id:199900,phase:1,pass,nolog,setvar:tx.blocking_paranoia_level=%d,setvar:tx.detection_paranoia_level=%d,setvar:tx.inbound_anomaly_score_threshold=%d,setvar:tx.outbound_anomaly_score_threshold=%d\"\n",
		p.Paranoia, p.Paranoia, p.InboundThreshold, p.OutboundThreshold)
	if allow := activeIPs("allow"); len(allow) > 0 {
		fmt.Fprintf(&bf, "SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:199905,phase:1,pass,nolog,ctl:ruleEngine=Off\"\n", strings.Join(allow, ","))
	}
	if deny := activeIPs("deny"); len(deny) > 0 {
		fmt.Fprintf(&bf, "SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:199910,phase:1,deny,status:403,log,auditlog,ctl:auditEngine=On,severity:'CRITICAL',tag:'waf-console/ip-deny',msg:'IP deny list'\"\n", strings.Join(deny, ","))
	}
	if len(p.GeoBlock) > 0 && fileExists(cfg.ConfigDir+"/geoip/country.mmdb") && getCatalog().GeoIPSupported {
		fmt.Fprintf(&bf, "SecGeoLookupDb %s\n", geoDBPath)
		bf.WriteString("SecRule REMOTE_ADDR \"@geoLookup\" \"id:199920,phase:1,deny,status:403,log,auditlog,ctl:auditEngine=On,severity:'CRITICAL',tag:'waf-console/geo',msg:'GeoIP country blocked: %{GEO.COUNTRY_CODE}',chain\"\n")
		fmt.Fprintf(&bf, "    SecRule GEO:COUNTRY_CODE \"@rx ^(?:%s)$\" \"t:none\"\n", strings.Join(p.GeoBlock, "|"))
	}
	var directives []CustomRule
	for _, r := range p.CustomRules {
		if !r.Enabled {
			continue
		}
		if isDirectiveRule(r.Text) {
			directives = append(directives, r)
			continue
		}
		fmt.Fprintf(&bf, "\n# Custom rule %d: %s\n%s\n", r.ID, oneLine(r.Name), strings.TrimSpace(r.Text))
	}
	files["before-crs.conf"] = bf.String()

	// after-crs.conf: Count/Block scoring and finalizers
	var af strings.Builder
	af.WriteString("# Auto-generated by WAF Console. Do not edit by hand.\n")
	af.WriteString("# CRS's own blocking evaluation is replaced: only rulesets set to Block add to tx.wafc_*_score.\n")
	af.WriteString("SecRuleRemoveById 949110 949111 959100\n")
	cat := getCatalog()
	for _, rs := range cat.Rulesets {
		mode := p.Rulesets[rs.Prefix]
		name := rulesetMeta[rs.Prefix][0]
		if mode != "block" {
			fmt.Fprintf(&af, "# %s %s -> Count\n", rs.Prefix, name)
			continue
		}
		fmt.Fprintf(&af, "# %s %s -> Block\n", rs.Prefix, name)
		varName := "tx.wafc_in_score"
		if rs.Direction == "outbound" {
			varName = "tx.wafc_out_score"
		}
		for _, r := range rs.Rules {
			lvl := sevVar(r.Sev)
			if lvl == "" {
				continue
			}
			fmt.Fprintf(&af, "SecRuleUpdateActionById %s \"setvar:'%s=+%%{tx.%s_anomaly_score}'\"\n", r.ID, varName, lvl)
		}
	}
	for _, r := range directives {
		fmt.Fprintf(&af, "\n# Custom rule %d: %s\n%s\n", r.ID, oneLine(r.Name), strings.TrimSpace(r.Text))
	}
	af.WriteString(`
SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@gt 0" "id:199990,phase:2,pass,nolog,ctl:auditEngine=On"
SecRule TX:DETECTION_OUTBOUND_ANOMALY_SCORE "@gt 0" "id:199991,phase:4,pass,nolog,ctl:auditEngine=On"
SecRule TX:WAFC_IN_SCORE "@ge %{tx.inbound_anomaly_score_threshold}" "id:199998,phase:2,deny,status:403,log,auditlog,ctl:auditEngine=On,severity:'CRITICAL',tag:'waf-console/block',msg:'Blocked: inbound score of Block rulesets %{TX.WAFC_IN_SCORE} >= %{TX.INBOUND_ANOMALY_SCORE_THRESHOLD}'"
SecRule TX:WAFC_OUT_SCORE "@ge %{tx.outbound_anomaly_score_threshold}" "id:199999,phase:4,deny,status:403,log,auditlog,ctl:auditEngine=On,severity:'CRITICAL',tag:'waf-console/block',msg:'Blocked: outbound score of Block rulesets %{TX.WAFC_OUT_SCORE} >= %{TX.OUTBOUND_ANOMALY_SCORE_THRESHOLD}'"
`)
	files["after-crs.conf"] = af.String()

	httpConf, locConf := renderRateLimits(p.RateLimits)
	files["nginx-http.conf"] = httpConf
	files["nginx-locations.conf"] = locConf
	return files
}

func sevVar(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL", "EMERGENCY", "ALERT":
		return "critical"
	case "ERROR":
		return "error"
	case "WARNING":
		return "warning"
	case "NOTICE":
		return "notice"
	}
	return ""
}

func oneLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	return truncate(strings.ReplaceAll(s, "\r", ""), 100)
}

func zoneName(id string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(id) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' {
			b.WriteRune(c)
		}
	}
	return "wafc_" + b.String()
}

func rateKey(r RateLimit) string {
	switch r.Key {
	case "ip_path":
		return "$binary_remote_addr$uri"
	case "header":
		return "$http_" + strings.ToLower(strings.ReplaceAll(r.Header, "-", "_"))
	}
	return "$binary_remote_addr"
}

// renderRateLimits builds the http-context and server-context nginx snippets.
func renderRateLimits(list []RateLimit) (string, string) {
	var hc, lc strings.Builder
	hc.WriteString("# Auto-generated by WAF Console (nginx limit_req). Do not edit by hand.\n")
	lc.WriteString("# Auto-generated by WAF Console (nginx limit_req). Do not edit by hand.\n")
	enabled := []RateLimit{}
	for _, r := range list {
		if r.Enabled && validateRateLimit(r) == nil {
			enabled = append(enabled, r)
		}
	}
	if len(enabled) == 0 {
		return hc.String(), lc.String()
	}
	hc.WriteString("log_format wafc_main '$realip_remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" \"$http_x_forwarded_for\"';\n")
	hc.WriteString("log_format wafc_rl '$time_iso8601|$realip_remote_addr|$wafc_rl_name|$limit_req_status|$request_method|$uri';\n")
	hc.WriteString("map $limit_req_status $wafc_rl_log { ~^REJECTED 1; default 0; }\n")
	for _, r := range enabled {
		fmt.Fprintf(&hc, "limit_req_zone %s zone=%s:10m rate=%d%s;\n", rateKey(r), zoneName(r.ID), r.Rate, r.Unit)
	}
	byPath := map[string][]RateLimit{}
	paths := []string{}
	for _, r := range enabled {
		for _, p := range r.Paths {
			if _, ok := byPath[p]; !ok {
				paths = append(paths, p)
			}
			byPath[p] = append(byPath[p], r)
		}
	}
	sort.Strings(paths)
	for _, p := range paths {
		rules := byPath[p]
		ids := []string{}
		dry := true
		for _, r := range rules {
			ids = append(ids, r.ID)
			if r.Action == "block" {
				dry = false
			}
		}
		fmt.Fprintf(&lc, "\nlocation ^~ %s {\n", p)
		lc.WriteString("    client_max_body_size 0;\n")
		fmt.Fprintf(&lc, "    set $wafc_rl_name \"%s\";\n", strings.Join(ids, ","))
		for _, r := range rules {
			line := "    limit_req zone=" + zoneName(r.ID)
			if r.Burst > 0 {
				line += fmt.Sprintf(" burst=%d", r.Burst)
			}
			if r.NoDelay {
				line += " nodelay"
			}
			lc.WriteString(line + ";\n")
		}
		lc.WriteString("    limit_req_status 429;\n")
		if dry {
			lc.WriteString("    limit_req_dry_run on;\n")
		}
		lc.WriteString("    access_log /var/log/nginx/access.log wafc_main;\n")
		lc.WriteString("    access_log /var/log/nginx/ratelimit.log wafc_rl if=$wafc_rl_log;\n")
		lc.WriteString("    include includes/cors.conf;\n")
		lc.WriteString("    include includes/proxy_backend.conf;\n")
		lc.WriteString("}\n")
	}
	return hc.String(), lc.String()
}

// ---- apply / check ------------------------------------------------------

type ApplyResult struct {
	OK       bool   `json:"ok"`
	Pending  bool   `json:"pending"`
	Error    string `json:"error"`
	Output   string `json:"output"`
	Revision int    `json:"revision"`
}

type appliedStatus struct {
	Revision  string `json:"revision"`
	OK        bool   `json:"ok"`
	Error     string `json:"error"`
	AppliedAt string `json:"applied_at"`
}

func readApplied() appliedStatus {
	var a appliedStatus
	b, err := os.ReadFile(cfg.ConfigDir + "/applied.json")
	if err == nil {
		_ = json.Unmarshal(b, &a)
	}
	return a
}

func writeFiles(dir string, files map[string]string) error {
	if err := os.MkdirAll(dir, 0o777); err != nil {
		return err
	}
	for name, content := range files {
		if err := atomicWrite(dir+"/"+name, content); err != nil {
			return err
		}
	}
	return nil
}

func atomicWrite(path, content string) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o666); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func nextRevision() int {
	b, _ := os.ReadFile(cfg.ConfigDir + "/revision")
	cur := atoiDef(string(b), 0)
	if a := atoiDef(readApplied().Revision, 0); a > cur {
		cur = a
	}
	return cur + 1
}

type histLabel struct {
	K string            `json:"k"`
	P map[string]string `json:"p,omitempty"`
}

func label(k string, kv ...string) histLabel {
	p := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		p[kv[i]] = kv[i+1]
	}
	return histLabel{K: k, P: p}
}

// applyPolicy renders, hands the files to the WAF and waits for `nginx -t` + reload.
// A nil label means a background re-render (IP list expiry) that is not recorded.
func applyPolicy(p Policy, lbl *histLabel) ApplyResult {
	policyMu.Lock()
	defer policyMu.Unlock()
	return applyPolicyLocked(normalizePolicy(p), lbl)
}

func applyPolicyLocked(p Policy, lbl *histLabel) ApplyResult {
	prev := loadPolicy()
	files := renderAll(p)
	if err := writeFiles(cfg.ConfigDir, files); err != nil {
		return ApplyResult{Error: err.Error()}
	}
	rev := nextRevision()
	if err := atomicWrite(cfg.ConfigDir+"/revision", fmt.Sprintf("%d\n", rev)); err != nil {
		return ApplyResult{Error: err.Error()}
	}
	res := ApplyResult{Revision: rev}
	deadline := time.Now().Add(20 * time.Second)
	var st appliedStatus
	got := false
	for time.Now().Before(deadline) {
		st = readApplied()
		if st.Revision == fmt.Sprint(rev) {
			got = true
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	switch {
	case !got:
		// WAF not running: keep the files; they are applied when the WAF starts.
		res.OK, res.Pending = true, true
		res.Error = "WAF did not respond; the change will be applied when the WAF starts"
		savePolicy(p)
	case !st.OK:
		res.Error = st.Error
		res.Output = st.Error
		_ = writeFiles(cfg.ConfigDir, renderAll(prev)) // keep sources in sync with the live (restored) config
	default:
		res.OK = true
		res.Output = st.Error
		savePolicy(p)
	}
	if lbl != nil {
		recordHistory(*lbl, res, p)
	}
	return res
}

func recordHistory(lbl histLabel, res ApplyResult, p Policy) {
	lb, _ := json.Marshal(lbl)
	snap, _ := json.Marshal(p)
	ok := 0
	if res.OK {
		ok = 1
	}
	_, _ = db.Exec(`INSERT INTO config_history(ts,label,ok,error,snapshot,revision) VALUES(?,?,?,?,?,?)`,
		time.Now().UnixMilli(), string(lb), ok, truncate(res.Error, 2000), string(snap), res.Revision)
}

type CheckResult struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Output string `json:"output"`
}

// checkPolicy validates a candidate policy with `nginx -t` without applying it.
func checkPolicy(p Policy) CheckResult {
	policyMu.Lock()
	defer policyMu.Unlock()
	p = normalizePolicy(p)
	dir := cfg.ConfigDir + "/check"
	if err := writeFiles(dir, renderAll(p)); err != nil {
		return CheckResult{Output: err.Error()}
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	id := hex.EncodeToString(b)
	if err := atomicWrite(dir+"/request", id+"\n"); err != nil {
		return CheckResult{Output: err.Error()}
	}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		var r CheckResult
		if bb, err := os.ReadFile(dir + "/result.json"); err == nil && json.Unmarshal(bb, &r) == nil && r.ID == id {
			return r
		}
		time.Sleep(250 * time.Millisecond)
	}
	return CheckResult{ID: id, Output: "WAF did not respond to the syntax check (is the WAF container running?)"}
}

func bootstrapPolicy() {
	p := loadPolicy()
	if _, ok := kvGet("policy"); !ok {
		if strings.EqualFold(cfg.InitEngine, "on") {
			p.Engine = "On"
		}
		savePolicy(p)
	}
	policyMu.Lock()
	_ = writeFiles(cfg.ConfigDir, renderAll(p))
	_ = atomicWrite(cfg.ConfigDir+"/revision", fmt.Sprintf("%d\n", nextRevision()))
	policyMu.Unlock()
}

func policySummary(p Policy) map[string]any {
	block, count := 0, 0
	for _, v := range p.Rulesets {
		if v == "block" {
			block++
		} else {
			count++
		}
	}
	customBlock := 0
	for _, r := range p.CustomRules {
		if r.Enabled && customRuleAction(r.Text) == "block" {
			customBlock++
		}
	}
	eff := "Mixed"
	switch {
	case p.Engine != "On":
		eff = "Count"
	case block == 0 && customBlock == 0:
		eff = "Count"
	case count == 0:
		eff = "Block"
	}
	return map[string]any{
		"effective_mode": eff, "paranoia": p.Paranoia,
		"inbound_threshold": p.InboundThreshold, "outbound_threshold": p.OutboundThreshold,
		"block_rulesets": block, "count_rulesets": count, "engine": p.Engine,
	}
}
