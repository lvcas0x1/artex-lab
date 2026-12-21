package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

var skipReplayHeaders = map[string]bool{
	"content-length": true, "connection": true, "keep-alive": true, "transfer-encoding": true,
	"te": true, "upgrade": true, "proxy-connection": true, "accept-encoding": true, "expect": true,
}

type ReplayRow struct {
	ID           int64   `json:"id"`
	TS           int64   `json:"ts"`
	Batch        string  `json:"batch"`
	EventID      int64   `json:"event_id"`
	Method       string  `json:"method"`
	URI          string  `json:"uri"`
	Body         string  `json:"body"`
	BeforeAction string  `json:"before_action"`
	BeforeStatus int     `json:"before_status"`
	AfterAction  string  `json:"after_action"`
	AfterStatus  int     `json:"after_status"`
	Verdict      string  `json:"verdict"`
	LatencyMS    float64 `json:"latency_ms"`
	Policy       string  `json:"policy"`
	Error        string  `json:"error"`
}

type replayInput struct {
	EventID      int64
	Method       string
	URI          string
	Body         string
	Headers      map[string]string
	BeforeAction string
	BeforeStatus int
}

func policyTag() string {
	p := loadPolicy()
	s := policySummary(p)
	return fmt.Sprintf("%s · PL%d · Thr %d", s["effective_mode"], p.Paranoia, p.InboundThreshold)
}

func doReplay(in replayInput, batch string) ReplayRow {
	uri := in.URI
	if !strings.HasPrefix(uri, "/") {
		uri = "/" + uri
	}
	method := strings.ToUpper(strings.TrimSpace(in.Method))
	if method == "" {
		method = "GET"
	}
	var body io.Reader
	if in.Body != "" && method != "GET" && method != "HEAD" {
		body = strings.NewReader(in.Body)
	}
	row := ReplayRow{TS: time.Now().UnixMilli(), Batch: batch, EventID: in.EventID, Method: method, URI: uri,
		Body: truncate(in.Body, 4000), BeforeAction: in.BeforeAction, BeforeStatus: in.BeforeStatus, Policy: policyTag()}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, cfg.WAFURL+uri, body)
	if err != nil {
		row.AfterAction, row.Verdict, row.Error = "ERROR", "ERROR", err.Error()
		return saveReplay(row)
	}
	for k, v := range in.Headers {
		if skipReplayHeaders[strings.ToLower(k)] {
			continue
		}
		if strings.EqualFold(k, "Host") {
			req.Host = v
			continue
		}
		req.Header.Set(k, v)
	}
	if in.Body != "" && req.Header.Get("Content-Type") == "" {
		if strings.HasPrefix(strings.TrimSpace(in.Body), "{") {
			req.Header.Set("Content-Type", "application/json")
		} else {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
	}
	req.Header.Set("X-WAF-Replay", "1")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	t0 := time.Now()
	resp, err := client.Do(req)
	row.LatencyMS = float64(time.Since(t0).Microseconds()) / 1000.0
	if err != nil {
		row.AfterAction, row.Verdict, row.Error = "ERROR", "ERROR", err.Error()
		return saveReplay(row)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	row.AfterStatus = resp.StatusCode
	if resp.StatusCode == 403 || resp.StatusCode == 429 {
		row.AfterAction = "BLOCK"
		row.Verdict = "BLOCKED"
	} else {
		row.AfterAction = "PASS"
		row.Verdict = "PASSED"
	}
	return saveReplay(row)
}

func saveReplay(r ReplayRow) ReplayRow {
	res, err := db.Exec(`INSERT INTO replays(ts,batch,event_id,method,uri,body,before_action,before_status,after_action,after_status,verdict,latency_ms,policy,error)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, r.TS, r.Batch, r.EventID, r.Method, r.URI, r.Body, r.BeforeAction, r.BeforeStatus,
		r.AfterAction, r.AfterStatus, r.Verdict, r.LatencyMS, r.Policy, r.Error)
	if err == nil {
		r.ID, _ = res.LastInsertId()
	}
	return r
}

func replayEvents(ids []int64, batch string) []ReplayRow {
	out := []ReplayRow{}
	for _, id := range ids {
		var in replayInput
		var hdrs string
		err := db.QueryRow(`SELECT id,method,uri,req_body,req_headers,action,status FROM events WHERE id=?`, id).
			Scan(&in.EventID, &in.Method, &in.URI, &in.Body, &hdrs, &in.BeforeAction, &in.BeforeStatus)
		if err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(hdrs), &in.Headers)
		out = append(out, doReplay(in, batch))
	}
	return out
}

// ---- automatic bans + IP list expiry ---------------------------------------

func runAutoBan(ctx context.Context) {
	t := time.NewTicker(10 * time.Second)
	defer t.Stop()
	ipListSig.Store(currentIPSig())
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		p := loadPolicy()
		now := time.Now()
		added := 0
		for _, r := range p.RateLimits {
			if !r.Enabled || !r.BanEnabled {
				continue
			}
			since := now.Add(-time.Duration(r.BanWindowMin) * time.Minute).UnixMilli()
			rows, err := db.Query(`SELECT ip, COUNT(*) FROM rl_hits WHERE rule=? AND ts>=? GROUP BY ip HAVING COUNT(*)>=?`, r.ID, since, r.BanCount)
			if err != nil {
				continue
			}
			var ips []string
			for rows.Next() {
				var ip string
				var n int
				if rows.Scan(&ip, &n) == nil {
					ips = append(ips, ip)
				}
			}
			rows.Close()
			for _, ip := range ips {
				if isListed("deny", ip) || isListed("allow", ip) {
					continue
				}
				exp := now.Add(time.Duration(r.BanMinutes) * time.Minute).UnixMilli()
				_, err := db.Exec(`INSERT OR IGNORE INTO ip_list(kind,cidr,country,reason,source,expires_at,created_at) VALUES('deny',?,?,?,?,?,?)`,
					ip, countryOf(ip), "Rate limit: "+r.Name, "auto", exp, now.UnixMilli())
				if err == nil {
					added++
				}
			}
		}
		cur := currentIPSig()
		if prev, _ := ipListSig.Load().(string); cur != prev {
			ipListSig.Store(cur)
			if added > 0 {
				l := label("hist.autoban", "n", fmt.Sprint(added))
				applyPolicy(p, &l)
			} else {
				applyPolicy(p, nil)
			}
		}
	}
}

var ipListSig atomic.Value

func currentIPSig() string {
	return strings.Join(activeIPs("deny"), ",") + "|" + strings.Join(activeIPs("allow"), ",")
}

func isListed(kind, ip string) bool {
	var n int
	_ = db.QueryRow(`SELECT COUNT(*) FROM ip_list WHERE kind=? AND cidr=? AND (expires_at=0 OR expires_at>?)`, kind, ip, time.Now().UnixMilli()).Scan(&n)
	return n > 0
}
