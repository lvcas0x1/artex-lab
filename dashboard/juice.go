package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
)

type juiceChallenge struct {
	ID          int     `json:"id"`
	Key         string  `json:"key"`
	Name        string  `json:"name"`
	Category    string  `json:"category"`
	Tags        *string `json:"tags"`
	Description string  `json:"description"`
	Difficulty  int     `json:"difficulty"`
	Hint        *string `json:"hint"`
	Solved      bool    `json:"solved"`
	DisabledEnv *string `json:"disabledEnv"`
	UpdatedAt   string  `json:"updatedAt"`
}

var (
	juiceMu       sync.RWMutex
	juiceOK       bool
	juiceLastSync time.Time
	juiceErr      string
	juiceSyncNow  = make(chan struct{}, 1)
)

func runJuicePoller(ctx context.Context) {
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	syncJuice()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-juiceSyncNow:
		}
		syncJuice()
	}
}

func syncJuice() {
	client := &http.Client{Timeout: 6 * time.Second}
	resp, err := client.Get(cfg.JuiceURL + "/api/Challenges/")
	if err != nil {
		setJuiceState(false, err.Error())
		return
	}
	defer resp.Body.Close()
	var body struct {
		Data []juiceChallenge `json:"data"`
	}
	if resp.StatusCode != 200 {
		setJuiceState(false, fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		setJuiceState(false, err.Error())
		return
	}
	now := time.Now().UnixMilli()
	tx, err := db.Begin()
	if err != nil {
		return
	}
	for _, c := range body.Data {
		var prevSolved, prevAt int64
		_ = tx.QueryRow(`SELECT solved, solved_at FROM challenges WHERE key=?`, c.Key).Scan(&prevSolved, &prevAt)
		solvedAt := prevAt
		if c.Solved && prevSolved == 0 {
			solvedAt = now
			if t, err := time.Parse(time.RFC3339Nano, c.UpdatedAt); err == nil && t.UnixMilli() <= now {
				solvedAt = t.UnixMilli()
			}
		}
		if !c.Solved {
			solvedAt = 0
		}
		solved := 0
		if c.Solved {
			solved = 1
		}
		_, _ = tx.Exec(`INSERT INTO challenges(id,key,name,category,difficulty,description,hint,tags,disabled,solved,solved_at,updated_at)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
			ON CONFLICT(key) DO UPDATE SET id=excluded.id,name=excluded.name,category=excluded.category,difficulty=excluded.difficulty,
			description=excluded.description,hint=excluded.hint,tags=excluded.tags,disabled=excluded.disabled,
			solved=excluded.solved,solved_at=excluded.solved_at,updated_at=excluded.updated_at`,
			c.ID, c.Key, c.Name, c.Category, c.Difficulty, c.Description, deref(c.Hint), deref(c.Tags), deref(c.DisabledEnv), solved, solvedAt, now)
	}
	_ = tx.Commit()
	setJuiceState(true, "")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func setJuiceState(ok bool, errStr string) {
	juiceMu.Lock()
	juiceOK = ok
	juiceErr = errStr
	if ok {
		juiceLastSync = time.Now()
	}
	juiceMu.Unlock()
}

// ---- WAF correlation -----------------------------------------------------

// Category classification from the defender's point of view.
func defenseClass(category string) string {
	switch category {
	case "Injection", "XSS", "XXE", "Insecure Deserialization":
		return "waf"
	case "Broken Anti Automation":
		return "ratelimit"
	}
	return "app"
}

// Ruleset families relevant to each Juice Shop category.
var categoryPrefixes = map[string][]string{
	"Injection":                {"942", "932", "934", "933"},
	"XSS":                      {"941"},
	"XXE":                      {"930", "920", "934"},
	"Insecure Deserialization": {"934", "944", "932"},
	"Improper Input Validation": {"920", "942", "934"},
	"Broken Access Control":    {"930", "920"},
	"Sensitive Data Exposure":  {"930", "920", "950"},
	"Vulnerable Components":    {"934", "932", "944"},
}

// Known request paths of popular challenges, used to count attempts on
// unsolved challenges. Keys follow Juice Shop's challenge keys.
var challengePaths = map[string]*regexp.Regexp{
	"loginAdminChallenge":        regexp.MustCompile(`^/rest/user/login`),
	"loginJimChallenge":          regexp.MustCompile(`^/rest/user/login`),
	"loginBenderChallenge":       regexp.MustCompile(`^/rest/user/login`),
	"ghostLoginChallenge":        regexp.MustCompile(`^/rest/user/login`),
	"ephemeralAccountantChallenge": regexp.MustCompile(`^/rest/user/login`),
	"unionSqlInjectionChallenge": regexp.MustCompile(`^/rest/products/search`),
	"dbSchemaChallenge":          regexp.MustCompile(`^/rest/products/search`),
	"christmasSpecialChallenge":  regexp.MustCompile(`^/rest/products/search|^/api/BasketItems`),
	"localXssChallenge":          regexp.MustCompile(`search|q=`),
	"reflectedXssChallenge":      regexp.MustCompile(`track-order|/rest/track-order`),
	"persistedXssUserChallenge":  regexp.MustCompile(`^/api/Users`),
	"persistedXssFeedbackChallenge": regexp.MustCompile(`^/api/Feedbacks`),
	"restfulXssChallenge":        regexp.MustCompile(`^/api/Products`),
	"httpHeaderXssChallenge":     regexp.MustCompile(`^/rest/saveLoginIp`),
	"usernameXssChallenge":       regexp.MustCompile(`^/profile`),
	"noSqlCommandChallenge":      regexp.MustCompile(`^/rest/products/.*/reviews`),
	"noSqlReviewsChallenge":      regexp.MustCompile(`^/rest/products/reviews`),
	"noSqlOrdersChallenge":       regexp.MustCompile(`^/rest/track-order`),
	"xxeFileDisclosureChallenge": regexp.MustCompile(`^/file-upload`),
	"xxeDosChallenge":            regexp.MustCompile(`^/file-upload`),
	"rceChallenge":               regexp.MustCompile(`^/b2b/v2/orders`),
	"rceOccupyChallenge":         regexp.MustCompile(`^/b2b/v2/orders`),
	"directoryListingChallenge":  regexp.MustCompile(`^/ftp`),
	"forgottenDevBackupChallenge": regexp.MustCompile(`^/ftp`),
	"forgottenBackupChallenge":   regexp.MustCompile(`^/ftp`),
	"nullByteChallenge":          regexp.MustCompile(`^/ftp`),
	"easterEggLevelOneChallenge": regexp.MustCompile(`^/ftp`),
	"captchaBypassChallenge":     regexp.MustCompile(`^/api/Feedbacks`),
	"zeroStarsChallenge":         regexp.MustCompile(`^/api/Feedbacks`),
	"basketAccessChallenge":      regexp.MustCompile(`^/rest/basket/`),
	"adminSectionChallenge":      regexp.MustCompile(`administration`),
	"redirectChallenge":          regexp.MustCompile(`^/redirect`),
	"redirectCryptoCurrencyChallenge": regexp.MustCompile(`^/redirect`),
	"ssrfChallenge":              regexp.MustCompile(`^/profile/image/url`),
	"sstiChallenge":              regexp.MustCompile(`^/profile`),
	"loginSupportChallenge":      regexp.MustCompile(`^/rest/user/login`),
	"weakPasswordChallenge":      regexp.MustCompile(`^/rest/user/login`),
	"resetPasswordJimChallenge":  regexp.MustCompile(`^/rest/user/reset-password`),
	"resetPasswordBenderChallenge": regexp.MustCompile(`^/rest/user/reset-password`),
	"jwtUnsignedChallenge":       regexp.MustCompile(`^/rest/`),
	"accessLogDisclosureChallenge": regexp.MustCompile(`^/support/logs`),
	"exposedMetricsChallenge":    regexp.MustCompile(`^/metrics`),
}

var tagRe = regexp.MustCompile(`<[^>]*>`)

func stripTags(s string) string {
	s = tagRe.ReplaceAllString(s, "")
	r := strings.NewReplacer("&quot;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">", "&amp;", "&")
	return r.Replace(s)
}
