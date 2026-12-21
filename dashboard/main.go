// WAF Console: dashboard backend for the ModSecurity v3 + OWASP CRS v4 lab.
//
// It ingests the nginx access log and the ModSecurity JSON audit log into
// SQLite, renders WAF configuration files that the WAF container validates
// with `nginx -t` (see waf-scripts/waf-entrypoint.sh), replays attacks,
// tracks Juice Shop challenge progress and serves the static UI.
package main

import (
	"context"
	"embed"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed web
var webFS embed.FS

type Config struct {
	AccessLog    string
	AuditLog     string
	RateLimitLog string
	ConfigDir    string
	DataDir      string
	WAFURL       string
	JuiceURL     string
	JuicePublic  string
	Port         string
	InitParanoia int
	InitEngine   string
}

var cfg Config

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	cfg = Config{
		AccessLog:    env("WAF_ACCESS_LOG", "/logs/nginx/access.log"),
		AuditLog:     env("WAF_AUDIT_LOG", "/logs/modsec/audit.log"),
		RateLimitLog: env("WAF_RATELIMIT_LOG", "/logs/nginx/ratelimit.log"),
		ConfigDir:    env("WAF_CONFIG_DIR", "/waf-config"),
		DataDir:      env("DASHBOARD_DATA_DIR", "/data"),
		WAFURL:       strings.TrimRight(env("WAF_TARGET_URL", "http://waf:8080"), "/"),
		JuiceURL:     strings.TrimRight(env("JUICE_SHOP_URL", "http://juice-shop:3000"), "/"),
		JuicePublic:  strings.TrimRight(env("JUICE_SHOP_PUBLIC_URL", "http://127.0.0.1:8080"), "/"),
		Port:         env("DASHBOARD_PORT", "8081"),
		InitParanoia: clampInt(atoiDef(env("WAF_PARANOIA", "1"), 1), 1, 4),
		InitEngine:   env("WAF_RULE_ENGINE", "DetectionOnly"),
	}
	if err := os.MkdirAll(cfg.DataDir+"/reports", 0o755); err != nil {
		log.Fatalf("data dir: %v", err)
	}
	if err := openDB(cfg.DataDir + "/waf.db"); err != nil {
		log.Fatalf("db: %v", err)
	}
	initSelfIPs()
	loadGeoDB()
	loadCatalog()
	bootstrapPolicy()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go runIngest(ctx)
	go runJuicePoller(ctx)
	go runMaintenance(ctx)
	go runAutoBan(ctx)
	go runScheduler(ctx)

	mux := http.NewServeMux()
	registerAPI(mux)
	sub, _ := fs.Sub(webFS, "web")
	static := http.FileServer(http.FS(sub))
	mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/vendor/") {
			w.Header().Set("Cache-Control", "public, max-age=86400")
		} else {
			w.Header().Set("Cache-Control", "no-store")
		}
		static.ServeHTTP(w, r)
	}))

	srv := &http.Server{Addr: ":" + cfg.Port, Handler: logRequests(mux), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		log.Printf("WAF Console listening on :%s", cfg.Port)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http: %v", err)
		}
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	cancel()
	shutCtx, c2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer c2()
	_ = srv.Shutdown(shutCtx)
	db.Close()
}

func logRequests(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("panic %s %s: %v", r.Method, r.URL.Path, rec)
				http.Error(w, "internal error", 500)
			}
		}()
		h.ServeHTTP(w, r)
	})
}
