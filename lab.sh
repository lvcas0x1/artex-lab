#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "$0")" && pwd)"
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$PATH"

LIVE_SCRIPT="$DIR/reports/live_monitor.py"
LIVE_HTML="$DIR/reports/live-timeline-report.html"
LIVE_STATE="$DIR/reports/live_timeline_state.json"
LIVE_PID_FILE="$DIR/logs/live-report.pid"
LIVE_LOG_FILE="$DIR/logs/live-report.log"
LIVE_PORT="${LIVE_REPORT_PORT:-8082}"
LIVE_URL="http://127.0.0.1:${LIVE_PORT}"

BOLD='\033[1m'
DIM='\033[2m'
CYAN='\033[36m'
GREEN='\033[32m'
YELLOW='\033[33m'
RESET='\033[0m'

ensure_pg() {
  if ! docker ps --format '{{.Names}}' | grep -qx "artex-pg"; then
    if docker ps -a --format '{{.Names}}' | grep -qx "artex-pg"; then
      echo "[lab] Starting existing PostgreSQL container (artex-pg)..."
      docker start artex-pg >/dev/null
    else
      echo "[lab] Creating PostgreSQL container (artex-pg on 127.0.0.1:5433)..."
      docker volume create artex_pgdata >/dev/null
      docker run -d --name artex-pg --restart unless-stopped \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD=artex -e POSTGRES_DB=artex \
        -p 127.0.0.1:5433:5432 -v artex_pgdata:/var/lib/postgresql/data \
        postgres:16-alpine >/dev/null
    fi
  fi
  for _ in $(seq 1 30); do
    if docker exec artex-pg pg_isready -U artex -d artex >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "[lab] Warning: PostgreSQL did not become ready within 30s" >&2
  return 1
}

ensure_log_dirs() {
  mkdir -p "$DIR/logs/nginx" "$DIR/logs/modsec" "$DIR/waf-config"
  chmod 777 "$DIR/logs/nginx" "$DIR/logs/modsec" "$DIR/waf-config"
}

cleanup_legacy() {
  for c in waf-lab-playwright waf-lab-modsec waf-lab-juice-shop playwright-mcp juice-shop; do
    if docker ps -a --format '{{.Names}}' | grep -qx "$c"; then
      echo "[lab] Removing old container: $c"
      docker rm -f "$c" >/dev/null
    fi
  done
}

start_artex_bg() {
  local code
  code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/auth/status || true)"
  if [ "$code" = "200" ]; then
    echo "[lab] ARTEX is already running on :8787"
    return 0
  fi
  echo "[lab] Starting ARTEX server in background (:8787)..."
  mkdir -p "$DIR/logs"
  nohup "$DIR/artex/start.sh" >"$DIR/logs/artex.log" 2>&1 </dev/null &
  echo $! >"$DIR/logs/artex.pid"
  for _ in $(seq 1 30); do
    code="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:8787/api/auth/status || true)"
    if [ "$code" = "200" ]; then
      return 0
    fi
    sleep 1
  done
  echo "[lab] Warning: ARTEX did not respond 200 on :8787 within 30s (check $DIR/logs/artex.log)" >&2
  return 1
}

stop_artex_bg() {
  if [ -f "$DIR/logs/artex.pid" ]; then
    local pid
    pid="$(cat "$DIR/logs/artex.pid" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
    rm -f "$DIR/logs/artex.pid"
  fi
  pkill -f "$DIR/artex/start.sh" 2>/dev/null || true
  local listen_pid
  listen_pid="$(lsof -ti :8787 -sTCP:LISTEN 2>/dev/null || true)"
  if [ -n "$listen_pid" ]; then
    kill -TERM $listen_pid 2>/dev/null || true
  fi
  pkill -x artex 2>/dev/null || true
}

live_report_pid() {
  if [ -f "$LIVE_PID_FILE" ]; then
    local pid
    pid="$(cat "$LIVE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      echo "$pid"
      return 0
    fi
  fi
  pgrep -f "$LIVE_SCRIPT" 2>/dev/null | head -n 1 || true
}

start_live_report() {
  if [ ! -f "$LIVE_SCRIPT" ]; then
    echo "[lab] Warning: Live Report script not found at $LIVE_SCRIPT" >&2
    return 1
  fi
  local pid
  pid="$(live_report_pid)"
  if [ -n "$pid" ]; then
    echo "[lab] Live Report monitor is already running (PID $pid)"
    return 0
  fi
  echo "[lab] Starting Live Report monitor in background..."
  mkdir -p "$DIR/logs" "$DIR/reports"
  nohup python3 "$LIVE_SCRIPT" >"$LIVE_LOG_FILE" 2>&1 </dev/null &
  pid=$!
  echo "$pid" >"$LIVE_PID_FILE"
  for _ in $(seq 1 10); do
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "[lab] Warning: Live Report exited immediately (check $LIVE_LOG_FILE)" >&2
      rm -f "$LIVE_PID_FILE"
      return 1
    fi
    if [ -f "$LIVE_HTML" ] && [ "$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' "$LIVE_URL/" || true)" = "200" ]; then
      echo "[lab] Live Report ready (PID $pid): $LIVE_URL  (Slides: $LIVE_URL/slides)"
      return 0
    fi
    sleep 1
  done
  echo "[lab] Live Report started (PID $pid): $LIVE_URL"
}

stop_live_report() {
  local stopped=0
  if [ -f "$LIVE_PID_FILE" ]; then
    local pid
    pid="$(cat "$LIVE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
      stopped=1
    fi
    rm -f "$LIVE_PID_FILE"
  fi
  if pkill -f "$LIVE_SCRIPT" 2>/dev/null; then
    stopped=1
  fi
  if [ "$stopped" -eq 1 ]; then
    sleep 1
    echo "[lab] Live Report monitor stopped."
  fi
}

cmd_report() {
  local sub="${1:-status}"
  case "$sub" in
    start)
      start_live_report
      ;;
    stop)
      if [ -z "$(live_report_pid)" ]; then
        echo "[lab] Live Report monitor is not running."
      else
        stop_live_report
      fi
      ;;
    restart)
      stop_live_report
      start_live_report
      ;;
    reset)
      stop_live_report
      rm -f "$LIVE_STATE"
      echo "[lab] Cleared Live Report baseline state ($LIVE_STATE)."
      start_live_report
      ;;
    status)
      local pid
      pid="$(live_report_pid)"
      if [ -n "$pid" ]; then
        printf "Live Report Monitor   : ${GREEN}Running${RESET} (PID %s)\n" "$pid"
        printf "Live Report URL       : %s\n" "$LIVE_URL"
        printf "Analysis Slides URL   : %s/slides\n" "$LIVE_URL"
      else
        printf "Live Report Monitor   : ${YELLOW}Stopped${RESET}\n"
        printf "Live Report File      : file://%s\n" "$LIVE_HTML"
      fi
      printf "Report HTML Path      : %s\n" "$LIVE_HTML"
      if [ -f "$LIVE_HTML" ]; then
        ls -lh "$LIVE_HTML" | awk '{printf "HTML Size / Updated   : %s (%s %s %s)\n", $5, $6, $7, $8}'
      else
        echo "HTML Size / Updated   : (not generated yet)"
      fi
      printf "Baseline State File   : %s (%s)\n" "$LIVE_STATE" "$([ -f "$LIVE_STATE" ] && echo present || echo none)"
      printf "Monitor Log           : %s\n" "$LIVE_LOG_FILE"
      ;;
    open)
      local target=""
      if [ "$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' "$LIVE_URL/" || true)" = "200" ]; then
        target="$LIVE_URL"
      elif [ -f "$LIVE_HTML" ]; then
        target="$LIVE_HTML"
      else
        echo "[lab] Report not ready yet. Run './lab.sh report start' first." >&2
        exit 1
      fi
      if command -v open >/dev/null 2>&1; then
        open "$target"
      elif command -v xdg-open >/dev/null 2>&1; then
        xdg-open "$target"
      else
        echo "[lab] Open in browser: $target"
      fi
      ;;
    logs)
      if [ ! -f "$LIVE_LOG_FILE" ]; then
        echo "[lab] No log file yet at $LIVE_LOG_FILE (run './lab.sh report start' first)."
        exit 1
      fi
      tail -f "$LIVE_LOG_FILE"
      ;;
    *)
      echo "Usage: $0 report {start|stop|restart|reset|status|open|logs}"
      echo ""
      echo "  start   : Start Live Report background monitor (updates every 10s)"
      echo "  stop    : Stop Live Report background monitor"
      echo "  restart : Restart monitor (keeps current baseline state)"
      echo "  reset   : Stop, clear baseline state (live_timeline_state.json), and start fresh"
      echo "  status  : Show monitor status, PID, and HTML file info"
      echo "  open    : Open reports/live-timeline-report.html in default browser"
      echo "  logs    : Tail Live Report monitor logs (logs/live-report.log)"
      exit 1
      ;;
  esac
}

cli_probe() {
  local name="$1" bin="$2" install_hint="$3"
  local path ver
  if path="$(command -v "$bin" 2>/dev/null)"; then
    ver="$("$bin" --version 2>/dev/null | head -n 1 || true)"
    printf "  %-16s ${GREEN}INSTALLED${RESET}  %s %s\n" "$name" "$path" "${ver:+($ver)}"
  else
    printf "  %-16s ${YELLOW}NOT FOUND${RESET}  (%s)\n" "$name" "$install_hint"
  fi
}

print_summary() {
  local auth_json initialized waf_mode artex_pid live_pid
  auth_json="$(curl -s --max-time 2 http://127.0.0.1:8787/api/auth/status 2>/dev/null || echo '{}')"
  initialized="$(echo "$auth_json" | grep -o '"initialized":true' || true)"
  waf_mode="$(curl -s --max-time 2 http://127.0.0.1:8081/api/policy 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("effective_mode","Count"))' 2>/dev/null || echo "${MODSEC_RULE_ENGINE:-DetectionOnly}")"
  artex_pid="$(lsof -ti :8787 -sTCP:LISTEN 2>/dev/null | head -n 1 || pgrep -x artex | head -n 1 || true)"
  live_pid="$(live_report_pid)"

  echo ""
  printf "${BOLD}${CYAN}========================================================================${RESET}\n"
  printf "${BOLD}${CYAN}  ARTEX Pentest + ModSecurity WAF Lab — READY${RESET}\n"
  printf "${BOLD}${CYAN}========================================================================${RESET}\n"
  echo ""

  printf "${BOLD}[1] Containers & Local Services${RESET}\n"
  docker ps --filter "name=^(artex-pg|artex-lab-)" \
    --format "table {{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}" | sed 's/^/  /'
  if [ -n "$artex_pid" ]; then
    printf "  %-24s %-28s ${GREEN}Running (PID %s)${RESET}  127.0.0.1:8787\n" "artex (local binary)" "$DIR/artex/artex" "$artex_pid"
  else
    printf "  %-24s %-28s ${YELLOW}Stopped${RESET}\n" "artex (local binary)" "$DIR/artex/artex"
  fi
  if [ -n "$live_pid" ]; then
    printf "  %-24s %-28s ${GREEN}Running (PID %s)${RESET}  127.0.0.1:%s\n" "live-report (python3)" "reports/live_monitor.py" "$live_pid" "$LIVE_PORT"
  else
    printf "  %-24s %-28s ${YELLOW}Stopped${RESET}\n" "live-report (python3)" "reports/live_monitor.py"
  fi
  echo ""

  printf "${BOLD}[2] Dashboards & Endpoints${RESET}\n"
  printf "  ${GREEN}ARTEX Web UI${RESET}        : http://127.0.0.1:8787\n"
  printf "                        ${DIM}(Default UI: English / Switch EN・日本語・中文 in top-right)${RESET}\n"
  printf "  ${GREEN}WAF Dashboard${RESET}       : http://127.0.0.1:8081\n"
  printf "                        ${DIM}(Current WAF mode: %s | Paranoia: %s | Live toggle Block <-> Count Only)${RESET}\n" "$waf_mode" "${PARANOIA:-1}"
  printf "  ${GREEN}Target (via WAF)${RESET}    : http://127.0.0.1:8080  ${DIM}(OWASP Juice Shop behind ModSecurity CRS)${RESET}\n"
  printf "  ${GREEN}Playwright MCP${RESET}      : http://127.0.0.1:8931/mcp\n"
  printf "  ${GREEN}PostgreSQL${RESET}          : 127.0.0.1:5433  ${DIM}(user=artex / password=artex / db=artex)${RESET}\n"
  printf "  ${GREEN}Live Report${RESET}         : %s  ${DIM}(10s auto-refresh | ./lab.sh report open)${RESET}\n" "$LIVE_URL"
  printf "  ${GREEN}Analysis Slides${RESET}     : %s/slides  ${DIM}(Red & Blue Team HTML Deck)${RESET}\n" "$LIVE_URL"
  printf "  ${GREEN}ARTEX Server Log${RESET}    : %s/logs/artex.log\n" "$DIR"
  echo ""

  printf "${BOLD}[3] Local CLI Subscriptions Detected${RESET}\n"
  cli_probe "Claude Code"    "claude" "npm i -g @anthropic-ai/claude-code && claude login"
  cli_probe "Codex CLI"      "codex"  "npm i -g @openai/codex && codex login"
  cli_probe "Gemini CLI"     "gemini" "npm i -g @google/gemini-cli && gemini"
  cli_probe "Grok Build CLI" "grok"   "curl -fsSL https://grok.com/install.sh | sh && grok login"
  echo ""

  printf "${BOLD}[4] Default Setup & Quick-Start Guide${RESET}\n"
  if [ -z "$initialized" ]; then
    echo "  1. Open http://127.0.0.1:8787 -> Initial Setup: create an admin password (8+ chars)."
  else
    echo "  1. Open http://127.0.0.1:8787 -> Sign in with your configured ARTEX password."
  fi
  echo "     - Language switcher (EN / 日本語 / 中文) is in the top-right header (default: EN)."
  echo "  2. System -> LLM: Check the 4 Local CLI cards (Claude / Gemini / Codex / Grok),"
  echo "     add a profile (e.g. Claude Sonnet/Opus or Codex GPT-5.4) and set it as Default."
  echo "  3. System -> MCP (optional): Add Playwright MCP at http://127.0.0.1:8931/mcp"
  echo "     (Transport: Streamable HTTP) and enable browser visibility for Worker if needed."
  echo "  4. Workspace -> Tasks -> New Task:"
  echo "     - Target URL : http://127.0.0.1:8080"
  echo "     - Asset Scope: exact_ip = 127.0.0.1  (or fuzzy_url = http://127.0.0.1:8080)"
  echo "  5. Open http://127.0.0.1:8081 to monitor ModSecurity events in real time and switch"
  echo "     between Block (403) and Count Only (DetectionOnly) without restarting containers."
  echo ""

  printf "${BOLD}[5] Management Commands${RESET}\n"
  echo "  ./lab.sh status     : Check container health, endpoints & Juice Shop score"
  echo "  ./lab.sh logs       : Tail ARTEX server logs"
  echo "  ./lab.sh report ... : Manage Live Report {start|stop|restart|reset|status|open|logs}"
  echo "  ./lab.sh down       : Stop ARTEX + Live Report + WAF/Juice Shop containers (keeps ARTEX DB)"
  echo "  ./lab.sh down-all   : Stop EVERYTHING including PostgreSQL (keeps ARTEX DB)"
  echo "  ./lab.sh cleanup    : Stop & DELETE EVERYTHING (containers, volumes, logs, DB, caches)"
  echo "  ./lab.sh reset      : Wipe & recreate Juice Shop + WAF + Playwright MCP (~3s)"
  echo "  ./lab.sh reset-all  : Full factory reset (cleanup + fresh up)"
  printf "${BOLD}${CYAN}========================================================================${RESET}\n"
  echo ""
}

cmd_up() {
  cleanup_legacy
  ensure_pg
  ensure_log_dirs
  echo "[lab] Starting Juice Shop + ModSecurity CRS WAF (:8080, PARANOIA=${PARANOIA:-1}, DEFAULT=Count) + WAF Dashboard (:8081) + Playwright MCP (:8931)..."
  docker compose -f "$DIR/docker-compose.yml" up -d
  local ready=0
  for _ in $(seq 1 30); do
    local wcode dcode
    wcode="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/ || true)"
    dcode="$(curl -s --max-time 1 -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/ || true)"
    if [ "$wcode" = "200" ] && [ "$dcode" = "200" ]; then
      ready=1
      break
    fi
    sleep 1
  done
  if [ "$ready" -ne 1 ]; then
    echo "[lab] Warning: WAF (:8080) or Dashboard (:8081) did not return 200 within 30s" >&2
  fi
  start_artex_bg
  start_live_report || true
  print_summary
}

cmd_down() {
  echo "[lab] Stopping ARTEX, Live Report, and removing target/WAF/Playwright containers, network, volumes, and logs..."
  stop_live_report
  stop_artex_bg
  docker compose -f "$DIR/docker-compose.yml" down -v --remove-orphans
  rm -rf "$DIR/logs" "$DIR/waf-config"
  echo "[lab] Stopped ARTEX + Live Report and cleaned WAF lab state (artex-pg DB preserved)."
}

cmd_down_all() {
  cmd_down
  if docker ps -a --format '{{.Names}}' | grep -qx "artex-pg"; then
    echo "[lab] Stopping PostgreSQL container (artex-pg)..."
    docker stop artex-pg >/dev/null
  fi
  echo "[lab] All lab containers and local services are stopped."
}

cmd_cleanup() {
  echo "[lab] FULL CLEANUP: Stopping and deleting ALL containers, networks, volumes, logs, caches, and ARTEX DB..."
  stop_live_report
  stop_artex_bg
  docker compose -f "$DIR/docker-compose.yml" down -v --remove-orphans
  cleanup_legacy
  docker rm -f artex-pg 2>/dev/null || true
  docker volume rm artex_pgdata artex-lab_waf-dashboard-data 2>/dev/null || true
  rm -rf "$DIR/logs" "$DIR/waf-config" "$DIR/artex/data" "$DIR/artex/jwt.key" "$LIVE_STATE"
  echo "[lab] Cleanup complete (0 containers, 0 volumes, all lab/ARTEX data & caches removed)."
}

cmd_reset() {
  cmd_down
  rm -f "$LIVE_STATE"
  cmd_up
}

cmd_reset_all() {
  cmd_cleanup
  cmd_up
}

cmd_artex() {
  ensure_pg
  stop_artex_bg
  cd "$DIR/artex"
  exec ./start.sh
}

cmd_logs() {
  if [ ! -f "$DIR/logs/artex.log" ]; then
    echo "[lab] No log file yet at $DIR/logs/artex.log (run './lab.sh up' first)."
    exit 1
  fi
  tail -f "$DIR/logs/artex.log"
}

cmd_status() {
  docker compose -f "$DIR/docker-compose.yml" ps
  echo "--- PostgreSQL ---"
  docker ps -a --filter "name=^/artex-pg$" --format "table {{.Names}}\t{{.Ports}}\t{{.Status}}"
  echo "--- Endpoint Checks ---"
  printf "ARTEX (:8787)         : "
  curl -s --max-time 2 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8787/api/auth/status || true
  printf "WAF (:8080)           : "
  curl -s --max-time 2 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8080/ || true
  printf "WAF Dashboard (:8081) : "
  curl -s --max-time 2 -o /dev/null -w '%{http_code}\n' http://127.0.0.1:8081/ || true
  printf "Juice Shop (:3000)    : "
  curl -s --max-time 1 -o /dev/null -w '%{http_code} (000=direct blocked OK)\n' http://127.0.0.1:3000/ || true
  printf "Playwright MCP (:8931): "
  curl -s --max-time 2 -o /dev/null -w '%{http_code}\n' -X POST http://127.0.0.1:8931/mcp \
    -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
    -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"check","version":"1"}}}' || true
  printf "Juice Shop solved     : "
  curl -s --max-time 2 http://127.0.0.1:8080/api/Challenges/ | python3 -c "import sys,json; d=json.load(sys.stdin)['data']; print(sum(1 for c in d if c['solved']), '/', len(d))" 2>/dev/null || echo "N/A"
  local live_pid
  live_pid="$(live_report_pid)"
  printf "Live Report (:%s)    : " "$LIVE_PORT"
  if [ -n "$live_pid" ]; then
    local lcode
    lcode="$(curl -s --max-time 2 -o /dev/null -w '%{http_code}' "$LIVE_URL/" || true)"
    printf "%s (PID %s | %s)\n" "$lcode" "$live_pid" "$LIVE_URL"
  else
    printf "Stopped\n"
  fi
  echo "--- WAF Logs ---"
  ls -lh "$DIR/logs/nginx" "$DIR/logs/modsec" 2>/dev/null || true
}

case "${1:-}" in
  up)        cmd_up ;;
  down)      cmd_down ;;
  down-all)  cmd_down_all ;;
  cleanup)   cmd_cleanup ;;
  reset)     cmd_reset ;;
  reset-all) cmd_reset_all ;;
  artex)     cmd_artex ;;
  report)    shift; cmd_report "${1:-status}" ;;
  logs)      cmd_logs ;;
  status)    cmd_status ;;
  *)
    echo "Usage: $0 {up|down|down-all|cleanup|reset|reset-all|artex|report|logs|status}"
    echo ""
    echo "  up        : Start ALL services (PostgreSQL + Juice Shop + WAF + WAF Dashboard + Playwright MCP + ARTEX + Live Report)"
    echo "  down      : Stop ARTEX + Live Report + delete WAF lab containers/volumes/logs (keeps artex-pg DB)"
    echo "  down-all  : Stop EVERYTHING including artex-pg (keeps artex-pg DB settings)"
    echo "  cleanup   : Stop & DELETE EVERYTHING (all containers, volumes, logs, caches, artex-pg DB, artex/data, jwt.key, report state)"
    echo "  reset     : Cleanly wipe & recreate Juice Shop + WAF + Playwright MCP + ARTEX + Live Report"
    echo "  reset-all : Factory reset EVERYTHING (cleanup + fresh up)"
    echo "  artex     : Run ARTEX in the foreground (interactive terminal logs)"
    echo "  report    : Manage Live Report monitor {start|stop|restart|reset|status|open|logs}"
    echo "  logs      : Tail background ARTEX logs (logs/artex.log)"
    echo "  status    : Show container & endpoint health"
    echo ""
    echo "Env overrides: PARANOIA=1|2|3|4  MODSEC_RULE_ENGINE=on|DetectionOnly"
    exit 1
    ;;
esac
