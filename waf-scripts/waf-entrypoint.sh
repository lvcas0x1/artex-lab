#!/bin/sh
# WAF container entrypoint (owasp/modsecurity-crs:nginx).
#
# The WAF dashboard never touches nginx directly. It writes candidate config
# files into /waf-config and bumps /waf-config/revision; this script validates
# them with `nginx -t`, reloads nginx on success, rolls back on failure, and
# reports the outcome in /waf-config/applied.json.
#
# Files (all optional, written by the dashboard):
#   override.conf          -> /etc/modsecurity.d/modsecurity-override.conf   (engine, audit, body limit)
#   before-crs.conf        -> CRS plugin *-before.conf  (PL, thresholds, IP lists, GeoIP, custom rules)
#   after-crs.conf         -> CRS plugin *-after.conf   (per-ruleset Count/Block, finalizers)
#   nginx-http.conf        -> /etc/nginx/conf.d/00-artex-http.conf          (limit_req zones, log formats)
#   nginx-locations.conf   -> /etc/nginx/artex-locations.conf               (rate-limited locations)
#   revision               -> bump to apply
#   check/<same names> + check/request -> syntax check only, result in check/result.json
#   reload-request         -> bump to force `nginx -s reload`
set -eu

CONFIG_DIR="/waf-config"
CHECK_DIR="$CONFIG_DIR/check"
CATALOG_FILE="$CONFIG_DIR/rulesets-catalog.json"
REV_FILE="$CONFIG_DIR/revision"
APPLIED_FILE="$CONFIG_DIR/applied.json"
STATUS_FILE="$CONFIG_DIR/waf-status.json"
CHECK_REQ="$CHECK_DIR/request"
CHECK_RESULT="$CHECK_DIR/result.json"
RELOAD_REQ="$CONFIG_DIR/reload-request"

LOCATIONS_DST="/etc/nginx/artex-locations.conf"
DEFAULT_CONF="/etc/nginx/conf.d/default.conf"

INIT_MODE="${MODSEC_RULE_ENGINE:-DetectionOnly}"

# name|destination pairs managed by this script
PAIRS="override.conf|/etc/modsecurity.d/modsecurity-override.conf
before-crs.conf|/etc/modsecurity.d/owasp-crs/plugins/z-artex-before.conf
after-crs.conf|/etc/modsecurity.d/owasp-crs/plugins/z-artex-after.conf
nginx-http.conf|/etc/nginx/conf.d/00-artex-http.conf
nginx-locations.conf|$LOCATIONS_DST"

mkdir -p "$CONFIG_DIR" "$CHECK_DIR" "$CONFIG_DIR/geoip"
rm -f /etc/nginx/conf.d/zz-artex-http.conf

json_escape() {
  printf '%s' "$1" | tr '\r\n\t' '   ' | sed 's/\\/\\\\/g; s/"/\\"/g' | cut -c1-600
}

default_content() {
  case "$1" in
    override.conf)
      case "$INIT_MODE" in
        on|On|ON) printf 'SecRuleEngine On\n' ;;
        *)        printf 'SecRuleEngine DetectionOnly\n' ;;
      esac
      ;;
    after-crs.conf)
      cat <<'EOF'
SecRuleRemoveById 949110 949111 959100
SecRule TX:DETECTION_INBOUND_ANOMALY_SCORE "@gt 0" "id:199990,phase:2,pass,nolog,ctl:auditEngine=On"
SecRule TX:DETECTION_OUTBOUND_ANOMALY_SCORE "@gt 0" "id:199991,phase:4,pass,nolog,ctl:auditEngine=On"
EOF
      ;;
    *) : ;;
  esac
}

# Scan the installed OWASP CRS rule files and export rulesets-catalog.json
# (every rule id with its message and severity, plus component versions).
generate_catalog() {
  tmp="$CATALOG_FILE.tmp"
  crs_ver="$(grep -rhoE "ver:'OWASP_CRS/[0-9]+\.[0-9]+\.[0-9]+" /etc/modsecurity.d/owasp-crs/rules/ 2>/dev/null | head -n 1 | sed 's|.*/||' || true)"
  ngx_ver="$(nginx -v 2>&1 | sed -n 's|.*nginx/\([0-9.]*\).*|\1|p')"
  msc_ver="$(ls /usr/local/modsecurity/lib/libmodsecurity.so.3.* 2>/dev/null | sed -n 's|.*\.so\.\(3\.[0-9.]*\)$|\1|p' | sort -V | tail -n 1)"
  geo_ok="false"
  if ldd /usr/local/modsecurity/lib/libmodsecurity.so.3 2>/dev/null | grep -q maxminddb; then geo_ok="true"; fi
  {
    printf '{"crs_version":"%s","nginx_version":"%s","modsec_version":"%s","geoip_supported":%s,"rulesets":[' \
      "$crs_ver" "$ngx_ver" "$msc_ver" "$geo_ok"
    first=1
    for f in /etc/modsecurity.d/owasp-crs/rules/REQUEST-9*.conf /etc/modsecurity.d/owasp-crs/rules/RESPONSE-95*.conf; do
      [ -f "$f" ] || continue
      base="$(basename "$f")"
      prefix="$(printf '%s' "$base" | sed -n 's/^[A-Z]*-\([0-9][0-9][0-9]\)-.*/\1/p')"
      [ -n "$prefix" ] || continue
      case "$prefix" in
        900|901|905|949|959|980|999) continue ;;
      esac
      dir="inbound"
      case "$base" in
        RESPONSE-*) dir="outbound" ;;
      esac
      rules="$(awk '
        BEGIN { rid=""; msg=""; sev=""; n=0; printf "[" }
        /^[[:space:]]*#/ { next }
        {
          if (match($0, /id:[0-9]+/)) {
            if (rid != "" && msg != "") { emit() }
            rid = substr($0, RSTART+3, RLENGTH-3); msg=""; sev=""
          }
          if (match($0, /msg:\x27[^\x27]*\x27/)) {
            msg = substr($0, RSTART+5, RLENGTH-6)
          } else if (match($0, /msg:"[^"]*"/)) {
            msg = substr($0, RSTART+5, RLENGTH-6)
          }
          if (match($0, /severity:\x27?[A-Z]+/)) {
            s = substr($0, RSTART+9, RLENGTH-9); gsub(/\x27/, "", s); sev = s
          }
        }
        function emit() {
          gsub(/\\/, "\\\\", msg); gsub(/"/, "\\\"", msg)
          if (n > 0) printf ","
          printf "{\"id\":\"%s\",\"msg\":\"%s\",\"sev\":\"%s\"}", rid, msg, sev
          n++; rid=""; msg=""; sev=""
        }
        END { if (rid != "" && msg != "") { emit() } printf "]" }
      ' "$f" 2>/dev/null || echo '[]')"
      cnt="$(printf '%s' "$rules" | grep -o '"id":' | wc -l | tr -d ' ')"
      if [ "$first" -eq 0 ]; then printf ','; fi
      first=0
      printf '{"prefix":"%s","file":"%s","direction":"%s","rule_count":%s,"rules":%s}' \
        "$prefix" "$base" "$dir" "$cnt" "$rules"
    done
    printf ']}\n'
  } > "$tmp"
  mv "$tmp" "$CATALOG_FILE"
}

write_status() {
  # $1 = ok|error, $2 = message
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  pid_ok="false"
  if [ -f /tmp/nginx.pid ] && kill -0 "$(cat /tmp/nginx.pid 2>/dev/null)" 2>/dev/null; then pid_ok="true"; fi
  printf '{"nginx_running":%s,"last_event":"%s","message":"%s","at":"%s"}\n' \
    "$pid_ok" "$1" "$(json_escape "$2")" "$ts" > "$STATUS_FILE.tmp"
  mv "$STATUS_FILE.tmp" "$STATUS_FILE"
}

write_applied() {
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  printf '{"revision":"%s","ok":%s,"error":"%s","applied_at":"%s"}\n' "$1" "$2" "$(json_escape "$3")" "$ts" > "$APPLIED_FILE.tmp"
  mv "$APPLIED_FILE.tmp" "$APPLIED_FILE"
}

# Make the default server include the dashboard-managed locations file.
patch_default_conf() {
  [ -f "$LOCATIONS_DST" ] || : > "$LOCATIONS_DST"
  [ -f "$DEFAULT_CONF" ] || return 0
  if ! grep -q 'artex-locations.conf' "$DEFAULT_CONF"; then
    awk -v inc="    include $LOCATIONS_DST;" '
      !done && /^[[:space:]]*location \/ \{/ { print inc; done=1 }
      { print }
    ' "$DEFAULT_CONF" > "$DEFAULT_CONF.tmp" && cat "$DEFAULT_CONF.tmp" > "$DEFAULT_CONF" && rm -f "$DEFAULT_CONF.tmp"
  fi
}

backup_live() {
  echo "$PAIRS" | while IFS='|' read -r name dst; do
    bak="/tmp/artex-bak-$name"
    if [ -f "$dst" ]; then cp "$dst" "$bak"; else : > "$bak"; fi
  done
}

restore_live() {
  echo "$PAIRS" | while IFS='|' read -r name dst; do
    cp "/tmp/artex-bak-$name" "$dst"
  done
}

# install_from DIR: copy DIR/<name> onto each destination (fallback: live source, then default)
install_from() {
  src_dir="$1"
  echo "$PAIRS" | while IFS='|' read -r name dst; do
    if [ -f "$src_dir/$name" ]; then
      cp "$src_dir/$name" "$dst"
    elif [ -f "$CONFIG_DIR/$name" ]; then
      cp "$CONFIG_DIR/$name" "$dst"
    else
      default_content "$name" > "$dst"
    fi
  done
}

apply_config() {
  rev="$1"
  patch_default_conf
  backup_live
  install_from "$CONFIG_DIR"
  test_out="$(nginx -t 2>&1)" && test_rc=0 || test_rc=$?
  if [ "$test_rc" -ne 0 ]; then
    restore_live
    write_applied "$rev" "false" "$test_out"
    write_status "error" "nginx -t failed for revision $rev"
    return 1
  fi
  nginx -s reload 2>/dev/null || true
  sleep 0.6
  write_applied "$rev" "true" "$test_out"
  write_status "applied" "revision $rev"
  return 0
}

check_config() {
  id="$1"
  patch_default_conf
  backup_live
  install_from "$CHECK_DIR"
  test_out="$(nginx -t 2>&1)" && test_rc=0 || test_rc=$?
  restore_live
  ok="false"
  [ "$test_rc" -eq 0 ] && ok="true"
  printf '{"id":"%s","ok":%s,"output":"%s"}\n' "$id" "$ok" "$(json_escape "$test_out")" > "$CHECK_RESULT.tmp"
  mv "$CHECK_RESULT.tmp" "$CHECK_RESULT"
}

generate_catalog

for name in override.conf before-crs.conf after-crs.conf nginx-http.conf nginx-locations.conf; do
  if [ ! -f "$CONFIG_DIR/$name" ]; then
    default_content "$name" > "$CONFIG_DIR/$name"
  fi
done
[ -f "$REV_FILE" ] || printf '0\n' > "$REV_FILE"
[ -f "$RELOAD_REQ" ] || printf '0\n' > "$RELOAD_REQ"
: > "$LOCATIONS_DST"

(
  # wait until the stock entrypoint has rendered nginx config and started nginx
  for _ in $(seq 1 60); do
    [ -f /tmp/nginx.pid ] && [ -f "$DEFAULT_CONF" ] && break
    sleep 0.5
  done
  sleep 0.5
  generate_catalog
  cur_rev="$(tr -d ' \r\n' < "$REV_FILE" 2>/dev/null || echo 0)"
  apply_config "$cur_rev" || true
  last_rev="$cur_rev"
  last_check="$(tr -d ' \r\n' < "$CHECK_REQ" 2>/dev/null || echo "")"
  last_reload="$(tr -d ' \r\n' < "$RELOAD_REQ" 2>/dev/null || echo 0)"
  tick=0
  while true; do
    sleep 0.3
    nxt_rev="$(tr -d ' \r\n' < "$REV_FILE" 2>/dev/null || echo "$last_rev")"
    if [ -n "$nxt_rev" ] && [ "$nxt_rev" != "$last_rev" ]; then
      apply_config "$nxt_rev" || true
      last_rev="$nxt_rev"
    fi
    nxt_check="$(tr -d ' \r\n' < "$CHECK_REQ" 2>/dev/null || echo "")"
    if [ -n "$nxt_check" ] && [ "$nxt_check" != "$last_check" ]; then
      check_config "$nxt_check" || true
      last_check="$nxt_check"
    fi
    nxt_reload="$(tr -d ' \r\n' < "$RELOAD_REQ" 2>/dev/null || echo "$last_reload")"
    if [ -n "$nxt_reload" ] && [ "$nxt_reload" != "$last_reload" ]; then
      if nginx -t >/dev/null 2>&1 && nginx -s reload 2>/dev/null; then
        write_status "reloaded" "manual reload"
      else
        write_status "error" "manual reload failed"
      fi
      last_reload="$nxt_reload"
    fi
    tick=$((tick + 1))
    if [ "$tick" -ge 10 ]; then
      tick=0
      write_status "heartbeat" ""
    fi
  done
) &

exec /docker-entrypoint.sh nginx -g 'daemon off;'
