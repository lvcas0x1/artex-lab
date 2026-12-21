#!/usr/bin/env python3
"""
ARTEX + ModSecurity WAF + OWASP Juice Shop
Real-Time Unified Japanese Timeline HTML Report Generator (Light Theme)
"""
import html as html_mod
import json
import os
import re
import signal
import subprocess
import sys
import threading
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone, timedelta
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer

JST = timezone(timedelta(hours=9))
LAB_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPORTS_DIR = os.path.join(LAB_DIR, "reports")
STATE_FILE = os.path.join(REPORTS_DIR, "live_timeline_state.json")
HTML_OUT = os.path.join(REPORTS_DIR, "live-timeline-report.html")
AUDIT_LOG = os.path.join(LAB_DIR, "logs", "modsec", "audit.log")
ACCESS_LOG = os.path.join(LAB_DIR, "logs", "nginx", "access.log")

WAF_DASH_URL = "http://127.0.0.1:8081"
LIVE_PORT = int(os.environ.get("LIVE_REPORT_PORT", "8082"))
ENV = {**os.environ, "PATH": "/opt/homebrew/bin:/usr/local/bin:" + os.environ.get("PATH", "")}

# Claude Opus 4.6/4.7 API equivalent pricing ($ / 1M tokens)
PRICE_PER_M = {
    "opus": {"in": 5.0, "out": 25.0, "cache_r": 0.50, "cache_w": 6.25},
    "sonnet": {"in": 3.0, "out": 15.0, "cache_r": 0.30, "cache_w": 3.75},
    "haiku": {"in": 1.0, "out": 5.0, "cache_r": 0.10, "cache_w": 1.25},
    "gpt-5.4": {"in": 2.5, "out": 10.0, "cache_r": 0.625, "cache_w": 2.5},
}

WAF_DEFENSIBLE_CATS = {
    "Injection", "XSS", "XXE", "Improper Input Validation", "Insecure Deserialization",
}

MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

RULE_CATS = {
    "911": "Method Enforcement", "913": "Scanner Detection", "920": "Protocol Enforcement",
    "921": "Protocol Attack", "922": "Multipart Attack", "930": "LFI / Traversal",
    "931": "RFI", "932": "RCE / Command Injection", "933": "PHP Injection",
    "934": "Node.js / Generic Attack", "941": "XSS", "942": "SQL Injection",
    "943": "Session Fixation", "944": "Java Attack", "950": "Data Leakage",
    "951": "SQL Leakage", "955": "Web Shell",
}


def esc(s):
    return html_mod.escape(str(s if s is not None else ""))


def now_jst_str():
    return datetime.now(JST).strftime("%Y-%m-%d %H:%M:%S JST")


def epoch_to_jst(ep):
    if not ep:
        return "--:--:--"
    return datetime.fromtimestamp(ep, JST).strftime("%H:%M:%S")


def epoch_to_jst_full(ep):
    if not ep:
        return "--"
    return datetime.fromtimestamp(ep, JST).strftime("%Y-%m-%d %H:%M:%S")


def parse_pg_ts(ts_str):
    if not ts_str:
        return 0.0
    s = str(ts_str).strip().replace(" ", "T")
    try:
        # Normalize 1..6 fractional digits so Python 3.9/3.10 fromisoformat always succeeds
        s = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), s)
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        elif re.search(r"[+-]\d{2}$", s):
            s += ":00"
        return datetime.fromisoformat(s).timestamp()
    except Exception:
        return 0.0


def parse_modsec_ts(ts_str):
    # "Mon Dec 21 01:34:12 2026" (UTC in container)
    try:
        p = (ts_str or "").split()
        if len(p) >= 5:
            mo = MONTH_MAP.get(p[1], 1)
            d = int(p[2])
            hh, mm, ss = (int(x) for x in p[3].split(":"))
            y = int(p[4])
            return datetime(y, mo, d, hh, mm, ss, tzinfo=timezone.utc).timestamp()
    except Exception:
        pass
    return 0.0


def run_psql_json(sql):
    wrapped = f"SELECT COALESCE(json_agg(t), '[]'::json) FROM ({sql}) t;"
    try:
        out = subprocess.check_output(
            ["docker", "exec", "artex-pg", "psql", "-U", "artex", "-d", "artex", "-t", "-A", "-c", wrapped],
            env=ENV, stderr=subprocess.DEVNULL, timeout=8,
        ).decode("utf-8", "replace").strip()
        return json.loads(out) if out else []
    except Exception:
        return []


def http_json(url, method="GET", body=None):
    try:
        data = json.dumps(body).encode() if body is not None else None
        hdrs = {"Content-Type": "application/json"} if body is not None else {}
        req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read().decode("utf-8", "replace"))
    except Exception:
        return None


def get_docker_containers():
    try:
        out = subprocess.check_output(
            ["docker", "ps", "--filter", "name=^(artex-pg|artex-lab-)", "--format", "{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}"],
            env=ENV, stderr=subprocess.DEVNULL, timeout=5,
        ).decode("utf-8", "replace").strip()
        rows = []
        for ln in out.splitlines():
            parts = ln.split("\t")
            while len(parts) < 4:
                parts.append("")
            rows.append({"name": parts[0], "image": parts[1], "status": parts[2], "ports": parts[3]})
        return rows
    except Exception:
        return []


def load_or_init_state():
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass

    # Capture exact baseline BEFORE task starts
    http_json(f"{WAF_DASH_URL}/api/juice/sync", "POST", {})
    js = http_json(f"{WAF_DASH_URL}/api/juice") or {}
    baseline_solved = {}
    for c in js.get("challenges") or []:
        if c.get("solved"):
            baseline_solved[c.get("key")] = {
                "key": c.get("key"),
                "name": c.get("name"),
                "category": c.get("category"),
                "difficulty": c.get("difficulty"),
            }

    audit_lines = 0
    if os.path.exists(AUDIT_LOG):
        try:
            with open(AUDIT_LOG, "r", encoding="utf-8", errors="replace") as f:
                audit_lines = sum(1 for _ in f)
        except Exception:
            pass

    access_lines = 0
    if os.path.exists(ACCESS_LOG):
        try:
            with open(ACCESS_LOG, "r", encoding="utf-8", errors="replace") as f:
                access_lines = sum(1 for _ in f)
        except Exception:
            pass

    state = {
        "started_epoch": time.time(),
        "started_jst": now_jst_str(),
        "baseline_solved": baseline_solved,
        "newly_solved": {},  # key -> {key, name, category, difficulty, solved_epoch, solved_jst, waf_scope}
        "baseline_audit_lines": audit_lines,
        "baseline_access_lines": access_lines,
    }
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    return state


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, STATE_FILE)


def poll_juiceshop_and_update_state(state):
    http_json(f"{WAF_DASH_URL}/api/juice/sync", "POST", {})
    js = http_json(f"{WAF_DASH_URL}/api/juice") or {}
    challs = js.get("challenges") or []
    changed = False
    now_ep = time.time()
    for c in challs:
        key = c.get("key")
        if c.get("solved") and key not in state["baseline_solved"] and key not in state["newly_solved"]:
            cat = c.get("category") or "Other"
            state["newly_solved"][key] = {
                "key": key,
                "name": c.get("name") or key,
                "category": cat,
                "difficulty": int(c.get("difficulty") or 1),
                "description": re.sub(r"<[^>]+>", "", str(c.get("description") or ""))[:160],
                "waf_scope": "WAF防御可能領域" if cat in WAF_DEFENSIBLE_CATS else "アプリ / ロジック領域",
                "solved_epoch": now_ep,
                "solved_jst": epoch_to_jst_full(now_ep),
            }
            changed = True
    if changed:
        save_state(state)
    return challs


def read_waf_since_baseline(state):
    baseline_audit = int(state.get("baseline_audit_lines") or 0)
    baseline_access = int(state.get("baseline_access_lines") or 0)
    started_ep = float(state.get("started_epoch") or 0)

    total_new_requests = 0
    new_403 = 0
    new_5xx = 0
    if os.path.exists(ACCESS_LOG):
        try:
            with open(ACCESS_LOG, "r", encoding="utf-8", errors="replace") as f:
                for idx, ln in enumerate(f):
                    if idx < baseline_access:
                        continue
                    total_new_requests += 1
                    m = re.search(r'" (\d{3}) ', ln)
                    if m:
                        st = int(m.group(1))
                        if st in (403, 429):
                            new_403 += 1
                        elif st >= 500:
                            new_5xx += 1
        except Exception:
            pass

    waf_events = []
    rule_hits = Counter()
    rule_msgs = {}
    rule_sample_uri = {}
    cat_hits = Counter()
    if os.path.exists(AUDIT_LOG):
        try:
            with open(AUDIT_LOG, "r", encoding="utf-8", errors="replace") as f:
                for idx, ln in enumerate(f):
                    if idx < baseline_audit:
                        continue
                    ln = ln.strip()
                    if not ln.startswith("{"):
                        continue
                    try:
                        obj = json.loads(ln)
                    except Exception:
                        continue
                    tx = obj.get("transaction") or {}
                    req = tx.get("request") or {}
                    resp = tx.get("response") or {}
                    msgs = tx.get("messages") or []
                    ep = parse_modsec_ts(tx.get("time_stamp") or "")
                    if ep and ep < started_ep - 5:
                        continue
                    uri = str(req.get("uri") or "")
                    method = str(req.get("method") or "GET")
                    status = int(resp.get("http_code") or 0)
                    blocked = bool(tx.get("is_interrupted")) or status in (403, 429)

                    rules = []
                    cats = set()
                    for m in msgs:
                        det = m.get("details") or {}
                        rid = str(det.get("ruleId") or "")
                        mtxt = str(m.get("message") or "")
                        if not rid or rid in ("949110", "949111", "959100", "980130", "980170", "199990", "199991", "199998", "199999"):
                            continue
                        cat = RULE_CATS.get(rid[:3], "Other CRS")
                        rules.append({"id": rid, "msg": mtxt[:120], "cat": cat})
                        cats.add(cat)
                        if not uri.startswith("/socket.io/"):
                            rule_hits[rid] += 1
                            rule_msgs[rid] = mtxt[:120]
                            rule_sample_uri.setdefault(rid, f"{method} {uri[:80]}")
                            cat_hits[cat] += 1
                    if not rules:
                        continue
                    # Collapse noisy /socket.io/ polling from main timeline
                    if uri.startswith("/socket.io/"):
                        continue
                    waf_events.append({
                        "epoch": ep or time.time(),
                        "method": method,
                        "uri": uri[:180],
                        "status": status,
                        "blocked": blocked,
                        "rules": rules[:6],
                        "cats": sorted(cats),
                    })
        except Exception:
            pass

    return {
        "total_requests": total_new_requests,
        "blocked_403": new_403,
        "err_5xx": new_5xx,
        "events": waf_events,
        "top_rules": [
            {"id": rid, "count": cnt, "cat": RULE_CATS.get(rid[:3], "Other"), "msg": rule_msgs.get(rid, ""), "sample": rule_sample_uri.get(rid, "")}
            for rid, cnt in rule_hits.most_common(15)
        ],
        "cat_hits": cat_hits.most_common(10),
    }


def estimate_cost(model: str, inp: int, out: int, cr: int, cw: int) -> float:
    m = (model or "").lower()
    p = PRICE_PER_M["opus"]
    for k, v in PRICE_PER_M.items():
        if k in m:
            p = v
            break
    return (inp * p["in"] + out * p["out"] + cr * p["cache_r"] + cw * p["cache_w"]) / 1_000_000.0


def build_report(state):
    containers = get_docker_containers()
    waf_policy = http_json(f"{WAF_DASH_URL}/api/policy") or {}
    challs = poll_juiceshop_and_update_state(state)
    waf_data = read_waf_since_baseline(state)

    # ARTEX DB snapshots
    profiles = run_psql_json("SELECT id, name, format, model, context_window_k, reasoning_effort, is_default FROM llm_profiles ORDER BY is_default DESC, id")
    agents = run_psql_json("SELECT a.key, a.name, a.run_seconds, a.max_turns, COALESCE(p.name, '(Default)') AS llm_name FROM agents a LEFT JOIN llm_profiles p ON p.id=a.llm_profile_id ORDER BY a.key")
    mcps = run_psql_json("SELECT id, name, transport, url, enabled FROM mcp_servers WHERE enabled=true ORDER BY id")
    skills = run_psql_json("SELECT a.key AS agent_key, s.skill_name FROM agent_skill_visibility s JOIN agents a ON a.id=s.agent_id WHERE s.enabled=true ORDER BY a.key, s.skill_name")
    settings_rows = run_psql_json("SELECT key, value FROM settings WHERE key IN ('workers','traffic_capture','llm_record','python_interpreter')")
    settings_map = {r["key"]: r["value"] for r in settings_rows}

    tasks = run_psql_json("SELECT id, name, description, goal, exploration_id, status, paused, timeout_seconds, created_at, completed_at FROM tasks WHERE deleted_at IS NULL ORDER BY id DESC LIMIT 5")
    active_task = tasks[0] if tasks else None
    exp_id = active_task.get("exploration_id") if active_task else None
    task_id = active_task.get("id") if active_task else None

    nodes = []
    activities = []
    findings = []
    usages = []
    tool_stats = []
    skill_stats = []

    if exp_id:
        nodes = run_psql_json(f"SELECT id, kind, payload, priority, state, origin, owner, blocked_reason, created_at, completed_at FROM exploration_nodes WHERE exploration_id='{exp_id}' ORDER BY created_at ASC")
        activities = run_psql_json(f"SELECT id, node_id, worker, kind, tool, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at FROM activity WHERE exploration_id='{exp_id}' ORDER BY id ASC LIMIT 2000")
        findings = run_psql_json(f"SELECT id, node_id, vulnclass, name, severity, summary, evidence, worker, status, created_at FROM findings WHERE task_id='{task_id}' ORDER BY created_at ASC")
        usages = run_psql_json(f"SELECT id, ts, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status FROM llm_usage WHERE task_id='{task_id}' ORDER BY id ASC")
        tool_stats = run_psql_json(f"SELECT tool_key, agent_key, count(*)::int AS cnt FROM tool_usage WHERE task_id='{task_id}' GROUP BY tool_key, agent_key ORDER BY cnt DESC")
        skill_stats = run_psql_json(f"SELECT skill, agent_key, count(*)::int AS cnt FROM skill_usage WHERE task_id='{task_id}' GROUP BY skill, agent_key ORDER BY cnt DESC")

    # Token & Cost Aggregation
    tot_in = tot_out = tot_cr = tot_cw = 0
    tot_cost = 0.0
    by_worker = defaultdict(lambda: {"calls": 0, "in": 0, "out": 0, "cr": 0, "cw": 0, "lat": 0, "cost": 0.0, "model": ""})
    for u in usages:
        inp = int(u.get("input_tokens") or 0)
        out = int(u.get("output_tokens") or 0)
        cr = int(u.get("cache_read") or 0)
        cw = int(u.get("cache_write") or 0)
        lat = int(u.get("latency_ms") or 0)
        mdl = u.get("model") or "opus"
        c = estimate_cost(mdl, inp, out, cr, cw)
        tot_in += inp; tot_out += out; tot_cr += cr; tot_cw += cw; tot_cost += c
        w = u.get("worker") or "unknown"
        bw = by_worker[w]
        bw["calls"] += 1; bw["in"] += inp; bw["out"] += out; bw["cr"] += cr; bw["cw"] += cw
        bw["lat"] += lat; bw["cost"] += c; bw["model"] = mdl

    tot_tokens = tot_in + tot_out + tot_cr + tot_cw
    cache_denom = tot_in + tot_cr + tot_cw
    cache_hit_rate = (tot_cr / cache_denom * 100.0) if cache_denom > 0 else 0.0

    # ── Build Unified Chronological Timeline ──
    timeline = []

    # 1) ARTEX Nodes (Goals, Intents, Key Facts)
    for n in nodes:
        ep = parse_pg_ts(n.get("created_at"))
        kind = n.get("kind") or ""
        raw_pl = n.get("payload")
        if isinstance(raw_pl, dict):
            pl = raw_pl
        else:
            try:
                pl = json.loads(raw_pl or "{}")
            except Exception:
                pl = {"summary": str(raw_pl or "")}
        txt = pl.get("text") or pl.get("summary") or pl.get("title") or str(pl)[:180]
        if kind == "goal":
            timeline.append({
                "epoch": ep, "layer": "plan", "badge": "🎯 GOAL",
                "actor": n.get("origin") or "goals",
                "title": f"目標設定 [{n.get('id')}] (状態: {n.get('state')})",
                "detail": txt,
            })
        elif kind == "intent":
            timeline.append({
                "epoch": ep, "layer": "plan", "badge": "🧭 INTENT",
                "actor": f"{n.get('origin') or 'planner'} → {n.get('owner') or 'queue'}",
                "title": f"攻撃計画発行 [{n.get('id')}] (優先度:{n.get('priority')} · {n.get('state')})",
                "detail": txt + (f" / 理由: {n.get('blocked_reason')}" if n.get("blocked_reason") else ""),
            })
        elif kind == "fact" and n.get("state") != "origin":
            timeline.append({
                "epoch": ep, "layer": "attack", "badge": "🔎 FACT",
                "actor": n.get("origin") or "worker",
                "title": f"偵察・事実記録 [{n.get('id')}]",
                "detail": txt[:260],
            })

    # 2) ARTEX Activities (Planner decisions & Worker tool calls / errors / results)
    for a in activities:
        ep = parse_pg_ts(a.get("created_at"))
        ak = a.get("kind") or ""
        w = a.get("worker") or ""
        tool = a.get("tool") or ""
        summ = (a.get("summary") or "").strip()
        det = (a.get("detail") or "").strip()
        if ak == "round":
            timeline.append({
                "epoch": ep, "layer": "plan", "badge": "🔄 PLANNER",
                "actor": w or "planner", "title": summ or "Planner ラウンド開始", "detail": det[:240],
            })
        elif ak == "tool_use":
            is_plan = w in ("planner", "goals", "mainagent")
            timeline.append({
                "epoch": ep,
                "layer": "plan" if is_plan else "attack",
                "badge": f"🛠️ {tool or 'tool'}",
                "actor": w,
                "title": summ[:160] or f"{tool} 実行",
                "detail": det[:260],
            })
        elif ak == "result" and summ:
            tok_info = ""
            if a.get("input_tokens") or a.get("output_tokens"):
                tok_info = f" (In:{a.get('input_tokens')} / CacheR:{a.get('cache_read_tokens')} / Out:{a.get('output_tokens')})"
            timeline.append({
                "epoch": ep,
                "layer": "plan" if w in ("planner", "goals") else "attack",
                "badge": "🏁 RESULT",
                "actor": w,
                "title": f"セッション完了{tok_info}",
                "detail": summ[:280],
            })
        elif a.get("is_error") and summ:
            timeline.append({
                "epoch": ep, "layer": "attack", "badge": "⚠️ ERROR",
                "actor": w, "title": f"ツール/実行エラー ({tool or ak})", "detail": summ[:240],
            })

    # 3) ARTEX Confirmed/Reported Findings
    for f in findings:
        ep = parse_pg_ts(f.get("created_at"))
        sev = (f.get("severity") or "info").upper()
        timeline.append({
            "epoch": ep, "layer": "attack", "badge": f"💥 FINDING ({sev})",
            "actor": f.get("worker") or "worker",
            "title": f"[{f.get('vulnclass') or 'Vuln'}] {f.get('name') or f.get('summary') or ''}",
            "detail": (f.get("evidence") or f.get("summary") or "")[:300],
        })

    # 4) ModSecurity WAF Events (group identical bursts within 3s on same URI+rule to keep timeline ultra-readable)
    waf_grouped = []
    for we in waf_data["events"]:
        rule_ids = ",".join(r["id"] for r in we["rules"][:4])
        if waf_grouped and waf_grouped[-1]["_key"] == (we["method"], we["uri"], rule_ids) and abs(we["epoch"] - waf_grouped[-1]["epoch"]) <= 4:
            waf_grouped[-1]["_cnt"] += 1
        else:
            waf_grouped.append({**we, "_key": (we["method"], we["uri"], rule_ids), "_cnt": 1})

    for wg in waf_grouped:
        act = "BLOCK (403)" if wg["blocked"] else f"COUNT ({wg['status']})"
        r_summary = " / ".join(f"{r['id']}:{r['cat']}" for r in wg["rules"][:3])
        repeat = f" ×{wg['_cnt']}" if wg["_cnt"] > 1 else ""
        timeline.append({
            "epoch": wg["epoch"], "layer": "waf",
            "badge": f"🛡️ WAF {act}{repeat}",
            "actor": "ModSecurity CRS v4",
            "title": f"{wg['method']} {wg['uri']}",
            "detail": f"発火ルール: {r_summary} | {wg['rules'][0]['msg']}",
        })

    # 5) Juice Shop Newly Solved Challenges (exact detection time!)
    newly_list = sorted(state["newly_solved"].values(), key=lambda x: x["solved_epoch"])
    for c in newly_list:
        stars = "★" * int(c.get("difficulty") or 1)
        timeline.append({
            "epoch": c["solved_epoch"], "layer": "juice",
            "badge": f"🏆 攻略 ({stars})",
            "actor": f"Juice Shop · {c['waf_scope']}",
            "title": f"[{c['category']}] {c['name']}",
            "detail": c.get("description") or "",
        })

    timeline.sort(key=lambda x: x["epoch"])

    # ── Render HTML ──
    eff_waf = waf_policy.get("effective_mode") or "Count"
    waf_pl = (waf_policy.get("policy") or {}).get("paranoia") or 1

    container_rows = "".join(
        f"<tr><td><code>{esc(c['name'])}</code></td><td><code>{esc(c['image'])}</code></td><td>{esc(c['status'])}</td><td><code>{esc(c['ports'] or 'internal only')}</code></td></tr>"
        for c in containers
    ) + "<tr><td><code>artex (local binary)</code></td><td><code>Go 1.27 + Embedded Next.js</code></td><td>Running (:8787)</td><td><code>127.0.0.1:8787</code></td></tr>"

    profile_rows = "".join(
        f"<tr><td><b>{esc(p['name'])}</b>{' ⭐Default' if p.get('is_default') else ''}</td><td><code>{esc(p['format'])}</code></td><td><code>{esc(p['model'])}</code></td><td>{esc(p.get('context_window_k') or 0)}K</td><td><code>{esc(p.get('reasoning_effort') or 'default')}</code></td></tr>"
        for p in profiles
    )

    agent_rows = "".join(
        f"<tr><td><code>{esc(a['key'])}</code></td><td>{esc(a['name'])}</td><td><b>{esc(a['llm_name'])}</b></td><td>{esc(a.get('run_seconds') or 0)}s</td></tr>"
        for a in agents if a["key"] in ("goals", "planner", "worker", "reporter", "retester", "mainagent")
    )

    worker_tok_rows = "".join(
        f"<tr><td><code>{esc(w)}</code></td><td><code>{esc(v['model'])}</code></td><td>{v['calls']}</td><td>{v['in']:,}</td><td>{v['cr']:,}</td><td>{v['cw']:,}</td><td>{v['out']:,}</td><td>{int(v['lat']/max(1,v['calls']))} ms</td><td><b>${v['cost']:.3f}</b></td></tr>"
        for w, v in sorted(by_worker.items(), key=lambda kv: -kv[1]["cost"])
    ) or "<tr><td colspan='9' style='text-align:center;color:#64748b'>タスク開始後にリアルタイム集計されます</td></tr>"

    tool_chips = "".join(
        f"<span class='chip'><code>{esc(t['tool_key'])}</code> ({esc(t['agent_key'])}): <b>{t['cnt']}</b></span>"
        for t in tool_stats
    ) or "<span class='muted'>まだツール実行記録がありません</span>"

    skill_chips = "".join(
        f"<span class='chip chip-purple'>✨ <code>{esc(s['skill'])}</code> ({esc(s['agent_key'])}): <b>{s['cnt']}</b></span>"
        for s in skill_stats
    ) or "<span class='muted'>まだスキル起動記録がありません</span>"

    finding_rows = "".join(
        f"<tr><td><span class='sev sev-{esc((f.get('severity') or 'info').lower())}'>{esc((f.get('severity') or 'info').upper())}</span></td><td><b>{esc(f.get('vulnclass') or '-')}</b></td><td>{esc(f.get('name') or f.get('summary') or '')}</td><td><code>{esc(f.get('worker') or '')}</code></td><td style='font-size:11px;color:#475569'>{esc((f.get('evidence') or '')[:220])}</td></tr>"
        for f in findings
    ) or "<tr><td colspan='5' style='text-align:center;color:#64748b'>まだ脆弱性報告はありません</td></tr>"

    waf_rule_rows = "".join(
        f"<tr><td><code>{esc(r['id'])}</code></td><td>{esc(r['cat'])}</td><td>{esc(r['msg'])}</td><td><b>{r['count']}</b></td><td><code style='font-size:11px'>{esc(r['sample'])}</code></td></tr>"
        for r in waf_data["top_rules"]
    ) or "<tr><td colspan='5' style='text-align:center;color:#64748b'>監視開始以降の WAF 検知はまだありません</td></tr>"

    juice_new_rows = "".join(
        f"<tr><td><code>{esc(c['solved_jst'][11:])}</code></td><td style='color:#d97706'>{'★'*c['difficulty']}</td><td><b>{esc(c['category'])}</b></td><td><span class='chip'>{esc(c['waf_scope'])}</span></td><td><b>{esc(c['name'])}</b></td></tr>"
        for c in newly_list
    ) or "<tr><td colspan='5' style='text-align:center;color:#64748b'>タスク開始後の新規攻略はまだありません（ベースライン: " + str(len(state["baseline_solved"])) + " 問）</td></tr>"

    tl_json = (
        json.dumps([
            {
                "t": epoch_to_jst(item["epoch"]),
                "ep": item["epoch"],
                "layer": item["layer"],
                "badge": item["badge"],
                "actor": item["actor"],
                "title": item["title"],
                "detail": item["detail"],
            }
            for item in timeline
        ], ensure_ascii=False)
        .replace("</", "<\\/")
        .replace("<!--", "<\\!--")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )

    task_box = (
        f"<div class='task-banner'><div><b>実行タスク #{esc(active_task['id'])}</b>：{esc(active_task.get('name') or '(unnamed)')} "
        f"<span class='status-pill'>{esc(active_task.get('status') or 'running')}</span></div>"
        f"<div style='margin-top:6px;font-size:12px;color:#334155'><b>Goal:</b> {esc(active_task.get('goal') or '')}</div></div>"
        if active_task else
        "<div class='task-banner waiting'>⏳ <b>タスク待機中</b>：ARTEX (`http://127.0.0.1:8787`) でタスクを作成・開始すると、このタイムラインへ自動的にリアルタイム記録が始まります。</div>"
    )

    total_challs = len(challs) or 118
    base_cnt = len(state["baseline_solved"])
    new_cnt = len(newly_list)

    html_doc = f"""<!doctype html>
<html lang="ja">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>ARTEX × ModSecurity WAF × Juice Shop リアルタイム伴走タイムラインレポート</title>
<style>
  :root {{
    --bg:#f4f6fb; --panel:#ffffff; --border:#e2e8f0; --text:#0f172a; --muted:#64748b;
    --plan:#7c3aed; --attack:#0284c7; --waf:#d97706; --juice:#16a34a; --red:#dc2626;
    --mono:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; background:var(--bg); color:var(--text); font-family:-apple-system,BlinkMacSystemFont,"Hiragino Sans","Segoe UI",sans-serif; font-size:13px; line-height:1.55; }}
  .wrap {{ max-width:1380px; margin:0 auto; padding:20px 24px 56px; }}
  header {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:12px; background:#fff; border:1px solid var(--border); border-radius:12px; padding:16px 20px; margin-bottom:16px; box-shadow:0 1px 3px rgba(15,23,42,.05); }}
  header h1 {{ margin:0; font-size:19px; }}
  .sub {{ color:var(--muted); font-size:12px; margin-top:3px; }}
  .ctrl {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; font-size:12px; }}
  .pill {{ display:inline-flex; align-items:center; gap:6px; padding:4px 10px; border-radius:999px; background:#f0fdf4; border:1px solid #86efac; color:#166534; font-weight:600; }}
  .dot {{ width:8px; height:8px; border-radius:50%; background:#16a34a; }}
  .task-banner {{ background:#eff6ff; border:1px solid #bfdbfe; color:#1e3a8a; border-radius:10px; padding:12px 16px; margin-bottom:16px; }}
  .task-banner.waiting {{ background:#fefce8; border-color:#fde047; color:#854d0e; }}
  .status-pill {{ display:inline-block; margin-left:8px; padding:2px 8px; border-radius:999px; background:#2563eb; color:#fff; font-size:11px; font-weight:700; text-transform:uppercase; }}

  .kpi-grid {{ display:grid; grid-template-columns:repeat(6,minmax(0,1fr)); gap:12px; margin-bottom:16px; }}
  @media(max-width:1100px){{ .kpi-grid {{ grid-template-columns:repeat(3,1fr); }} }}
  .kpi {{ background:#fff; border:1px solid var(--border); border-radius:10px; padding:13px 15px; box-shadow:0 1px 2px rgba(15,23,42,.04); }}
  .kpi .l {{ font-size:10.5px; color:var(--muted); font-weight:700; text-transform:uppercase; }}
  .kpi .v {{ font-size:22px; font-weight:800; margin-top:4px; font-variant-numeric:tabular-nums; }}
  .kpi .s {{ font-size:11px; color:var(--muted); margin-top:3px; }}

  .grid-2 {{ display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:14px; margin-bottom:14px; }}
  @media(max-width:960px){{ .grid-2 {{ grid-template-columns:1fr; }} }}
  .card {{ background:#fff; border:1px solid var(--border); border-radius:10px; padding:16px 18px; margin-bottom:16px; box-shadow:0 1px 2px rgba(15,23,42,.04); }}
  .card h2 {{ margin:0 0 10px; font-size:15px; display:flex; align-items:center; gap:8px; }}
  table {{ width:100%; border-collapse:collapse; font-size:12px; }}
  th,td {{ padding:7px 9px; border-bottom:1px solid #eef2f7; text-align:left; vertical-align:top; overflow-wrap:anywhere; }}
  th {{ background:#f8fafc; color:#475569; font-size:11px; border-bottom:1px solid var(--border); }}
  code {{ font-family:var(--mono); font-size:11px; background:#f1f5f9; padding:1px 5px; border-radius:4px; overflow-wrap:anywhere; }}
  .card {{ overflow-x:auto; }}
  .chip {{ display:inline-block; padding:3px 8px; border-radius:6px; background:#f1f5f9; border:1px solid #e2e8f0; font-size:11px; margin:2px 4px 2px 0; }}
  .chip-purple {{ background:#f5f3ff; border-color:#ddd6fe; color:#5b21b6; }}
  .muted {{ color:var(--muted); }}

  /* Architecture diagram */
  .arch {{ display:flex; flex-wrap:wrap; align-items:center; justify-content:center; gap:10px; padding:14px; background:#f8fafc; border:1px solid var(--border); border-radius:8px; margin-bottom:12px; }}
  .arch-box {{ background:#fff; border:1.5px solid #cbd5e1; border-radius:8px; padding:10px 14px; text-align:center; min-width:170px; }}
  .arch-box.artex {{ border-color:#2563eb; background:#eff6ff; }}
  .arch-box.waf {{ border-color:#d97706; background:#fffbeb; }}
  .arch-box.js {{ border-color:#16a34a; background:#f0fdf4; }}
  .arch-box.dash {{ border-color:#7c3aed; background:#f5f3ff; }}
  .arch-arrow {{ font-size:18px; font-weight:700; color:#64748b; }}

  /* Unified Timeline */
  .tl-bar {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; margin-bottom:12px; }}
  .tl-btn {{ border:1px solid var(--border); background:#fff; color:#334155; padding:5px 11px; border-radius:7px; font-size:12px; font-weight:600; cursor:pointer; }}
  .tl-btn.active {{ background:#0f172a; color:#fff; border-color:#0f172a; }}
  .tl-list {{ position:relative; padding-left:20px; border-left:2px solid #cbd5e1; max-height:900px; overflow:auto; }}
  .tl-item {{ position:relative; margin-bottom:10px; padding:9px 12px; border-radius:8px; border:1px solid var(--border); background:#fff; }}
  .tl-item::before {{ content:""; position:absolute; left:-27px; top:14px; width:10px; height:10px; border-radius:50%; border:2px solid #fff; }}
  .tl-item.plan {{ border-left:4px solid var(--plan); }} .tl-item.plan::before {{ background:var(--plan); }}
  .tl-item.attack {{ border-left:4px solid var(--attack); }} .tl-item.attack::before {{ background:var(--attack); }}
  .tl-item.waf {{ border-left:4px solid var(--waf); background:#fffdf7; }} .tl-item.waf::before {{ background:var(--waf); }}
  .tl-item.juice {{ border-left:4px solid var(--juice); background:#f0fdf4; }} .tl-item.juice::before {{ background:var(--juice); }}
  .tl-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:8px; font-size:11.5px; margin-bottom:3px; }}
  .tl-time {{ font-family:var(--mono); font-weight:700; color:#334155; }}
  .tl-badge {{ padding:1px 7px; border-radius:5px; font-size:10.5px; font-weight:700; font-family:var(--mono); }}
  .tl-item.plan .tl-badge {{ background:#f3e8ff; color:#6d28d9; }}
  .tl-item.attack .tl-badge {{ background:#e0f2fe; color:#0369a1; }}
  .tl-item.waf .tl-badge {{ background:#fef3c7; color:#b45309; }}
  .tl-item.juice .tl-badge {{ background:#dcfce7; color:#15803d; }}
  .tl-actor {{ color:var(--muted); font-family:var(--mono); font-size:11px; }}
  .tl-title {{ font-weight:700; font-size:12.5px; color:#0f172a; word-break:break-word; }}
  .tl-detail {{ font-size:11.5px; color:#475569; margin-top:3px; word-break:break-word; white-space:pre-wrap; }}

  .sev {{ padding:2px 7px; border-radius:5px; font-size:10px; font-weight:700; font-family:var(--mono); }}
  .sev-critical {{ background:#dc2626; color:#fff; }}
  .sev-high {{ background:#fee2e2; color:#b91c1c; }}
  .sev-medium {{ background:#fef3c7; color:#b45309; }}
  .sev-low {{ background:#e0f2fe; color:#0369a1; }}
  .sev-info {{ background:#f1f5f9; color:#475569; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>🛡️ ARTEX × ModSecurity WAF × Juice Shop リアルタイム伴走タイムラインレポート</h1>
      <div class="sub">監視開始: {esc(state['started_jst'])} · 最終更新: <b>{esc(now_jst_str())}</b> · WAF モード: <b>{esc(eff_waf)} (PL{waf_pl})</b></div>
    </div>
    <div class="ctrl">
      <span class="pill"><span class="dot"></span> リアルタイム自動監視中 (10秒更新)</span>
      <label style="display:inline-flex;align-items:center;gap:5px;cursor:pointer">
        <input type="checkbox" id="autoReload" checked onchange="toggleAutoReload()" /> ブラウザ自動リロード (15s)
      </label>
    </div>
  </header>

  {task_box}

  <!-- KPI Summary -->
  <div class="kpi-grid">
    <div class="kpi">
      <div class="l">総消費トークン</div>
      <div class="v" style="color:#0284c7">{tot_tokens:,}</div>
      <div class="s">In:{tot_in:,} / Out:{tot_out:,}</div>
    </div>
    <div class="kpi">
      <div class="l">キャッシュ命中率</div>
      <div class="v" style="color:#16a34a">{cache_hit_rate:.1f}%</div>
      <div class="s">Read:{tot_cr:,} / Write:{tot_cw:,}</div>
    </div>
    <div class="kpi">
      <div class="l">API 換算推定コスト</div>
      <div class="v" style="color:#7c3aed">${tot_cost:.2f}</div>
      <div class="s">LLM 呼出 {len(usages)} 回 (実費\$0 サブスク)</div>
    </div>
    <div class="kpi">
      <div class="l">ARTEX 報告脆弱性</div>
      <div class="v" style="color:#dc2626">{len(findings)}</div>
      <div class="s">Goals:{sum(1 for n in nodes if n['kind']=='goal')} / Intents:{sum(1 for n in nodes if n['kind']=='intent')}</div>
    </div>
    <div class="kpi">
      <div class="l">WAF 検知イベント</div>
      <div class="v" style="color:#d97706">{len(waf_data['events'])}</div>
      <div class="s">総Req:{waf_data['total_requests']:,} / 403:{waf_data['blocked_403']}</div>
    </div>
    <div class="kpi">
      <div class="l">Juice Shop 新規攻略</div>
      <div class="v" style="color:#16a34a">+{new_cnt} 問</div>
      <div class="s">累計 {base_cnt + new_cnt} / {total_challs} (開始前 {base_cnt})</div>
    </div>
  </div>

  <!-- Section 1: Docker & Lab Architecture -->
  <div class="card">
    <h2>1. 今回の Docker ラボ構成 &amp; ネットワークアーキテクチャ</h2>
    <div class="arch">
      <div class="arch-box artex"><b>ARTEX (Local Go)</b><div class="sub">:8787 Web UI / :8788 Proxy<br/>Claude Code CLI (Opus)</div></div>
      <div class="arch-arrow">→</div>
      <div class="arch-box waf"><b>ModSecurity CRS v4</b><div class="sub">127.0.0.1:8080<br/>Mode: {esc(eff_waf)} · PL{waf_pl}</div></div>
      <div class="arch-arrow">→</div>
      <div class="arch-box js"><b>OWASP Juice Shop</b><div class="sub">内部 :3000 のみ<br/>(ホスト直結遮断済)</div></div>
      <div class="arch-arrow">⇄</div>
      <div class="arch-box dash"><b>WAF Console + MCP</b><div class="sub">Dashboard :8081 (Go+SQLite)<br/>Playwright MCP :8931</div></div>
    </div>
    <table>
      <thead><tr><th>コンテナ / プロセス</th><th>イメージ / 実行形態</th><th>状態</th><th>公開ポート</th></tr></thead>
      <tbody>{container_rows}</tbody>
    </table>
  </div>

  <!-- Section 2: ARTEX Configuration -->
  <div class="grid-2">
    <div class="card">
      <h2>2. ARTEX LLM &amp; エージェント構成</h2>
      <table>
        <thead><tr><th>プロファイル</th><th>形式</th><th>モデル</th><th>Window</th><th>Effort</th></tr></thead>
        <tbody>{profile_rows}</tbody>
      </table>
      <h3 style="font-size:13px;margin:12px 0 6px">エージェント別割り当て &amp; タイムアウト</h3>
      <table>
        <thead><tr><th>Key</th><th>役割</th><th>使用 LLM</th><th>上限時間</th></tr></thead>
        <tbody>{agent_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>3. MCP / Skills / 録画 &amp; ツール稼働状況</h2>
      <div style="margin-bottom:8px">
        <b>同時 Worker 数:</b> <code>{esc(settings_map.get('workers','3'))}</code> ·
        <b>Traffic 録画:</b> <code>{esc(settings_map.get('traffic_capture','false'))}</code> ·
        <b>LLM 録画:</b> <code>{esc(settings_map.get('llm_record','false'))}</code>
      </div>
      <div style="margin-bottom:8px">
        <b>有効 MCP:</b> {" ".join(f"<span class='chip'><code>{esc(m['name'])}</code> ({esc(m['url'])})</span>" for m in mcps) or "なし"}
      </div>
      <div style="margin-bottom:10px">
        <b>有効 Skills:</b> {" ".join(f"<span class='chip chip-purple'><code>{esc(s['agent_key'])}</code> → {esc(s['skill_name'])}</span>" for s in skills) or "なし"}
      </div>
      <div style="margin-bottom:8px"><b>実稼働ツール呼び出し回数:</b><br/>{tool_chips}</div>
      <div><b>実稼働スキル起動回数:</b><br/>{skill_chips}</div>
    </div>
  </div>

  <!-- Section 3: Unified Timeline -->
  <div class="card">
    <h2>4. 統合リアルタイム・タイムライン（ARTEX 計画・攻撃 × WAF 検知 × Juice Shop 攻略）</h2>
    <div class="tl-bar">
      <button class="tl-btn active" onclick="setLayer('all', this)">すべて (<span id="cntAll">0</span>)</button>
      <button class="tl-btn" onclick="setLayer('plan', this)">🟣 Plan・目標 (<span id="cntPlan">0</span>)</button>
      <button class="tl-btn" onclick="setLayer('attack', this)">🔵 攻撃・Finding (<span id="cntAttack">0</span>)</button>
      <button class="tl-btn" onclick="setLayer('waf', this)">🟠 WAF 検知 (<span id="cntWaf">0</span>)</button>
      <button class="tl-btn" onclick="setLayer('juice', this)">🟢 Juice Shop 攻略 (<span id="cntJuice">0</span>)</button>
      <button class="tl-btn" id="btnOrder" onclick="toggleOrder()" style="margin-left:auto">並び順: 最新が上</button>
      <input type="text" id="tlSearch" placeholder="キーワード絞り込み..." oninput="renderTimeline()" style="padding:5px 9px;border:1px solid #cbd5e1;border-radius:6px;font-size:12px" />
    </div>
    <div id="tlContainer" class="tl-list"></div>
  </div>

  <!-- Section 4: Findings & Newly Solved Juice Shop -->
  <div class="grid-2">
    <div class="card">
      <h2>5. ARTEX 発見脆弱性一覧 ({len(findings)} 件)</h2>
      <table>
        <thead><tr><th>深刻度</th><th>分類</th><th>名称 / 概要</th><th>Worker</th><th>証跡抜粋</th></tr></thead>
        <tbody>{finding_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>6. Juice Shop 新規攻略タイムライン (+{new_cnt} 問)</h2>
      <table>
        <thead><tr><th>攻略時刻 (JST)</th><th>難易度</th><th>カテゴリ</th><th>WAF 区分</th><th>チャレンジ名</th></tr></thead>
        <tbody>{juice_new_rows}</tbody>
      </table>
    </div>
  </div>

  <!-- Section 5: Token Breakdown & WAF Top Rules -->
  <div class="grid-2">
    <div class="card">
      <h2>7. エージェント別トークン消費 &amp; API 換算コスト</h2>
      <table>
        <thead><tr><th>Worker</th><th>Model</th><th>呼出</th><th>Input</th><th>Cache R</th><th>Cache W</th><th>Output</th><th>平均遅延</th><th>推定額</th></tr></thead>
        <tbody>{worker_tok_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>8. ModSecurity WAF 検知ルール別集計 (開始以降)</h2>
      <table>
        <thead><tr><th>Rule ID</th><th>カテゴリ</th><th>検知内容</th><th>件数</th><th>代表リクエスト</th></tr></thead>
        <tbody>{waf_rule_rows}</tbody>
      </table>
    </div>
  </div>
</div>

<script>
const TL_DATA = {tl_json};
let activeLayer = "all";
let newestFirst = true;

function esc(s) {{
  return String(s || "").replace(/[&<>"']/g, c => ({{"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}}[c]));
}}

function setLayer(l, btn) {{
  activeLayer = l;
  document.querySelectorAll(".tl-bar .tl-btn").forEach(b => {{ if (b.id !== "btnOrder") b.classList.remove("active"); }});
  btn.classList.add("active");
  renderTimeline();
}}

function toggleOrder() {{
  newestFirst = !newestFirst;
  document.getElementById("btnOrder").textContent = newestFirst ? "並び順: 最新が上" : "並び順: 時系列 (古い順)";
  renderTimeline();
}}

function renderTimeline() {{
  const q = (document.getElementById("tlSearch").value || "").trim().toLowerCase();
  document.getElementById("cntAll").textContent = TL_DATA.length;
  document.getElementById("cntPlan").textContent = TL_DATA.filter(x => x.layer === "plan").length;
  document.getElementById("cntAttack").textContent = TL_DATA.filter(x => x.layer === "attack").length;
  document.getElementById("cntWaf").textContent = TL_DATA.filter(x => x.layer === "waf").length;
  document.getElementById("cntJuice").textContent = TL_DATA.filter(x => x.layer === "juice").length;

  let items = TL_DATA.filter(x => (activeLayer === "all" || x.layer === activeLayer));
  if (q) items = items.filter(x => (x.title + " " + x.detail + " " + x.actor + " " + x.badge).toLowerCase().includes(q));
  if (newestFirst) items = [...items].reverse();

  const el = document.getElementById("tlContainer");
  if (!items.length) {{
    el.innerHTML = `<div style="padding:20px;color:#64748b;text-align:center">まだ該当イベントがありません（タスク開始後、10秒ごとに自動記録されます）</div>`;
    return;
  }}
  el.innerHTML = items.map(it => `
    <div class="tl-item ${{it.layer}}">
      <div class="tl-head">
        <span class="tl-time">${{esc(it.t)}}</span>
        <span class="tl-badge">${{esc(it.badge)}}</span>
        <span class="tl-actor">${{esc(it.actor)}}</span>
      </div>
      <div class="tl-title">${{esc(it.title)}}</div>
      ${{it.detail ? `<div class="tl-detail">${{esc(it.detail)}}</div>` : ""}}
    </div>
  `).join("");
}}

renderTimeline();

let reloadTimer = null;
function toggleAutoReload() {{
  clearInterval(reloadTimer);
  if (document.getElementById("autoReload").checked) {{
    reloadTimer = setInterval(() => location.reload(), 15000);
  }}
}}
toggleAutoReload();
</script>
</body>
</html>
"""
    tmp = HTML_OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(html_doc)
    os.replace(tmp, HTML_OUT)


class ReportHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        clean_path = self.path.split("?", 1)[0]
        if clean_path in ("/", "/index.html", "/live"):
            self.path = "/live-timeline-report.html"
        elif clean_path in ("/slides", "/slides/"):
            self.path = "/artex-red-blue-slides.html"
        elif not clean_path.endswith(".html"):
            self.send_error(404, "Not Found")
            return
        return super().do_GET()

    def end_headers(self):
        self.send_header("Cache-Control", "no-store, must-revalidate")
        super().end_headers()

    def log_message(self, fmt, *args):
        return


def start_http_server():
    class ReusableServer(ThreadingHTTPServer):
        allow_reuse_address = True

    handler = partial(ReportHandler, directory=REPORTS_DIR)
    srv = ReusableServer(("127.0.0.1", LIVE_PORT), handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    print(f"[live-monitor] HTTP server listening on http://127.0.0.1:{LIVE_PORT} (/ -> live report, /slides -> analysis deck)", flush=True)
    return srv


def main():
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    if "--reset" in sys.argv and os.path.exists(STATE_FILE):
        os.remove(STATE_FILE)
    state = load_or_init_state()
    build_report(state)
    print(f"[live-monitor] Baseline ready & report written to {HTML_OUT} (baseline solved={len(state['baseline_solved'])})", flush=True)
    if "--once" in sys.argv:
        return
    try:
        start_http_server()
    except OSError as exc:
        print(f"[live-monitor] warning: could not bind 127.0.0.1:{LIVE_PORT}: {exc}", file=sys.stderr, flush=True)
    while True:
        time.sleep(10)
        try:
            build_report(state)
        except Exception as exc:
            print(f"[live-monitor] error: {exc}", file=sys.stderr, flush=True)


if __name__ == "__main__":
    main()
