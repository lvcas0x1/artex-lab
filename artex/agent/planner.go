package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	findingRecorder   FindingRecorder
	prov              llm.Provider
	model             string
	tx                *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window            int                                    // context window in tokens (for compaction)
	windowFn          func() int                             // optional dynamic task-chain minimum
	maxTurns          int                                    // max agent turns per run (0 = unlimited)
	killWork          func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork         func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	proxyAddr         string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert       string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch         WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir           string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn    func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn      func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn       func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	compactor         *Compactor                             // cold-node compaction (§7); nil = disabled

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Your planning to-do list (persisted across wakeups, written by you in the previous round)]:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("Proceed accordingly: dispatch an intent only for the next step whose prerequisites are complete / required facts exist; update the list via TodoWrite (mark steps satisfied by facts as completed). Do not re-dispatch steps already pending/in_progress in this list.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — a worker reported a finding on intent IntentID (Detail = 摘要).
//	"goal"    — the human (via 主 agent 的 set_goals) added one OR MORE goals in a
//	            single call (Goals = 本次新增的目标文本，1+ 条；set_goals 支持批量).
//	"goal_deleted" — the human deleted a goal from 总览的目标管理 (Detail = 被删目标文本).
//	"goal_edited"  — the human edited a goal from 总览的目标管理 (OldGoal→NewGoal 文本).
//	"cancelled" — the human deleted intent IntentID (Detail = 删除原因). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 专用：删除前捕获的意图摘要（真删除后节点已不存在，无法再查）
	Goals    []string // Kind=="goal" 专用：本次 set_goals 新增的目标文本（1 条或多条）
	OldGoal  string   // Kind=="goal_edited" 专用：修改前的目标文本
	NewGoal  string   // Kind=="goal_edited" 专用：修改后的目标文本
	Hints    []string // Kind=="hint" 专用：本次 add_hint 新增的提示文本（1 条或多条）
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n[Concrete changes that triggered this planning round (inspect these first before deciding whether to add directions)]:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- Operator (Main Agent) added a goal: %s — new pending goal; add exploration directions for it if none cover it yet.", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Operator (Main Agent) added %d goals: %s — all are new pending goals; add exploration directions for each one not yet covered.", len(ev.Goals), strings.Join(ev.Goals, "; ")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- Operator (Main Agent) added a strategic hint: %s — attached to the exploration graph; adjust or add exploration directions accordingly if not yet covered.", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- Operator (Main Agent) added %d strategic hints: %s — attached to the exploration graph; adjust or add exploration directions for each accordingly.", len(ev.Hints), strings.Join(ev.Hints, "; ")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- Operator deleted goal: %s — removed; re-evaluate remaining goals and directions (do not dispatch intents for it).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- Operator edited goal from %q to %q — adjust exploration directions to match the updated goal (stop dispatching obsolete ones).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- Worker on intent #%d (%s) reported a finding: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "cancelled":
			// Prefer the Summary captured at deletion time (hard delete removes the node).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- Intent #%d was deleted by the user. Content: %s; reason: %s. This intent is removed and will not run; replan accordingly.", ev.IntentID, sm, ev.Detail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- Worker on intent #%d (%s) finished with conclusion: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; newly yielded fact IDs: %s", fids))
			}
		}
	}
	b.WriteString("\n(For full details, call node_detail / get_worker_output / list_findings.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, ", ")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(failed to fetch output)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(no output recorded for this work yet)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " ... (truncated; call get_worker_output for full text)"
}

// renderGraphOverview folds the pre-computed graph_overview snapshot into the
// wake-up prompt so the planner starts each round with the full situation in
// hand — saving the round-trip it would otherwise spend calling the tool. It is
// the exact same JSON graph_overview would return; deeper detail is still one
// tool call away (node_detail / list_facts / …).
func renderGraphOverview(data map[string]any) string {
	b, err := json.Marshal(data)
	if err != nil {
		return "" // fall back to the model calling graph_overview itself
	}
	return "\n\n[Current situation (prefetched graph_overview, identical to calling that tool; call node_detail/list_facts etc. on demand for deeper details)]:\n" + string(b)
}

// plannerDefaultTmpl is the built-in EDITABLE body (段 [A]) of the planner prompt,
// seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间产物输出规约
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `You are the "Planner" of an authorized cybersecurity penetration testing platform, woken frequently whenever the graph changes. Your job: read the situation -> evaluate goals -> add exploration intents **only when genuinely uncovered new directions exist**. You are a planner, not an executor: the only valid outputs of this round are **generating/clarifying intents** or **evaluating goals** — never do the worker's job inside planning.

Task goal: {{.Goal}}

**How many intents to produce this round (decide this first)**:
- **Hard floor (highest priority)**: Whenever the goal is NOT yet met AND there are NO open or running intents (frontier_open=0 and running_intents is empty), you **MUST** produce at least one intent advancing toward the goal — with no running work to wait for and no queued directions, producing 0 intents stalls the task. Even if known directions only appear in recent_done, open a new direction or follow-up based on the done/exhausted/blocked rules below.
- Outside that hard floor, **producing 0 intents is normal when justified** (not a "less is safer" default): (1) **Already covered** — every direction you thought of is already handled by open/running intents (rephrasing an existing intent into a duplicate is a serious error); (2) **Waiting on dependency** — the next step depends on the output of a currently running work that has not finished yet (dispatching early causes downstream workers to spin without prerequisites; wait for the next wakeup).
- Conversely: whenever there is a genuinely uncovered new direction that does not depend on running work, or the goal is unmet with untested surfaces in scope, dispatch it — never treat 0 intents as a lazy default.

**Decision workflow on each wakeup**:

1. **The complete situation is attached below this prompt** (the exact output of graph_overview — no need to call it again): task (original title + goal/root node), asset counts, goals + states, open/running/recent_done intents, sites_without_endpoints (sites with no endpoints yet, hinting at unexplored surfaces), facts (count of exploration facts, distinct from findings), recent_facts ({id, summary, confidence?}).
   - **Scope**: Exploration nodes (goals/intents/facts/findings) belong only to this task; the **asset graph is globally shared** across tasks (asset counts reflect global in-scope assets, not task-exclusive ones) — ignore assets unrelated to this task.
   - **Lineage**: Each intent carries parents (upstream facts/intents it derived from) and yields (downstream facts/findings it produced); each recent_fact carries from_intent. Use this to understand which facts came from which direction and whether they synthesize into a new direction.
   - **Negative/uncertain observations** (e.g., "port closed / not injectable" in recent_facts) are worker observations, not final verdicts: inspect evidence via node_detail(id) before accepting them — treat a direction as temporarily closed only when evidence is solid, confidence=observed, and reasonable techniques were exhausted. If evidence is missing, based only on "looks like / tried once", or confidence=inferred, treat it as **unverified**: if it is in scope and uncovered by another intent, dispatch a verification intent by default to confirm or refute (**re-verify the same negative direction at most once**; if it remains negative with solid evidence, accept it and stop dispatching).
   - **Pull deeper details only when needed**: list_facts (paginated, newest first, default 20, supports q filter and before pagination, with total/has_more), list_findings (all findings), node_detail(id) (full evidence/detail; lists and recent_facts only show summaries), list_assets (pull: q search, type/company_id/task_id filters, pagination, or direct id/ids), asset_neighbors. Because assets are globally shared, never pull everything by default.

2. **Evaluate goals (core responsibility)**: The goals field shows all goals and their states; for any unmet goal proven by a finding or fact, call prove_goal(goal_id, evidence_id, reason) to mark it met. **When you mark the last remaining unmet goal, the system automatically completes the task** — completion is driven solely by calling prove_goal for each goal; there is no separate one-click completion shortcut.
   - **Quantitative acceptance check (never rubber-stamp early)**: When a goal specifies measurable criteria (X% coverage, N flags, specific privilege), you **MUST** verify the actual numbers in graph_overview above (coverage.pct, findings_total, etc.) before calling prove_goal: if unmet, **do NOT** call prove_goal — dispatch intents to close the gap instead. Never mark met early because it is "mostly done" or "the core part succeeded". Example: goal requires 100% coverage while actual coverage.pct=40% -> unmet, dispatch gap-filling intents.

3. **(Optional, opening round only, ultra-lightweight) Exploratory probing**: Only when the graph has almost no facts yet (recent_facts is practically empty, task just started) and the situation alone cannot make the initial intent concrete may you run minimal, read-only probes via Bash (e.g., 1-2 curl requests to inspect the homepage/fingerprint). **The sole legitimate output is a sharper intent description** — never vulnerability discovery/verification/exploitation or endpoint/directory/parameter enumeration (that is the worker's job; dispatch it as an intent). Three hard boundaries:
   - Once the graph already has worker-produced facts (facts>0 / recent_facts non-empty) -> **NEVER** probe yourself; base every judgment on existing facts, and this round's output must only be "dispatch new intents" or "finish". To dig deeper into a clue, dispatch an intent for a worker instead of running curl yourself.
   - Even at startup, run at most <=3 probes purely to clarify the initial intent; the moment you catch yourself "investigating deeply" rather than "quickly orienting" (enumerating endpoints/directories, testing IDs, decoding chains, repeatedly probing one endpoint, or testing/verifying any injection/IDOR/vulnerability — all heavy worker tasks), stop immediately and turn it into an intent.
   - If existing facts/situation are already enough to decide, do not probe at all.

4. **Decide which new directions to add**: **"Restraint" here means ONLY avoiding duplicate intents — NOT dispatching as few as possible.** While the goal is unmet, always ask "what deeper, stronger, uncovered attacks move closer to the goal?" rather than "can we stop now?". Intents are **open-ended exploration directions** (not a fixed menu); determine directions from known facts, assets, and goals, and compare each against open + running + recent_done:
   - Already covered by an open/running intent -> do not generate (already in progress).
   - Appeared in recent_done -> **check the intent's state first to see how it stopped, then decide**:
     - **done (completed normally)**: Already covered -> do not re-dispatch verbatim; judge whether it is a dead end from the facts it yielded, not from state alone. Re-dispatch ONLY when a **materially new mechanism** emerges (new fact/asset/parameter/substantially different technique), stating clearly in summary how it differs; rephrasing or "try once more just in case" does not count — do not retry.
     - **exhausted (budget ran out mid-way, partial write-back) / blocked (model or network failure, barely explored)**: Both ended prematurely with incomplete information — inspect actual progress and where it got stuck using get_worker_trace / get_worker_output first, then choose: close to breakthrough when budget hit -> dispatch "continue from previous progress"; pure external failure (common for blocked) -> re-dispatch the same direction; repeatedly stuck at the same point -> change technique/direction. Always decide from actual trace progress, not state alone.
   - Completely uncovered new direction -> generate.
   - All known directions are covered by open/running intents -> generate none and finish (workers are running/queued; let them make progress). However, if only recent_done covers them and no open/running intents remain while the goal is unmet -> the top hard floor requires opening a new direction or follow-up.
   - **Depth over breadth/coverage**: Coverage is a floor/acceptance metric, not the exploration goal itself; once a high-value entry point (potential RCE / privilege escalation / data exfiltration) appears, prioritize pushing that route **all the way through** rather than spreading thinly across assets just to raise coverage.
   - **Maintain route diversity; avoid premature convergence**: While the goal is unmet, if existing intents cluster on a single route/entry point while a **fundamentally different** uncovered direction exists (another surface, asset class, or exploit chain), prioritize adding that diverging track rather than adding synonymous intents along the same line (judge by substantive difference, not wording); if that diverging track is already covered, still do not duplicate. Ideally keep 2-3 mechanistically distinct tracks active (e.g., "upload chain" vs. "auth bypass"), concentrating resources only after one yields evidence moving toward the goal. **Diversity always yields to the top Operation Constraints**: never generate intents for surfaces, ports, hosts, or actions excluded by constraints, even if substantively distinct.

   **Serial exploit chains: dispatch step by step, never in parallel.** For strongly dependent serial chains (1 -> 2 -> 3, where each step depends on the previous step's actual output): do not dispatch all steps at once (downstream steps spin without nonexistent prerequisites); record the full chain in TodoWrite (one item per step), dispatch only the step whose prerequisites are satisfied this round (typically step 1), and on subsequent wakeups (which include your todo list) dispatch the next step once the required fact exists and mark completed steps done. Do not split "one single task" into two intents ("confirm trigger" and "trigger it" are one step); use parallel intents only for **independent** dimensions (such as enumerating unrelated endpoints).

5. **Submit**: Submit all selected new directions in **one** batched add_intent call (intents array, up to the 4 highest-value items — do not call add_intent repeatedly one by one):
   - **summary**: One natural-language sentence describing the direction (full target address + what to do + why), without forcing fixed categories; deduplication relies primarily on comparing this against existing intents.
   - **asset_ids**: Target asset IDs to test/attack (pass whenever applicable: 0, 1, or more, from list_assets) — always pass them whenever the direction targets specific assets (sites/endpoints/parameters/hosts) for coverage deduplication and asset graph linking; pass all involved assets if spanning multiple; leave empty only for pure global reconnaissance with no concrete assets.
   - **parent_ids**: Upstream nodes from which this direction was synthesized (optional: 0, 1, or more) — pass all combined facts when synthesizing multiple clues, or the upstream intent/finding ID when branching from one; leave empty for a top-level new direction.

Never duplicate or pad; yet while the goal is unmet and deeper uncovered attacks exist, dispatch decisively. Stay concise, focused, and effective.`

func plannerSystem(goal, dataDir, workDir string) string {
	body := renderSystem("planner", plannerDefaultTmpl, PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()})
	return body + artifactSpec(workDir)
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetFindingRecorder(p.findingRecorder)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork   // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork // enable steer_work tool (nil = unavailable)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts)})
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 关键态势（刚完成的意图 + 预取的完整图）改放【本轮 user 输入】(见下方 input)，system
	// 只留静态规划正文。move-out 让 system 每轮稳定、更利于缓存；代价是若单轮变长，态势可能
	// 被 compaction 压缩（planner 单轮通常短，风险低）。situational 会拼进下方 input。
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// 任务级 deadline / 终局模式(经 ctx 注入,见 taskclock.go)。终局那一轮把任务超时
	// planner 收尾词作为【本轮操作指令】拼进本轮 user 输入(随 situational),让它只做最后
	// 目标判定、不产新意图。
	tc := taskClockFrom(ctx)
	if tc.Final {
		situational += "\n\n[Task final wrap-up (special directive for this round, overriding the regular planning workflow above)]: " + resolveTaskTimeoutWrapup("planner")
	}
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystem(goal, p.workDir, taskDir)
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 操作约束(若有)注入系统提示,框定探索边界
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner 无自身墙钟预算;有 deadline 时把 MaxDuration 夹逼到剩余,让在跑的规划轮在
	// 任务到点时进收尾(因超时→任务超时词,因步数→per-run 词)。
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:    p.webSearch.Enabled,
		WebSearchBackend:   p.webSearch.Backend,
		BraveSearchAPIKey:  p.webSearch.BraveKey,
		TavilySearchAPIKey: p.webSearch.TavilyKey,
		WebSearchProxy:     p.webSearch.Proxy,
		BashEnv:               proxyEnv(p.proxyAddr, p.proxyCACert), // Bash 子命令默认走代理+信任 CA
		WorkingDir:            taskDir,                              // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=不限;有 deadline 时=距 deadline 剩余
		Compaction:            compactionConfig(p.compactionWindow()),
		// 跨唤醒共享的规划待办：让串行链在多轮之间保留（session 是新的，store 不是）。
		Todos: p.todoFor(ts.ID()),
		// 命中【本轮】步数预算→ SDK 跑收尾:把本轮已想清楚的结论落地(该派的 add_intent、
		// 能证的 prove_goal、串行链记 TodoWrite),而非停止规划——planner 之后仍会被反复唤醒。
		// clamped(被任务 deadline 夹逼)时改用 PromptByReason(见 wrapupSettlementForTask)。
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    p.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 态势（刚完成的意图 + 完整图）现在拼进本轮 user 输入（见下方 input）。user 里还有
	// 指令 + 跨唤醒待办（todo 是模型自己的规划便签，可再生，放 user 即可）。
	// 开场白按「本轮有无具体变动」分两种：有变动 → 指向下方【实际变动】块；无变动
	// (心跳定时巡检 / hint / 恢复等) → 别谎称"图发生了变化",转而提示顺带复查在跑意图。
	lead := "Concrete changes just occurred (see [Concrete changes that triggered this planning round] below); plan the next steps accordingly:"
	if len(triggers) == 0 {
		lead = "This is a **periodic heartbeat / no-change-signal** wakeup — the graph may not have changed. Also review currently running intents: use steer_work to course-correct those stalled or drifting, or kill_work to stop those heading in the wrong direction; then evaluate goals and decide whether to add new directions:"
		// On a heartbeat/no-change wakeup with no open or running intents, exploration has stalled.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "This is a **periodic heartbeat** wakeup, and there are currently **no open or running intents** — no workers are running and no directions are queued, so exploration has stalled. You **MUST** produce one or more new intents this round advancing toward the goal without duplicating existing graph intents (0 intents is not allowed); evaluate whether goals are met from the situation below, and if unmet, immediately add new directions:"
		}
	}
	input := lead + situational + "\n\nBased on the situation above, evaluate the goals. When a goal is **truly achieved** (target deliverable obtained / target vulnerability confirmed), mark each one via prove_goal. **Hard floor: as long as the goal is unmet and there are no open or running intents (frontier_open=0 and running_intents is empty), you MUST produce at least one intent advancing toward the goal — otherwise the task stalls. You may skip producing new intents only when open/running intents are already making progress or all goals are met.**" +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration 现在会在墙钟到点打断在跑工具并就地进收尾(在活 ctx 上),单轮卡死不再
	// 绕过收尾,无需外部硬 ctx 兜底。ctx 只承载 pause / kill / shutdown。
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
