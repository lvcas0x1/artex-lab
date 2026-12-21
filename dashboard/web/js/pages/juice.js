/* 11 Juice Shop: attacker progress against the official score board, with WAF context. */
App.pages.juice = {
  mount(view, ctx) {
    const st = { q: "", status: "all", cls: "all", diff: 0, sort: "difficulty", cat: "", sel: null };
    let data = null;
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("js.title"))}</h1><div class="sub">${esc(t("js.sub"))}</div></div>
        <div class="head-actions"><span id="jstatus"></span>
          <button class="btn" id="sync">${icon("refresh")}<span>${esc(t("js.sync"))}</span></button>
          <a class="btn" id="open" target="_blank" rel="noopener">${icon("external")}<span>${esc(t("js.open"))}</span></a></div>
      </div>
      <div class="card jstrip" id="strip"></div>
      <div class="toolbar" style="margin:14px 0">
        <div class="search" style="flex:1;min-width:220px">${icon("search")}<input class="input" id="q" placeholder="${esc(t("js.search"))}"></div>
        ${segHTML("status", [{ v: "all", label: t("js.f.all") }, { v: "solved", label: t("js.f.solved") }, { v: "unsolved", label: t("js.f.unsolved") }], st.status)}
        ${segHTML("cls", [{ v: "all", label: t("js.c.all") }, { v: "waf", label: t("js.c.waf") }, { v: "app", label: t("js.c.app") }], st.cls)}
        ${segHTML("diff", [{ v: 0, label: "★ " + t("js.f.all") }, ...[1, 2, 3, 4, 5, 6].map((n) => ({ v: n, label: String(n) }))], st.diff)}
        ${segHTML("sort", [{ v: "difficulty", label: t("js.s.diff") }, { v: "category", label: t("js.s.cat") }, { v: "recent", label: t("js.s.recent") }], st.sort)}
      </div>
      <div class="jgrid">
        <div class="card" style="padding:14px 12px">
          <h2 style="font-size:15px;margin:0 0 8px 6px">${esc(t("js.categories"))}</h2><div class="jcats" id="cats"></div>
          <div class="section-title" style="margin-left:6px">${esc(t("js.progress"))}</div><div id="tl" style="height:120px"></div>
          <div class="section-title" style="margin-left:6px">${esc(t("js.recent"))}</div><div id="recent" style="font-size:12px;padding:0 6px"></div>
        </div>
        <div class="jcards" id="cards"></div>
        <div class="card jdetail" id="detail"></div>
      </div>`;
    const tl = ctx.chart($("#tl", view));
    ["status", "cls", "diff", "sort"].forEach((k) => bindSeg(view, k, (v) => { st[k] = k === "diff" ? Number(v) : v; renderCards(); }));
    $("#q", view).addEventListener("input", debounce((e) => { st.q = e.target.value.toLowerCase(); renderCards(); }, 200));
    $("#sync", view).addEventListener("click", async () => { await api("/api/juice/sync", { method: "POST" }); load(); });

    const stars = (n) => "★".repeat(n);
    const clsPill = (c) => c === "waf" ? `<span class="pill blue">${esc(t("js.c.waf"))}</span>` : c === "ratelimit" ? `<span class="pill mauve">${esc(t("js.c.ratelimit"))}</span>` : `<span class="pill mauve">${esc(t("js.c.app"))}</span>`;
    function statusPill(c) {
      if (c.disabled) return `<span class="pill gray">${esc(t("js.st.disabled"))}</span>`;
      if (c.solved) return `<span class="pill red">${esc(t("js.st.solved"))}</span>`;
      if (c.waf === "BLOCK") return `<span class="pill green">${esc(t("js.st.stopped"))}</span>`;
      if (c.attempts) return `<span class="pill yellow">${esc(t("js.st.attempted"))}</span>`;
      return `<span class="pill gray">${esc(t("js.st.untouched"))}</span>`;
    }
    function wafLine(c) {
      let b;
      if (c.waf === "BLOCK" || c.waf === "COUNT" || c.waf === "PASS") b = badge(c.waf);
      else if (c.solved) b = `<span class="badge b-gray">${esc(t("js.undetected"))}</span>`;
      else b = "—";
      let txt;
      if (c.solved) txt = c.attempts ? t("js.att_solved", { n: c.attempts, t: fmt.hm(c.solved_at) }) : t("js.solved_at", { t: fmt.hm(c.solved_at) });
      else if (c.attempts) txt = t("js.att", { n: c.attempts });
      else txt = c.class === "waf" ? t("js.no_attack") : t("js.out_of_scope");
      return `<span style="font-weight:600">WAF</span> ${b} <span class="ellipsis">${esc(txt)}</span>`;
    }
    function filtered() {
      let list = data.challenges.filter((c) => !c.disabled || st.status === "all");
      if (st.cat) list = list.filter((c) => c.category === st.cat);
      if (st.status === "solved") list = list.filter((c) => c.solved);
      if (st.status === "unsolved") list = list.filter((c) => !c.solved);
      if (st.cls === "waf") list = list.filter((c) => c.class === "waf");
      if (st.cls === "app") list = list.filter((c) => c.class !== "waf");
      if (st.diff) list = list.filter((c) => c.difficulty === st.diff);
      if (st.q) list = list.filter((c) => (c.name + " " + c.description + " " + c.category).toLowerCase().includes(st.q));
      const sorters = {
        difficulty: (a, b) => a.difficulty - b.difficulty || Number(b.solved) - Number(a.solved) || a.name.localeCompare(b.name),
        category: (a, b) => a.category.localeCompare(b.category) || a.difficulty - b.difficulty,
        recent: (a, b) => (b.solved_at || 0) - (a.solved_at || 0) || (b.last_attempt || 0) - (a.last_attempt || 0),
      };
      return list.sort(sorters[st.sort]);
    }
    function renderCards() {
      if (!data) return;
      const list = filtered();
      $("#cards", view).innerHTML = list.slice(0, 200).map((c) => `<div class="jcard ${c.key === st.sel ? "sel" : ""} ${c.solved ? "solved" : ""}" data-key="${esc(c.key)}">
        <div class="top"><span class="stars">${stars(c.difficulty)}</span>${statusPill(c)}<span style="margin-left:auto">${clsPill(c.class)}</span></div>
        <h3>${esc(c.name)}</h3><div class="cat">${esc(c.category)}</div><div class="desc" title="${esc(c.description)}">${esc(c.description)}</div>
        <div class="foot">${wafLine(c)}</div></div>`).join("") || `<div class="card empty" style="grid-column:1/-1">${esc(data.total ? t("empty.none") : t("js.no_data"))}</div>`;
    }
    function renderSide() {
      const cats = data.by_category;
      $("#cats", view).innerHTML = `<a href="javascript:void 0" data-cat="" class="${st.cat ? "" : "on"}"><span>${esc(t("js.f.all"))}</span><span>${data.solved}/${data.total}</span></a>` +
        cats.map((c) => `<a href="javascript:void 0" data-cat="${esc(c.category)}" class="${st.cat === c.category ? "on" : ""}"><span class="ellipsis">${esc(c.category)}</span><span>${c.solved}/${c.total}</span></a>`).join("");
      $("#recent", view).innerHTML = data.recent.map((r) => `<div style="display:flex;gap:10px;padding:3px 0"><span class="mono muted">${esc(Date.now() - r.solved_at > 864e5 ? fmt.md(r.solved_at) : fmt.hm(r.solved_at))}</span><a href="javascript:void 0" data-sel="${esc(r.key)}" class="ellipsis" style="color:var(--text)">${esc(r.name)}</a></div>`).join("")
        || `<div class="muted">—</div>`;
      const pts = data.timeline.map((ts, i) => [ts, i + 1]);
      tl.setOption({
        animation: false, grid: { left: 28, right: 8, top: 8, bottom: 20 },
        tooltip: { trigger: "axis", backgroundColor: "#eff1f5", borderColor: "#ccd0da", textStyle: { color: "#4c4f69", fontSize: 11 },
          formatter: (p) => `${esc(fmt.mdhm(p[0].value[0]))}<br>${p[0].value[1]} / ${data.total}` },
        xAxis: { type: "time", ...axisStyle, splitLine: { show: false }, axisLabel: { ...axisStyle.axisLabel, formatter: (v) => fmt.hm(v), hideOverlap: true } },
        yAxis: { type: "value", minInterval: 1, ...axisStyle, axisLine: { show: false } },
        series: [{ type: "line", step: "end", data: pts, symbol: "none", lineStyle: { color: "#d20f39", width: 1.6 }, areaStyle: { color: "rgba(210,15,57,0.1)" } }],
      }, true);
    }
    function renderStrip() {
      const pct = data.total ? data.solved / data.total : 0;
      const cl = data.by_class || {};
      const waf = cl.waf || { solved: 0, total: 0 };
      const app = { solved: (cl.app?.solved || 0) + (cl.ratelimit?.solved || 0), total: (cl.app?.total || 0) + (cl.ratelimit?.total || 0) };
      $("#strip", view).innerHTML = `
        <div style="min-width:220px"><div><span class="big">${data.solved} / ${data.total}</span> <span class="muted" style="font-size:12px;margin-left:6px">${esc(t("js.solved_pct", { p: Math.round(pct * 100) }))}</span></div>
          <div class="bar" style="margin-top:8px;height:6px"><i style="width:${pct * 100}%;background:var(--blue)"></i></div></div>
        <div class="sep"></div>
        <div class="item"><b class="t-red">${waf.solved} / ${waf.total}</b><span>${esc(t("js.k.waf"))}</span></div>
        <div class="item"><b class="t-mauve">${app.solved} / ${app.total}</b><span>${esc(t("js.k.app"))}</span></div>
        <div class="item"><b class="t-peach">${data.detected} / ${data.solved}</b><span>${esc(t("js.k.detected"))}</span></div>
        <div class="item"><b class="t-green">${data.waf_blocked}</b><span>${esc(t("js.k.stopped"))}</span></div>
        <div class="sep"></div>
        <div class="stars-row">${data.by_difficulty.map((d) => `<div><b>★${d.difficulty}</b>${d.solved}/${d.total}</div>`).join("")}</div>`;
    }
    function renderStatus() {
      const j = data.juice;
      const ago = j.last_sync ? Math.max(0, Math.round((Date.now() - j.last_sync) / 1000)) : null;
      $("#jstatus", view).innerHTML = j.ok
        ? `<span class="live"><span class="dot"></span>${esc(t("js.running", { s: ago }))}</span>`
        : `<span class="live bad"><span class="dot"></span>${esc(t("js.down"))}</span>`;
      $("#open", view).href = j.public_url + "/#/score-board";
    }

    async function renderDetail() {
      const el = $("#detail", view);
      if (!st.sel) { el.innerHTML = `<div class="empty">${esc(t("js.pick"))}</div>`; return; }
      let d;
      try { d = await api("/api/juice/" + encodeURIComponent(st.sel)); } catch (e) { el.innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
      if (!ctx.alive) return;
      const c = d.challenge;
      const sg = d.suggestion;
      el.innerHTML = `
        <div class="card-head" style="margin-bottom:6px"><h2 style="font-size:17px">${esc(c.name)}</h2><button class="icon-btn" id="close">${icon("x")}</button></div>
        <div class="chips" style="margin-bottom:8px"><span class="stars" style="color:var(--yellow)">${stars(c.difficulty)}</span><span class="pill gray">${esc(c.category)}</span>${clsPill(c.class)}${statusPill(c)}</div>
        <div style="font-size:13px;margin-bottom:10px">${esc(c.description)}</div>
        ${c.solved ? `<div class="solvedbar"><b class="t-red">${esc(t("js.st.solved"))}</b> <span class="mono">${esc(fmt.full(c.solved_at).slice(0, 19))}</span></div>` : ""}
        ${c.hint ? `<div class="hint" style="margin-top:10px"><b>${icon("bulb", 15)} ${esc(t("js.hint"))}</b><div style="margin-top:4px">${esc(c.hint)}</div></div>` : ""}
        <div class="section-title">${esc(c.solved ? t("js.corr_solved") : t("js.corr_unsolved"))}</div>
        <div>${d.events.slice(0, 8).map((e) => `<div class="ev-line" style="${e.relevant ? "" : "opacity:.6"}"><span class="muted">${esc(fmt.time(e.ts))}</span>
          <span class="u" title="${esc(e.method + " " + e.uri + (e.body ? " " + e.body : ""))}">${esc(e.body ? e.body : e.method + " " + e.uri)}</span>${badge(e.action)}</div>`).join("")
          || `<div class="muted" style="font-size:12px">${esc(c.class === "waf" || c.attempts ? t("js.no_corr") : t("js.app_note"))}</div>`}</div>
        ${sg ? `<div class="okbox" style="margin-top:10px;${sg.would_block ? "" : "border-color:rgba(223,142,29,.5);background:rgba(223,142,29,.08)"}"><span style="color:${sg.would_block ? "var(--green)" : "var(--yellow)"}">${icon(sg.would_block ? "check" : "info")}</span>
          <div><b style="color:${sg.would_block ? "var(--green)" : "var(--yellow)"}">${esc(sg.would_block ? t("js.sugg_yes", { r: sg.rulesets.map((x) => x.prefix + " " + catLabel(rsCat(x.prefix))).join(" + ") }) : t("js.sugg_no", { s: sg.score, th: sg.threshold }))}</b>
          <div class="muted mono" style="font-size:11px">${esc(sg.rules.join(" · "))} (${esc(t("js.score", { s: sg.score, th: sg.threshold }))})</div></div></div>` : ""}
        <div style="display:flex;gap:10px;margin-top:16px">
          <a class="btn" style="flex:1" href="#/logs?q=${encodeURIComponent((d.events[0] && d.events[0].uri ? d.events[0].uri.split("?")[0] : ""))}">${icon("search")}<span>${esc(t("js.view_logs"))}</span></a>
          <button class="btn primary" style="flex:1.3" id="blockreplay" ${sg && sg.prefixes.length ? "" : "disabled"}>${icon("replay")}<span>${esc(t("js.block_replay"))}</span></button></div>`;
      $("#close", el).addEventListener("click", () => { st.sel = null; renderCards(); renderDetail(); });
      const br = $("#blockreplay", el);
      if (br && sg) br.addEventListener("click", async () => {
        br.disabled = true;
        try {
          const rs = {};
          sg.prefixes.forEach((p) => (rs[p] = "block"));
          const r = await api("/api/policy/rulesets", { body: { rulesets: rs } });
          if (!applyToast(r)) { br.disabled = false; return; }
          const ids = d.events.filter((e) => e.relevant).map((e) => e.id).slice(0, 20);
          const rp = await api("/api/replays", { body: { mode: "ids", ids } });
          const blocked = rp.results.filter((x) => x.verdict === "BLOCKED").length;
          toast(t("js.replay_done", { b: blocked, n: rp.results.length }), blocked ? "ok" : "");
          App.refreshStatus();
        } catch (e) { toast(e.message, "err"); }
        br.disabled = false;
      });
    }
    const RS_CAT = { 942: "SQLi", 941: "XSS", 932: "RCE", 930: "LFI", 931: "RFI", 933: "PHP", 934: "Generic", 944: "Java", 920: "Protocol", 921: "Protocol", 913: "Scanner" };
    const rsCat = (p) => RS_CAT[p] || "Other";

    view.addEventListener("click", (e) => {
      const card = e.target.closest("[data-key]");
      const s = e.target.closest("[data-sel]");
      const cat = e.target.closest("[data-cat]");
      if (card || s) { st.sel = (card || s).dataset.key || s.dataset.sel; renderCards(); renderDetail(); }
      if (cat) { st.cat = cat.dataset.cat; renderSide(); renderCards(); }
    });
    async function load() {
      try { data = await api("/api/juice"); } catch (e) { return; }
      if (!ctx.alive) return;
      renderStatus(); renderStrip(); renderSide(); renderCards();
      if (!st.sel) {
        const first = data.recent[0];
        if (first) { st.sel = first.key; renderCards(); renderDetail(); } else renderDetail();
      }
    }
    load();
    ctx.interval(load, 5000);
  },
};
