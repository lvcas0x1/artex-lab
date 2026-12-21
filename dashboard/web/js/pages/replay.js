/* 07 Attack replay: resend recorded attacks to the WAF under the current policy. */
App.pages.replay = {
  mount(view, ctx) {
    let mode = "counted";
    let method = "GET";
    let vfilter = "";
    const selected = () => JSON.parse(sessionStorage.getItem("wafc.replay.ids") || "[]");

    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.replay"))}</h1><div class="sub">${esc(t("rp.sub"))}</div></div>
        <div class="head-actions"><button class="btn" id="clear">${icon("trash")}<span>${esc(t("rp.clear"))}</span></button></div>
      </div>
      <div class="grid" style="grid-template-columns:minmax(0,1.5fr) minmax(0,0.85fr)">
        <div class="card"><div class="card-head"><h2>${esc(t("rp.run"))}</h2></div>
          <div style="display:flex;gap:16px;align-items:flex-end;flex-wrap:wrap">
            <label class="field">${esc(t("rp.target"))}<span id="mode"></span></label>
            <label class="field">${esc(t("rp.dest"))}<span class="input mono" id="dest" style="display:flex;align-items:center;width:220px"></span></label>
            <button class="btn primary" id="run">${icon("replay")}<span>${esc(t("rp.go"))}</span></button>
          </div>
          <div style="border-top:1px solid var(--surface0);margin:16px 0 12px"></div>
          <div style="display:flex;gap:12px;align-items:flex-end;flex-wrap:wrap">
            <label class="field">${esc(t("rp.probe"))}${segHTML("method", ["GET", "POST", "PUT"].map((m) => ({ v: m, label: m })), method)}</label>
            <label class="field" style="flex:1;min-width:220px">${esc(t("rp.path"))}<input class="input mono" id="path" value="/rest/products/search?q=1' OR 1=1--"></label>
            <label class="field hidden" id="body-f" style="flex:1;min-width:180px">Body<input class="input mono" id="body" value='{"email":"&apos; OR 1=1--","password":"x"}'></label>
            <button class="btn" id="probe">${icon("send")}<span>${esc(t("rp.send"))}</span></button>
          </div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("rp.latest"))}</h2><span class="meta mono" id="sum-meta"></span></div><div id="summary"></div></div>
      </div>
      <div class="card mt"><div class="card-head"><h2>${esc(t("rp.history"))}</h2>
        ${segHTML("vf", [{ v: "", label: t("rp.f.all") }, { v: "blocked", label: t("rp.f.blocked") }, { v: "passed", label: t("rp.f.passed") }], vfilter)}</div>
        <table class="tbl"><colgroup><col style="width:84px"><col style="width:64px"><col><col style="width:110px"><col style="width:110px"><col style="width:110px"><col style="width:78px"><col style="width:170px"></colgroup>
          <thead><tr><th>${esc(t("col.time"))}</th><th>${esc(t("col.method"))}</th><th>${esc(t("rp.request"))}</th><th>${esc(t("rp.before"))}</th><th>${esc(t("rp.after"))}</th><th>${esc(t("rp.verdict"))}</th><th class="right">${esc(t("rp.latency"))}</th><th>${esc(t("rp.policy"))}</th></tr></thead>
          <tbody id="rows"></tbody></table></div>`;

    function renderMode() {
      const n = selected().length;
      $("#mode", view).innerHTML = segHTML("mode", [{ v: "counted", label: t("rp.m.counted") }, { v: "all", label: t("rp.m.all") }, { v: "ids", label: t("rp.m.ids", { n }) }], mode);
      bindSeg(view, "mode", (v) => (mode = v));
    }
    renderMode();
    bindSeg(view, "method", (v) => { method = v; $("#body-f", view).classList.toggle("hidden", v === "GET"); });
    bindSeg(view, "vf", (v) => { vfilter = v; load(); });

    function verdictPill(r) {
      if (r.verdict === "ERROR") return `<span class="pill gray">${esc(t("rp.v.error"))}</span>`;
      if (r.verdict === "BLOCKED") return `<span class="pill green">${esc(t("rp.v.blocked"))}</span>`;
      return `<span class="pill peach">${esc(t("rp.v.passed"))}</span>`;
    }
    function renderSummary(s) {
      if (!s.batch) { $("#summary", view).innerHTML = `<div class="empty">${esc(t("rp.none"))}</div>`; $("#sum-meta", view).textContent = ""; return; }
      $("#sum-meta", view).textContent = `${fmt.time(s.ts)} · ${t("unit.count", { n: s.count })}`;
      const v = s.verdict || {};
      const box = (n, label, color, bg) => `<div style="background:${bg};border-radius:8px;padding:10px 14px"><div class="mono" style="font-size:22px;font-weight:600;color:${color}">${n || 0}</div><div style="font-size:12px;color:${color}">${esc(label)}</div></div>`;
      const bar = (obj) => {
        const total = Object.values(obj).reduce((a, b) => a + b, 0) || 1;
        const seg = [["BLOCK", "#d20f39"], ["COUNT", "#df8e1d"], ["PASS", "#40a02b"], ["PROBE", "#8c8fa1"], ["ERROR", "#9ca0b0"]];
        return `<div class="stack-bar">${seg.filter(([k]) => obj[k]).map(([k, c]) => `<div style="flex:${obj[k] / total};background:${c}">${obj[k] / total > 0.2 ? k + " " + obj[k] : obj[k]}</div>`).join("")}</div>`;
      };
      $("#summary", view).innerHTML = `
        <div class="grid g3" style="gap:10px">${box(v.BLOCKED, t("rp.v.blocked"), "var(--green)", "rgba(64,160,43,.12)")}${box(v.PASSED, t("rp.v.passed"), "var(--peach)", "rgba(254,100,11,.1)")}${box(v.ERROR, t("rp.v.error"), "var(--overlay1)", "var(--crust)")}</div>
        <div style="display:grid;grid-template-columns:54px 1fr;gap:8px 10px;align-items:center;margin-top:14px;font-size:12px">
          <span class="muted">Before</span>${bar(s.before || {})}<span class="muted">After</span>${bar(s.after || {})}</div>`;
    }
    async function load() {
      let d;
      try { d = await api("/api/replays?verdict=" + vfilter); } catch (e) { return; }
      if (!ctx.alive) return;
      $("#dest", view).textContent = d.waf_target;
      renderSummary(d.summary);
      $("#rows", view).innerHTML = d.replays.map((r) => `<tr>
        <td class="mono">${esc(fmt.time(r.ts))}</td><td class="mono" style="font-size:11px">${esc(r.method)}</td>
        <td class="mono" title="${esc(r.uri + (r.body ? " " + r.body : ""))}">${esc(r.uri)}${r.body ? ` <span class="dim">${esc(r.body)}</span>` : ""}</td>
        <td>${r.before_action === "PROBE" ? `<span class="badge b-gray">PROBE</span>` : badge(r.before_action, r.before_status)}</td>
        <td>${r.after_action === "ERROR" ? `<span class="badge b-error" title="${esc(r.error)}">ERROR —</span>` : badge(r.after_action, r.after_status)}</td>
        <td>${verdictPill(r)}</td><td class="mono right">${r.after_action === "ERROR" ? "—" : r.latency_ms.toFixed(1) + "ms"}</td>
        <td class="mono muted" style="font-size:11.5px">${esc(r.policy)}</td></tr>`).join("") || `<tr><td colspan="8" class="empty">${esc(t("rp.none"))}</td></tr>`;
    }
    $("#run", view).addEventListener("click", async () => {
      const b = $("#run", view);
      b.disabled = true;
      try {
        const body = { mode, ids: mode === "ids" ? selected() : [] };
        const r = await api("/api/replays", { body });
        if (!r.results.length) toast(t("rp.no_targets"));
        if (mode === "ids") { sessionStorage.removeItem("wafc.replay.ids"); renderMode(); }
        await load();
      } catch (e) { toast(e.message, "err"); }
      b.disabled = false;
    });
    $("#probe", view).addEventListener("click", async () => {
      const b = $("#probe", view);
      b.disabled = true;
      try {
        const r = await api("/api/replays/probe", { body: { method, path: $("#path", view).value, body: method === "GET" ? "" : $("#body", view).value } });
        toast(`${r.result.method} ${r.result.uri} → ${r.result.after_status || r.result.error}`, r.result.after_action === "BLOCK" ? "ok" : "");
        await load();
      } catch (e) { toast(e.message, "err"); }
      b.disabled = false;
    });
    $("#clear", view).addEventListener("click", async () => {
      if (!confirm(t("rp.confirm_clear"))) return;
      await api("/api/replays", { method: "DELETE" });
      load();
    });
    load();
  },
};
