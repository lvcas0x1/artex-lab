/* 03 Rulesets: global PL/thresholds and per-ruleset Count/Block. */
App.pages.rulesets = {
  mount(view, ctx) {
    let saved = null; // policy from server
    let draft = null;
    let list = [];
    let filter = "";

    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.rulesets"))}</h1><div class="sub">${esc(t("rs.sub"))}</div></div>
        <div class="head-actions"><span class="pill peach hidden" id="pending"></span>
          <button class="btn" id="discard">${esc(t("btn.discard"))}</button>
          <button class="btn primary" id="apply">${icon("check")}<span>${esc(t("btn.validate_apply"))}</span></button></div>
      </div>
      <div class="card">
        <div class="card-head"><h2>${esc(t("rs.global"))}</h2></div>
        <div style="display:flex;gap:28px;align-items:flex-end;flex-wrap:wrap">
          <label class="field">Paranoia Level<span id="pl"></span></label>
          <label class="field">${esc(t("rs.in_thr"))}<input class="input mono" id="thr-in" type="number" min="1" max="1000" style="width:90px"></label>
          <label class="field">${esc(t("rs.out_thr"))}<input class="input mono" id="thr-out" type="number" min="1" max="1000" style="width:90px"></label>
          <div style="margin-left:auto" class="field"><span style="font-size:12px;color:var(--subtext1)">${esc(t("rs.bulk"))}</span>
            <div class="toolbar"><button class="btn" id="all-count">${esc(t("rs.all_count"))}</button><button class="btn" id="all-block">${esc(t("rs.all_block"))}</button></div></div>
        </div>
        <div class="info" style="margin-top:14px">${icon("info")}<span>${esc(t("rs.info"))}</span></div>
        <div id="engine-warn"></div>
      </div>
      <div class="card mt">
        <div class="card-head"><h2>${esc(t("rs.crs"))} <span class="muted mono" id="crsver" style="font-size:12px;font-weight:400"></span></h2>
          <div class="search" style="width:240px">${icon("search")}<input class="input" id="filter" placeholder="${esc(t("rs.search"))}"></div></div>
        <table class="tbl"><colgroup><col style="width:70px"><col><col style="width:70px"><col style="width:76px"><col style="width:90px"><col style="width:150px"></colgroup>
          <thead><tr><th>ID</th><th>${esc(t("rs.ruleset"))}</th><th class="right">${esc(t("rs.rules"))}</th><th class="right">${esc(t("rs.hits24"))}</th><th>${esc(t("rs.last"))}</th><th>${esc(t("rs.mode"))}</th></tr></thead>
          <tbody id="rows"></tbody></table>
      </div>`;

    function pendingCount() {
      if (!saved || !draft) return 0;
      let n = 0;
      if (draft.paranoia !== saved.paranoia) n++;
      if (draft.inbound_threshold !== saved.inbound_threshold) n++;
      if (draft.outbound_threshold !== saved.outbound_threshold) n++;
      for (const k in draft.rulesets) if (draft.rulesets[k] !== saved.rulesets[k]) n++;
      return n;
    }
    function renderPending() {
      const n = pendingCount();
      const el = $("#pending", view);
      el.textContent = "● " + t("rs.pending", { n });
      el.classList.toggle("hidden", n === 0);
      $("#discard", view).disabled = n === 0;
    }
    function renderGlobal() {
      $("#pl", view).innerHTML = segHTML("pl", [1, 2, 3, 4].map((n) => ({ v: n, label: "PL" + n })), draft.paranoia);
      bindSeg(view, "pl", (v) => { draft.paranoia = Number(v); renderPending(); });
      $("#thr-in", view).value = draft.inbound_threshold;
      $("#thr-out", view).value = draft.outbound_threshold;
      $("#engine-warn", view).innerHTML = saved.engine !== "On"
        ? `<div class="info" style="margin-top:8px;background:rgba(223,142,29,.13)">${icon("info")}<span>${esc(t("rs.engine_warn", { e: saved.engine }))}</span></div>` : "";
    }
    function renderRows() {
      const f = filter.toLowerCase();
      const rows = list.filter((r) => !f || (r.prefix + " " + r.name + " " + r.file).toLowerCase().includes(f));
      $("#rows", view).innerHTML = rows.map((r) => {
        const mode = draft.rulesets[r.prefix] || "count";
        const changed = mode !== saved.rulesets[r.prefix];
        const hitColor = r.hits_24h >= 300 ? "var(--red)" : r.hits_24h >= 100 ? "var(--peach)" : "var(--text)";
        return `<tr class="${changed ? "changed" : ""}">
          <td class="mono t-blue" style="font-size:14px">${esc(r.prefix)}</td>
          <td><span style="font-size:14px">${esc(r.name)}</span> <span class="mono dim" style="font-size:10px;margin-left:6px">${esc(r.file)}</span>
            ${changed ? `<span class="pill peach" style="margin-left:6px;font-size:10px">${esc(t("rs.changed"))}</span>` : ""}</td>
          <td class="mono right">${r.rule_count}</td>
          <td class="mono right" style="color:${hitColor};font-weight:${r.hits_24h >= 100 ? 600 : 400}">${fmt.num(r.hits_24h)}</td>
          <td class="mono">${r.last_hit ? esc(fmt.time(r.last_hit)) : "—"}</td>
          <td>${segHTML("m" + r.prefix, [{ v: "count", label: "Count", cls: "count" }, { v: "block", label: "Block", cls: "block" }], mode, "mode")}</td></tr>`;
      }).join("") || `<tr><td colspan="6" class="empty">${esc(t("empty.none"))}</td></tr>`;
      rows.forEach((r) => bindSeg(view, "m" + r.prefix, (v) => { draft.rulesets[r.prefix] = v; renderRows(); renderPending(); }));
    }

    async function load() {
      const d = await api("/api/rulesets");
      if (!ctx.alive) return;
      saved = d.policy;
      draft = JSON.parse(JSON.stringify({ paranoia: saved.paranoia, inbound_threshold: saved.inbound_threshold, outbound_threshold: saved.outbound_threshold, rulesets: saved.rulesets }));
      list = d.rulesets;
      $("#crsver", view).textContent = d.crs_version ? "v" + d.crs_version : "";
      renderGlobal();
      renderRows();
      renderPending();
    }
    $("#thr-in", view).addEventListener("input", (e) => { draft.inbound_threshold = Number(e.target.value) || 0; renderPending(); });
    $("#thr-out", view).addEventListener("input", (e) => { draft.outbound_threshold = Number(e.target.value) || 0; renderPending(); });
    $("#filter", view).addEventListener("input", (e) => { filter = e.target.value; renderRows(); });
    $("#all-count", view).addEventListener("click", () => { for (const k in draft.rulesets) draft.rulesets[k] = "count"; renderRows(); renderPending(); });
    $("#all-block", view).addEventListener("click", () => { for (const k in draft.rulesets) draft.rulesets[k] = "block"; renderRows(); renderPending(); });
    $("#discard", view).addEventListener("click", load);
    $("#apply", view).addEventListener("click", async () => {
      const btn = $("#apply", view);
      btn.disabled = true;
      btn.innerHTML = `${icon("refresh")}<span>${esc(t("btn.applying"))}</span>`;
      try {
        const r = await api("/api/policy/rulesets", { body: draft });
        applyToast(r);
        await load();
        App.refreshStatus();
      } catch (e) { toast(e.message, "err"); }
      btn.disabled = false;
      btn.innerHTML = `${icon("check")}<span>${esc(t("btn.validate_apply"))}</span>`;
    });
    load().catch((e) => toast(e.message, "err"));
  },
};
