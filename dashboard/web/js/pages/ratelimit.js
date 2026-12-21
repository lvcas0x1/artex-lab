/* 09 Rate limiting: nginx limit_req managed from the dashboard. */
App.pages.ratelimit = {
  mount(view, ctx) {
    let rules = [];
    let savedJSON = "[]";
    let sel = 0;
    let hits = {};
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.ratelimit"))}</h1><div class="sub">${esc(t("rl.sub"))}</div></div>
        <div class="head-actions"><span class="pill peach hidden" id="pending">● ${esc(t("rl.pending"))}</span>
          <button class="btn" id="new">${icon("plus")}<span>${esc(t("cr.new"))}</span></button>
          <button class="btn primary" id="apply">${icon("check")}<span>${esc(t("btn.validate_apply"))}</span></button></div>
      </div>
      <div class="grid g3">
        <div class="card kpi"><div class="label"><span class="dot red"></span>${esc(t("rl.k.rejected"))}</div><div class="value" id="k-rej">—</div><div class="note" id="n-rej"></div></div>
        <div class="card kpi"><div class="label"><span class="dot peach"></span>${esc(t("rl.k.limited"))}</div><div class="value" id="k-lim">—</div><div class="note">${esc(t("rl.n.limited"))}</div></div>
        <div class="card kpi"><div class="label"><span class="dot mauve"></span>${esc(t("rl.k.bans"))}</div><div class="value" id="k-ban">—</div><div class="note">${esc(t("rl.n.bans"))}</div></div>
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,1.3fr) minmax(0,1fr);align-items:start">
        <div class="card"><div class="card-head"><h2>${esc(t("rl.rules"))}</h2><span class="meta" id="meta"></span></div>
          <table class="tbl"><colgroup><col style="width:130px"><col><col style="width:70px"><col style="width:50px"><col style="width:66px"><col style="width:66px"><col style="width:54px"></colgroup>
            <thead><tr><th>${esc(t("col.name"))}</th><th>${esc(t("rl.paths"))}</th><th>${esc(t("rl.rate"))}</th><th class="right">burst</th><th>${esc(t("rl.over"))}</th><th class="right">${esc(t("rl.hits"))}</th><th>${esc(t("cr.enabled"))}</th></tr></thead>
            <tbody id="rows"></tbody></table>
          <div class="info" style="margin-top:12px">${icon("info")}<span>${esc(t("rl.info"))}</span></div></div>
        <div class="card" id="editor"></div>
      </div>`;

    const changed = () => JSON.stringify(rules) !== savedJSON;
    function renderPending() { $("#pending", view).classList.toggle("hidden", !changed()); }
    const keyLbl = (r) => r.key === "ip_path" ? t("rl.key.ip_path") : r.key === "header" ? t("rl.key.header") + ": " + (r.header || "?") : "IP";
    function renderList() {
      $("#meta", view).textContent = t("unit.count", { n: rules.length });
      $("#rows", view).innerHTML = rules.map((r, i) => `<tr class="clickable ${i === sel ? "sel" : ""} ${r.enabled ? "" : "off"}" data-i="${i}">
        <td><span class="ellipsis" style="display:block;font-size:13.5px">${esc(r.name || "—")}</span><span class="sub-line" style="font-family:var(--font)">${esc(t("rl.key"))}: ${esc(keyLbl(r))}</span></td>
        <td class="mono" title="${esc(r.paths.join(" · "))}">${esc(r.paths.join(" · "))}</td>
        <td class="mono" style="font-weight:600">${r.rate}${esc(r.unit)}</td><td class="mono right">${r.burst}</td>
        <td>${r.action === "block" ? `<span class="badge b-block">429</span>` : `<span class="badge b-count">Count</span>`}</td>
        <td class="mono right" style="color:${(hits[r.id] || 0) > 100 ? "var(--red)" : "var(--text)"};font-weight:600">${fmt.num(hits[r.id] || 0)}</td>
        <td><label class="switch"><input type="checkbox" data-en="${i}" ${r.enabled ? "checked" : ""}><span></span></label></td></tr>`).join("")
        || `<tr><td colspan="7" class="empty">${esc(t("rl.empty"))}</td></tr>`;
    }
    const preview = debounce(async () => {
      const r = rules[sel];
      if (!r) return;
      try {
        const d = await api("/api/ratelimits/preview", { body: { rule: r } });
        const el = $("#preview", view);
        if (el) el.innerHTML = esc(d.text).replace(/(limit_req_zone|limit_req_status|limit_req_dry_run|limit_req|location|include|access_log|set|client_max_body_size)\b/g, '<span class="hl-kw">$1</span>').replace(/(\$[a-z_]+)/g, '<span class="hl-act">$1</span>');
      } catch (e) {}
    }, 250);
    function renderEditor() {
      const ed = $("#editor", view);
      const r = rules[sel];
      if (!r) { ed.innerHTML = `<div class="empty">${esc(t("rl.empty"))}</div>`; return; }
      ed.innerHTML = `
        <div class="card-head"><h2>${esc(t("rl.edit"))} · ${esc(r.name || "")}</h2><button class="icon-btn" id="del" title="${esc(t("btn.delete"))}">${icon("trash")}</button></div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
          <label class="field">${esc(t("col.name"))}<input class="input" data-f="name" value="${esc(r.name)}"></label>
          <label class="field">${esc(t("rl.paths"))}<input class="input mono" data-f="paths" value="${esc(r.paths.join(" "))}" placeholder="/rest/user/login"></label></div>
        <div style="display:flex;gap:14px;margin-top:12px;align-items:flex-end;flex-wrap:wrap">
          <label class="field">${esc(t("rl.key"))}${segHTML("key", [{ v: "ip", label: "IP" }, { v: "ip_path", label: t("rl.key.ip_path") }, { v: "header", label: t("rl.key.header") }], r.key)}</label>
          <label class="field ${r.key === "header" ? "" : "hidden"}" id="hdr-f">Header<input class="input mono" data-f="header" value="${esc(r.header || "")}" style="width:120px" placeholder="X-Api-Key"></label>
          <label class="field">${esc(t("rl.rate"))}<span style="display:flex;gap:6px"><input class="input mono" type="number" min="1" data-f="rate" value="${r.rate}" style="width:64px">${segHTML("unit", [{ v: "r/s", label: "r/s" }, { v: "r/m", label: "r/m" }], r.unit)}</span></label>
          <label class="field">burst<input class="input mono" type="number" min="0" data-f="burst" value="${r.burst}" style="width:64px"></label></div>
        <div style="display:flex;gap:14px;margin-top:12px;align-items:flex-end;flex-wrap:wrap">
          <label class="field">${esc(t("rl.over"))}${segHTML("action", [{ v: "count", label: "Count", cls: "count" }, { v: "block", label: "Block", cls: "block" }], r.action, "mode")}</label>
          <label class="field">${esc(t("rl.nodelay"))}<span style="display:flex;align-items:center;gap:8px;height:30px"><label class="switch"><input type="checkbox" data-f="nodelay" ${r.nodelay ? "checked" : ""}><span></span></label><span class="mono">nodelay</span></span></label>
          <label class="field">${esc(t("rl.autoban"))}<span style="display:flex;align-items:center;gap:6px;height:32px">
            <label class="switch"><input type="checkbox" data-f="ban_enabled" ${r.ban_enabled ? "checked" : ""}><span></span></label>
            <input class="input mono" type="number" min="1" data-f="ban_count" value="${r.ban_count}" style="width:52px">
            <span class="muted" style="font-size:11.5px">${esc(t("rl.ban_mid", { m: "" }))}</span>
            <input class="input mono" type="number" min="1" data-f="ban_window_min" value="${r.ban_window_min}" style="width:52px">
            <span class="muted" style="font-size:11.5px">${esc(t("rl.ban_min"))}</span>
            <input class="input mono" type="number" min="1" data-f="ban_minutes" value="${r.ban_minutes}" style="width:60px">
            <span class="muted" style="font-size:11.5px">${esc(t("rl.ban_dur"))}</span></span></label></div>
        <div class="section-title">${esc(t("rl.preview"))}</div>
        <div class="code" id="preview" style="min-height:220px;background:var(--crust)"></div>`;
      $$("[data-f]", ed).forEach((inp) => inp.addEventListener("input", () => {
        const f = inp.dataset.f;
        if (inp.type === "checkbox") r[f] = inp.checked;
        else if (inp.type === "number") r[f] = Number(inp.value) || 0;
        else if (f === "paths") r.paths = inp.value.split(/[\s,·]+/).filter(Boolean);
        else r[f] = inp.value;
        renderList(); renderPending(); preview();
      }));
      bindSeg(ed, "key", (v) => { r.key = v; $("#hdr-f", ed).classList.toggle("hidden", v !== "header"); renderList(); renderPending(); preview(); });
      bindSeg(ed, "unit", (v) => { r.unit = v; renderList(); renderPending(); preview(); });
      bindSeg(ed, "action", (v) => { r.action = v; renderList(); renderPending(); preview(); });
      $("#del", ed).addEventListener("click", () => { rules.splice(sel, 1); sel = Math.max(0, sel - 1); renderList(); renderEditor(); renderPending(); });
      preview();
    }
    $("#rows", view).addEventListener("click", (e) => {
      const en = e.target.closest("[data-en]");
      if (en) { rules[Number(en.dataset.en)].enabled = en.checked; renderList(); renderPending(); return; }
      if (e.target.closest(".switch")) return;
      const tr = e.target.closest("tr[data-i]");
      if (!tr) return;
      sel = Number(tr.dataset.i);
      renderList(); renderEditor();
    });
    $("#new", view).addEventListener("click", () => {
      rules.push({ id: "", name: t("rl.new_name"), paths: ["/rest/user/login"], key: "ip", header: "", rate: 5, unit: "r/m", burst: 3,
        action: "count", nodelay: true, enabled: true, ban_enabled: false, ban_count: 5, ban_window_min: 10, ban_minutes: 60 });
      sel = rules.length - 1;
      renderList(); renderEditor(); renderPending();
    });
    $("#apply", view).addEventListener("click", async () => {
      const b = $("#apply", view);
      b.disabled = true;
      try {
        const r = await api("/api/ratelimits", { body: { rules } });
        applyToast(r);
        await load(true);
      } catch (e) { toast(e.message, "err"); }
      b.disabled = false;
    });
    async function load(keepSel) {
      const d = await api("/api/ratelimits");
      if (!ctx.alive) return;
      hits = d.hits_24h || {};
      const st = d.stats;
      $("#k-rej", view).textContent = fmt.num(st.rejected_1h);
      $("#n-rej", view).textContent = t("rl.n.rejected", { d: fmt.delta(st.rejected_1h, st.rejected_prev_1h) });
      $("#k-lim", view).textContent = fmt.num(st.limited_clients);
      $("#k-ban", view).textContent = fmt.num(st.auto_bans);
      const serverJSON = JSON.stringify(d.rules || []);
      if ((!changed() && serverJSON !== savedJSON) || keepSel !== false) {
        rules = d.rules || [];
        savedJSON = serverJSON;
        if (keepSel === undefined) sel = 0;
        sel = Math.min(sel, Math.max(0, rules.length - 1));
        renderEditor();
      }
      renderList(); renderPending();
    }
    load().catch((e) => toast(e.message, "err"));
    ctx.interval(() => load(false).catch(() => {}), 10000);
  },
};
