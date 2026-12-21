/* 05 System settings: log storage, dashboard, WAF engine, change history. */
App.pages.settings = {
  mount(view, ctx) {
    let s = null;
    let engine = null;
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.settings"))}</h1><div class="sub">${esc(t("set.sub"))}</div></div>
        <div class="head-actions"><button class="btn primary" id="save">${icon("check")}<span>${esc(t("set.save"))}</span></button></div>
      </div>
      <div class="grid g3" id="cards"></div>
      <div class="card mt"><div class="card-head"><h2>${esc(t("set.history"))}</h2><span class="meta">${esc(t("set.history_note"))}</span></div>
        <table class="tbl"><colgroup><col style="width:140px"><col><col style="width:100px"><col style="width:140px"></colgroup>
          <thead><tr><th>${esc(t("set.when"))}</th><th>${esc(t("set.change"))}</th><th>nginx -t</th><th class="right">${esc(t("col.ops"))}</th></tr></thead>
          <tbody id="hist"></tbody></table></div>`;

    const TZ = ["Asia/Tokyo", "Asia/Shanghai", "Asia/Singapore", "Asia/Seoul", "UTC", "Europe/London", "Europe/Berlin", "America/New_York", "America/Los_Angeles", "Australia/Sydney"];
    function render(d) {
      s = d.settings;
      engine = { engine: d.engine, audit_engine: d.audit_engine, body_limit_mb: d.body_limit_mb, orig: JSON.stringify([d.engine, d.audit_engine, d.body_limit_mb]) };
      const tzList = TZ.includes(s.timezone) ? TZ : [s.timezone, ...TZ];
      $("#cards", view).innerHTML = `
        <div class="card"><div class="card-head"><h2>${esc(t("set.log"))}</h2><span class="muted">${icon("db")}</span></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.retention"))}<small>${esc(t("set.retention_note"))}</small></div>
            <select class="input" id="ret" style="width:110px">${[7, 14, 30, 60, 90, 180].map((n) => `<option value="${n}" ${n === s.retention_days ? "selected" : ""}>${esc(t("set.days", { n }))}</option>`).join("")}</select></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.maxrows"))}</div><input class="input mono" id="maxrows" type="number" value="${s.max_rows}" style="width:120px;text-align:right"></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.wal"))}<small>${esc(t("set.wal_note"))}</small></div><label class="switch"><input type="checkbox" id="wal" ${s.wal ? "checked" : ""}><span></span></label></div>
          <div class="setting-row" style="border:0"><div class="lbl">${esc(t("set.dbsize"))}<small>${esc(t("set.rows", { e: fmt.num(d.event_rows), r: fmt.num(d.request_rows) }))}</small></div>
            <span style="display:flex;gap:10px;align-items:center"><b class="mono" id="dbsize">${esc(fmt.bytes(d.db_size))}</b><button class="btn sm" id="vacuum">VACUUM</button></span></div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("nav.dashboard"))}</h2></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.refresh"))}<small>${esc(t("set.refresh_note"))}</small></div>
            ${segHTML("refresh", [1, 5, 10].map((n) => ({ v: n, label: t("set.sec", { n }) })), s.refresh_sec)}</div>
          <div class="setting-row"><div class="lbl">${esc(t("set.tz"))}</div>
            <select class="input" id="tz" style="width:170px">${tzList.map((z) => `<option ${z === s.timezone ? "selected" : ""}>${esc(z)}</option>`).join("")}</select></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.highlight"))}</div><label class="switch"><input type="checkbox" id="hl" ${s.highlight_new ? "checked" : ""}><span></span></label></div>
          <div class="setting-row" style="border:0"><div class="lbl">${esc(t("set.sound"))}</div><label class="switch"><input type="checkbox" id="snd" ${s.sound_on_block ? "checked" : ""}><span></span></label></div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("set.engine"))}</h2></div>
          <div class="setting-row"><div class="lbl">SecRuleEngine</div>${segHTML("engine", ["On", "DetectionOnly", "Off"].map((v) => ({ v, label: v })), d.engine)}</div>
          <div class="setting-row"><div class="lbl">${esc(t("set.audit"))}</div>
            <select class="input mono" id="audit" style="width:150px">${["RelevantOnly", "On", "Off"].map((v) => `<option ${v === d.audit_engine ? "selected" : ""}>${v}</option>`).join("")}</select></div>
          <div class="setting-row"><div class="lbl">${esc(t("set.body"))}</div><span style="display:flex;align-items:center;gap:6px"><input class="input mono" id="body" type="number" min="1" value="${d.body_limit_mb}" style="width:80px;text-align:right"><span class="mono">MB</span></span></div>
          <div class="setting-row" style="border:0"><div class="lbl">Nginx</div>
            <span style="display:flex;gap:10px;align-items:center"><span style="color:${d.waf_up ? "var(--green)" : "var(--red)"};font-weight:600;font-size:12px"><span class="dot ${d.waf_up ? "" : "red"}" style="margin-right:6px"></span>${esc(d.waf_up ? t("set.running") : t("set.down"))}</span>
            <button class="btn sm" id="reload">${icon("refresh")}<span>${esc(t("set.reload"))}</span></button></span></div></div>`;
      bindSeg(view, "refresh", (v) => (s.refresh_sec = Number(v)));
      bindSeg(view, "engine", (v) => (engine.engine = v));
      $("#vacuum", view).addEventListener("click", async () => {
        try { const r = await api("/api/system/vacuum", { method: "POST" }); $("#dbsize", view).textContent = fmt.bytes(r.after); toast(`VACUUM: ${fmt.bytes(r.before)} → ${fmt.bytes(r.after)}`, "ok"); }
        catch (e) { toast(e.message, "err"); }
      });
      $("#reload", view).addEventListener("click", async () => {
        try { const r = await api("/api/system/reload", { method: "POST" }); toast(r.ok ? t("set.reloaded") : t("set.reload_fail"), r.ok ? "ok" : "err"); }
        catch (e) { toast(e.message, "err"); }
      });
    }
    async function loadHistory() {
      const d = await api("/api/history");
      if (!ctx.alive) return;
      $("#hist", view).innerHTML = d.history.map((h) => `<tr>
        <td class="mono">${esc(fmt.mdhms(h.ts))}</td>
        <td title="${esc(h.error || "")}">${esc(histLabel(h.label))}${h.current ? ` <span class="pill blue" style="font-size:10px">${esc(t("set.current"))}</span>` : ""}</td>
        <td>${h.ok ? `<span class="t-green" style="font-weight:600">${icon("check", 14)} OK</span>` : `<span class="t-red" style="font-weight:600">${icon("x", 14)} ${esc(t("set.failed"))}</span>`}</td>
        <td class="right">${h.ok && !h.current ? `<button class="btn xs ghost t-blue" data-rb="${h.id}">${icon("undo", 13)} ${esc(t("set.rollback"))}</button>` : `<span class="dim">—</span>`}</td></tr>`).join("")
        || `<tr><td colspan="4" class="empty">${esc(t("empty.none"))}</td></tr>`;
    }
    $("#hist", view).addEventListener("click", async (e) => {
      const b = e.target.closest("[data-rb]");
      if (!b || !confirm(t("set.confirm_rb"))) return;
      b.disabled = true;
      try { applyToast(await api(`/api/history/${b.dataset.rb}/rollback`, { method: "POST" })); App.refreshStatus(); } catch (err) { toast(err.message, "err"); }
      loadHistory();
    });
    $("#save", view).addEventListener("click", async () => {
      const b = $("#save", view);
      b.disabled = true;
      const next = Object.assign({}, s, {
        retention_days: Number($("#ret", view).value), max_rows: Number($("#maxrows", view).value), wal: $("#wal", view).checked,
        timezone: $("#tz", view).value, highlight_new: $("#hl", view).checked, sound_on_block: $("#snd", view).checked,
      });
      try {
        const r = await api("/api/settings", { body: next });
        Object.assign(App.settings, r.settings);
        engine.audit_engine = $("#audit", view).value;
        engine.body_limit_mb = Number($("#body", view).value);
        if (JSON.stringify([engine.engine, engine.audit_engine, engine.body_limit_mb]) !== engine.orig) {
          applyToast(await api("/api/policy/engine", { body: engine }));
          App.refreshStatus();
        } else toast(t("set.saved"), "ok");
        await load();
      } catch (e) { toast(e.message, "err"); }
      b.disabled = false;
    });
    async function load() { const d = await api("/api/settings"); if (ctx.alive) render(d); loadHistory(); }
    load().catch((e) => toast(e.message, "err"));
  },
};
