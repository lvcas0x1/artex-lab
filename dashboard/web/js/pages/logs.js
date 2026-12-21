/* 02 Attack logs: filters, paging, event detail, exclusion / block actions. */
App.pages.logs = {
  mount(view, ctx, params) {
    const st = {
      q: params.get("ip") || params.get("q") || "", action: "", category: "", range: params.get("ip") ? "24h" : "1h",
      page: 1, per: 13, selected: params.get("id") ? Number(params.get("id")) : null, total: 0, lastTop: 0,
    };
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.logs"))}</h1><div class="sub" id="sub"></div></div>
        <div class="head-actions"><span id="live"></span><button class="btn" id="csv">${icon("download")}<span>${esc(t("btn.csv"))}</span></button></div>
      </div>
      <div class="card" style="padding:12px 14px">
        <div class="toolbar">
          <div class="search" style="flex:1;min-width:240px">${icon("search")}<input class="input" id="q" placeholder="${esc(t("logs.search"))}" value="${esc(st.q)}"></div>
          <select class="input" id="f-action" style="width:170px">
            <option value="">${esc(t("logs.action_all"))}</option><option value="BLOCK">BLOCK</option><option value="COUNT">COUNT</option><option value="PASS">PASS</option></select>
          <select class="input" id="f-cat" style="width:170px"><option value="">${esc(t("logs.cat_all"))}</option></select>
          <select class="input" id="f-range" style="width:170px">
            ${["15m", "1h", "24h", "7d", "30d", "all"].map((r) => `<option value="${r}" ${r === st.range ? "selected" : ""}>${esc(t("logs.period", { r: t("range." + r) }))}</option>`).join("")}</select>
          <button class="btn" id="reset">${esc(t("btn.reset"))}</button>
        </div>
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,1.45fr) minmax(0,1fr)">
        <div class="card fill">
          <div class="card-head"><h2>${esc(t("logs.list"))}</h2><span class="meta mono" id="count"></span></div>
          <table class="tbl"><colgroup><col style="width:96px"><col style="width:122px"><col style="width:56px"><col><col style="width:66px"><col style="width:86px"><col style="width:76px"></colgroup>
            <thead><tr><th>${esc(t("col.time"))}</th><th>${esc(t("col.ip"))}</th><th>${esc(t("col.method"))}</th><th>${esc(t("col.path"))}</th><th>${esc(t("col.rule"))}</th><th>${esc(t("col.category"))}</th><th>${esc(t("col.action"))}</th></tr></thead>
            <tbody id="rows"></tbody></table>
          <div style="display:flex;justify-content:space-between;align-items:center;margin-top:14px">
            <span class="mono muted" id="range-txt"></span><div class="pager" id="pager"></div></div>
        </div>
        <div class="card" id="detail"></div>
      </div>`;
    $("#sub", view).textContent = t("logs.sub", { d: App.settings.retention_days || 30 });
    $("#live", view).innerHTML = liveBadge(false);

    const query = () => {
      const p = new URLSearchParams({ q: st.q, action: st.action, category: st.category, range: st.range, page: st.page, per: st.per });
      return p.toString();
    };
    async function load(silent) {
      let d;
      try { d = await api("/api/events?" + query()); } catch (e) { if (!silent) toast(e.message, "err"); return; }
      if (!ctx.alive) return;
      st.total = d.total;
      const sel = $("#f-cat", view);
      if (sel.options.length <= 1 || !silent) {
        const cur = st.category;
        sel.innerHTML = `<option value="">${esc(t("logs.cat_all"))}</option>` + d.categories.map((c) => `<option value="${esc(c.key)}" ${c.key === cur ? "selected" : ""}>${esc(catLabel(c.key))}</option>`).join("");
      }
      const top = d.events.length ? d.events[0].id : 0;
      const fresh = silent && st.lastTop ? new Set(d.events.filter((e) => e.id > st.lastTop).map((e) => e.id)) : new Set();
      st.lastTop = Math.max(st.lastTop, top);
      $("#count", view).textContent = t("unit.count", { n: fmt.num(d.total) });
      $("#rows", view).innerHTML = d.events.length ? d.events.map((e) => `<tr class="clickable ${e.id === st.selected ? "sel" : ""} ${fresh.has(e.id) && App.settings.highlight_new ? "new" : ""}" data-id="${e.id}">
        <td class="mono">${esc(fmt.time(e.ts))}</td><td class="mono">${esc(e.ip)}</td><td class="mono" style="font-size:11px">${esc(e.method)}</td>
        <td class="mono" title="${esc(e.uri)}">${esc(e.uri)}</td><td class="mono">${esc(e.rule_id)}</td><td>${catText(e.category)}</td><td>${badge(e.action)}</td></tr>`).join("")
        : `<tr><td colspan="7" class="empty">${esc(t("empty.events"))}</td></tr>`;
      const from = d.total ? (st.page - 1) * st.per + 1 : 0;
      $("#range-txt", view).textContent = `${from}-${Math.min(st.page * st.per, d.total)} / ${t("unit.count", { n: fmt.num(d.total) })}`;
      renderPager();
      if (!st.selected && d.events.length && !silent) select(d.events[0].id);
    }
    function renderPager() {
      const pages = Math.max(1, Math.ceil(st.total / st.per));
      const btns = [];
      const add = (p, label) => btns.push(`<button data-p="${p}" class="${p === st.page ? "on" : ""}">${label || p}</button>`);
      btns.push(`<button data-p="${Math.max(1, st.page - 1)}">‹</button>`);
      const set = new Set([1, 2, 3, st.page - 1, st.page, st.page + 1, pages]);
      let prev = 0;
      [...set].filter((p) => p >= 1 && p <= pages).sort((a, b) => a - b).forEach((p) => {
        if (p - prev > 1) btns.push(`<button disabled>…</button>`);
        add(p);
        prev = p;
      });
      btns.push(`<button data-p="${Math.min(pages, st.page + 1)}">›</button>`);
      $("#pager", view).innerHTML = btns.join("");
    }
    $("#pager", view).addEventListener("click", (e) => {
      const b = e.target.closest("button[data-p]");
      if (!b) return;
      st.page = Number(b.dataset.p);
      load();
    });
    $("#rows", view).addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      $$("#rows tr", view).forEach((x) => x.classList.remove("sel"));
      tr.classList.add("sel");
      select(Number(tr.dataset.id));
    });

    async function select(id) {
      st.selected = id;
      let d;
      try { d = await api("/api/events/" + id); } catch (e) { $("#detail", view).innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
      if (!ctx.alive) return;
      const e = d.event;
      const score = d.score_in || 0;
      const pct = Math.min(100, (score / Math.max(1, d.threshold_in)) * 100);
      const reqLines = [`${e.method} ${e.uri} HTTP/${d.http_version || "1.1"}`];
      Object.entries(d.headers || {}).slice(0, 12).forEach(([k, v]) => reqLines.push(`${k}: ${v}`));
      if (d.body) reqLines.push("", d.body.slice(0, 1500));
      const statusTxt = e.status === 403 ? "403 Forbidden" : e.status === 429 ? "429 Too Many Requests" : String(e.status);
      $("#detail", view).innerHTML = `
        <div class="card-head"><h2>${esc(t("logs.detail"))}</h2></div>
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:14px">${badge(e.action)}
          <span class="mono" style="color:${e.action === "BLOCK" ? "var(--red)" : "var(--text)"};font-weight:600">${esc(statusTxt)}</span>
          <span class="muted">· ${esc(catLabel(e.category))}</span></div>
        <dl class="kv">
          <dt>${esc(t("col.time"))}</dt><dd>${esc(fmt.full(e.ts))}</dd>
          <dt>${esc(t("col.ip"))}</dt><dd>${esc(e.ip)} (${esc(e.country)})</dd>
          <dt>Host</dt><dd>${esc(d.host || "—")}</dd>
          <dt>User-Agent</dt><dd>${esc(e.ua || "—")}</dd>
          <dt>Unique ID</dt><dd>${esc(d.unique_id)}</dd>
        </dl>
        <div class="section-title">${esc(t("logs.request"))}</div>
        <div class="code" style="max-height:150px;overflow:auto">${esc(reqLines.join("\n"))}</div>
        <div style="display:flex;justify-content:space-between;align-items:center;margin-top:14px;font-size:12.5px;font-weight:600">
          <span>Inbound Anomaly Score</span><span class="mono" style="color:${score >= d.threshold_in ? "var(--red)" : "var(--yellow)"}">${score} / ${esc(t("logs.threshold"))} ${d.threshold_in}</span></div>
        <div class="bar" style="margin-top:6px"><i style="width:${pct}%;background:${score >= d.threshold_in ? "var(--red)" : "var(--yellow)"}"></i></div>
        <div class="section-title">${esc(t("logs.matched"))}</div>
        <div style="max-height:190px;overflow:auto">${d.rules.map((r) => `<div class="ev-line" style="font-family:var(--font)">
          <span class="mono t-blue" style="font-size:11px">${esc(r.id)}</span><span class="u" title="${esc(r.msg + (r.data ? " | " + r.data : ""))}" style="font-size:11.5px">${esc(r.msg)}</span>
          <span class="mono" style="font-size:11px;font-weight:600;color:${r.score ? "var(--red)" : "var(--subtext0)"}">${r.score ? "+" + r.score : esc(r.severity || "")}</span></div>`).join("") || `<div class="muted">—</div>`}</div>
        <div style="display:flex;gap:10px;margin-top:16px">
          <button class="btn" id="mk-replay" title="${esc(t("logs.add_replay"))}">${icon("replay")}</button>
          <button class="btn" id="mk-excl" style="flex:1">${icon("plus")}<span>${esc(t("logs.exclusion"))}</span></button>
          <button class="btn danger" id="mk-block" style="flex:1" ${d.deny_listed ? "disabled" : ""}>${icon("ban")}<span>${esc(d.deny_listed ? t("logs.blocked_ip") : t("logs.block_ip"))}</span></button>
        </div>`;
      $("#mk-replay", view).addEventListener("click", () => {
        const ids = JSON.parse(sessionStorage.getItem("wafc.replay.ids") || "[]");
        if (!ids.includes(e.id)) ids.push(e.id);
        sessionStorage.setItem("wafc.replay.ids", JSON.stringify(ids.slice(-100)));
        toast(t("logs.added_replay", { n: ids.length }));
      });
      $("#mk-excl", view).addEventListener("click", () => {
        const ruleIds = d.rules.filter((r) => /^9\d{5}$/.test(r.id)).map((r) => r.id);
        const path = (e.uri || "/").split("?")[0];
        sessionStorage.setItem("wafc.newrule", JSON.stringify({
          name: t("logs.excl_name", { path }),
          text: `SecRule REQUEST_FILENAME "@beginsWith ${path}" \\\n    "id:{ID},\\\n    phase:1,\\\n    pass,\\\n    nolog,\\\n    ${ruleIds.map((x) => "ctl:ruleRemoveById=" + x).join(",\\\n    ") || "ctl:ruleRemoveById=942100"}"`,
        }));
        location.hash = "#/custom?new=1";
      });
      $("#mk-block", view).addEventListener("click", async () => {
        const btn = $("#mk-block", view);
        btn.disabled = true;
        try {
          const r = await api("/api/ip", { body: { kind: "deny", cidr: e.ip, ttl_hours: 24, reason: `${catLabel(e.category)} (${e.rule_id})`, source: "logs" } });
          if (applyToast(r)) btn.innerHTML = `${icon("ban")}<span>${esc(t("logs.blocked_ip"))}</span>`;
          else btn.disabled = false;
        } catch (err) { toast(err.message, "err"); btn.disabled = false; }
      });
    }
    if (st.selected) select(st.selected);
    else $("#detail", view).innerHTML = `<div class="empty">${esc(t("logs.pick"))}</div>`;

    const reload = () => { st.page = 1; load(); };
    $("#q", view).addEventListener("input", debounce((e) => { st.q = e.target.value.trim(); reload(); }, 300));
    $("#f-action", view).addEventListener("change", (e) => { st.action = e.target.value; reload(); });
    $("#f-cat", view).addEventListener("change", (e) => { st.category = e.target.value; reload(); });
    $("#f-range", view).addEventListener("change", (e) => { st.range = e.target.value; reload(); });
    $("#reset", view).addEventListener("click", () => {
      Object.assign(st, { q: "", action: "", category: "", range: "1h", page: 1 });
      $("#q", view).value = ""; $("#f-action", view).value = ""; $("#f-cat", view).value = ""; $("#f-range", view).value = "1h";
      load();
    });
    $("#csv", view).addEventListener("click", () => download("/api/events.csv?" + query()));
    load();
    ctx.interval(() => { if (st.page === 1) load(true); }, Math.max(1000, (App.settings.refresh_sec || 1) * 1000));
  },
};
