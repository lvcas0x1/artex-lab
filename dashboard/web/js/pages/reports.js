/* 10 Reports and configuration export / import. */
App.pages.reports = {
  mount(view, ctx) {
    let kind = "weekly";
    let format = "html";
    let imported = null;
    const SECTIONS = ["summary", "categories", "top", "rules", "juice", "history"];
    const EXPORTS = ["rulesets", "rate_limits", "custom_rules", "settings", "ip_list", "logs"];
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.reports"))}</h1><div class="sub">${esc(t("rep.sub"))}</div></div>
      </div>
      <div class="grid" style="grid-template-columns:minmax(0,1.6fr) minmax(0,1fr)">
        <div class="card"><div class="card-head"><h2>${esc(t("rep.create"))}</h2></div>
          <div style="display:flex;gap:16px;flex-wrap:wrap;align-items:flex-end">
            <label class="field">${esc(t("rep.kind"))}${segHTML("kind", ["daily", "weekly", "monthly", "custom"].map((k) => ({ v: k, label: t("rep.k." + k) })), kind)}</label>
            <label class="field">${esc(t("rep.period"))}<span style="display:flex;gap:6px;align-items:center"><input type="datetime-local" class="input mono" id="from" style="width:190px"><span>〜</span><input type="datetime-local" class="input mono" id="to" style="width:190px"></span></label>
            <label class="field">${esc(t("rep.format"))}${segHTML("format", ["html", "csv", "json"].map((f) => ({ v: f, label: f.toUpperCase() })), format)}</label>
          </div>
          <div class="field" style="margin-top:14px"><span style="font-size:12px;color:var(--subtext1)">${esc(t("rep.contents"))}</span>
            <div style="display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:6px 16px;margin-top:4px">
              ${SECTIONS.map((s) => `<label class="check"><input type="checkbox" data-sec="${s}" ${s !== "history" ? "checked" : ""}>${esc(t("rep.s." + s))}</label>`).join("")}</div></div>
          <div style="display:flex;gap:10px;margin-top:16px"><button class="btn" id="preview">${esc(t("rep.preview"))}</button>
            <button class="btn primary" id="create">${icon("file")}<span>${esc(t("rep.make"))}</span></button></div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("rep.sched"))}</h2><button class="btn sm" id="sch-add">${icon("plus")}<span>${esc(t("btn.add"))}</span></button></div>
          <div id="sched"></div><div class="muted mono" style="font-size:11px;margin-top:8px" id="sch-dir"></div></div>
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);align-items:start">
        <div class="card"><div class="card-head"><h2>${esc(t("rep.list"))}</h2></div>
          <table class="tbl"><colgroup><col style="width:110px"><col style="width:90px"><col><col style="width:70px"><col style="width:80px"><col style="width:40px"></colgroup>
            <thead><tr><th>${esc(t("rep.created"))}</th><th>${esc(t("rep.kind"))}</th><th>${esc(t("rep.period"))}</th><th>${esc(t("rep.format"))}</th><th class="right">${esc(t("rep.size"))}</th><th></th></tr></thead>
            <tbody id="reports"></tbody></table></div>
        <div class="card"><div class="card-head"><h2>${esc(t("rep.cfg"))}</h2></div>
          <div class="section-title" style="margin-top:0">${esc(t("rep.export"))}</div>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px 16px">
            ${EXPORTS.map((s) => `<label class="check"><input type="checkbox" data-exp="${s}" ${s !== "logs" ? "checked" : ""}>${esc(t("rep.e." + s))}</label>`).join("")}</div>
          <button class="btn" id="export" style="margin-top:12px">${icon("download")}<span>${esc(t("rep.export_btn"))}</span></button>
          <div style="border-top:1px solid var(--surface0);margin:16px 0 12px"></div>
          <div class="section-title" style="margin-top:0">${esc(t("rep.import"))}</div>
          <div class="drop" id="drop">${icon("upload")} ${esc(t("rep.drop"))}<input type="file" id="file" accept="application/json,.json" class="hidden"></div>
          <div id="diff" style="margin-top:12px"></div></div>
      </div>
      <div class="card mt hidden" id="pv-card"><div class="card-head"><h2>${esc(t("rep.preview"))}</h2><button class="icon-btn" id="pv-close">${icon("x")}</button></div>
        <iframe id="pv" style="width:100%;height:520px;border:1px solid var(--surface0);border-radius:8px;background:#eff1f5"></iframe></div>`;

    const toLocalInput = (ts) => { const p = dateParts(ts); return `${p.year}-${p.month}-${p.day}T${p.hour}:${p.minute}`; };
    function setDefaultPeriod() {
      const now = Date.now();
      const span = { daily: 864e5, weekly: 7 * 864e5, monthly: 30 * 864e5, custom: 864e5 }[kind];
      $("#from", view).value = toLocalInput(now - span);
      $("#to", view).value = toLocalInput(now);
      $("#from", view).disabled = $("#to", view).disabled = kind !== "custom";
    }
    setDefaultPeriod();
    bindSeg(view, "kind", (v) => { kind = v; setDefaultPeriod(); });
    bindSeg(view, "format", (v) => (format = v));
    // datetime-local is in browser local time; good enough for custom periods.
    const req = () => ({
      kind, format, sections: $$("[data-sec]", view).filter((c) => c.checked).map((c) => c.dataset.sec),
      from: new Date($("#from", view).value).getTime(), to: new Date($("#to", view).value).getTime(),
    });
    $("#preview", view).addEventListener("click", async () => {
      try {
        const res = await fetch("/api/reports/preview", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(req()) });
        $("#pv", view).srcdoc = await res.text();
        $("#pv-card", view).classList.remove("hidden");
        $("#pv-card", view).scrollIntoView({ behavior: "smooth" });
      } catch (e) { toast(e.message, "err"); }
    });
    $("#pv-close", view).addEventListener("click", () => $("#pv-card", view).classList.add("hidden"));
    $("#create", view).addEventListener("click", async () => {
      try { await api("/api/reports", { body: req() }); toast(t("rep.created_ok"), "ok"); loadReports(); } catch (e) { toast(e.message, "err"); }
    });

    const fmtBadge = { html: "b-blue", csv: "b-pass", json: "b-peach" };
    async function loadReports() {
      const d = await api("/api/reports");
      if (!ctx.alive) return;
      $("#reports", view).innerHTML = d.reports.map((r) => `<tr><td class="mono">${esc(fmt.mdhm(r.created_at))}</td><td>${esc(t("rep.k." + r.kind))}</td>
        <td class="mono" style="font-size:12px">${esc(fmt.date(r.from))} 〜 ${esc(r.kind === "daily" ? fmt.hm(r.to) : fmt.date(r.to - 1))}</td>
        <td><span class="badge ${fmtBadge[r.format]}">${esc(r.format.toUpperCase())}</span></td><td class="mono right">${esc(fmt.bytes(r.size))}</td>
        <td><a class="icon-btn" href="/api/reports/${r.id}/download" title="${esc(t("btn.download"))}" style="color:var(--blue)">${icon("download")}</a></td></tr>`).join("")
        || `<tr><td colspan="6" class="empty">${esc(t("rep.none"))}</td></tr>`;
    }
    async function loadSched() {
      const d = await api("/api/schedules");
      if (!ctx.alive) return;
      $("#sch-dir", view).textContent = t("rep.dir", { d: d.dir });
      const lbl = (s) => t("rep.sch." + s.freq, { h: String(s.hour).padStart(2, "0") + ":00" });
      $("#sched", view).innerHTML = d.schedules.map((s) => `<div style="display:flex;align-items:center;gap:12px;background:var(--mantle);border-radius:8px;padding:10px 14px;margin-bottom:8px">
        <span class="muted">${icon("clock")}</span>
        <div style="flex:1"><div style="font-weight:500">${esc(lbl(s))}</div><div class="muted" style="font-size:11px">${esc(t("rep.k." + s.freq))} · ${esc(s.format.toUpperCase())}</div></div>
        <select class="input" data-sfmt="${s.id}" style="height:26px;width:76px;padding:0 6px">${["html", "csv", "json"].map((f) => `<option value="${f}" ${f === s.format ? "selected" : ""}>${f.toUpperCase()}</option>`).join("")}</select>
        <label class="switch"><input type="checkbox" data-sen="${s.id}" ${s.enabled ? "checked" : ""}><span></span></label>
        <button class="icon-btn" data-sdel="${s.id}">${icon("x")}</button></div>`).join("") || `<div class="empty">${esc(t("empty.none"))}</div>`;
      $("#sched", view)._data = d.schedules;
    }
    $("#sched", view).addEventListener("change", async (e) => {
      const list = $("#sched", view)._data || [];
      const id = Number(e.target.dataset.sen || e.target.dataset.sfmt);
      const s = list.find((x) => x.id === id);
      if (!s) return;
      if (e.target.dataset.sen) s.enabled = e.target.checked;
      if (e.target.dataset.sfmt) s.format = e.target.value;
      await api("/api/schedules", { body: s });
      loadSched();
    });
    $("#sched", view).addEventListener("click", async (e) => {
      const b = e.target.closest("[data-sdel]");
      if (!b) return;
      await api("/api/schedules/" + b.dataset.sdel, { method: "DELETE" });
      loadSched();
    });
    $("#sch-add", view).addEventListener("click", async () => {
      await api("/api/schedules", { body: { freq: "daily", hour: 9, format: "html", enabled: true } });
      loadSched();
    });

    $("#export", view).addEventListener("click", () => {
      const secs = $$("[data-exp]", view).filter((c) => c.checked).map((c) => c.dataset.exp);
      download("/api/config/export?sections=" + secs.join(","));
    });
    const drop = $("#drop", view);
    drop.addEventListener("click", () => $("#file", view).click());
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]); });
    $("#file", view).addEventListener("change", (e) => e.target.files[0] && readFile(e.target.files[0]));
    async function readFile(f) {
      try {
        const text = await f.text();
        imported = JSON.parse(text);
        const d = await api("/api/config/diff", { body: text });
        const color = { "~": "var(--peach)", "+": "var(--green)", "-": "var(--red)" };
        $("#diff", view).innerHTML = `<div class="code" style="font-size:11.5px"><div style="font-weight:600;font-family:var(--font);margin-bottom:6px">${esc(t("rep.diff_of", { f: f.name }))}</div>
          ${d.diff.length ? d.diff.map((x) => `<div style="color:${color[x.op]}">${esc(x.op)} ${esc(t(x.k, x.p || {}))}</div>`).join("") : `<div class="muted">${esc(t("rep.no_diff"))}</div>`}</div>
          <button class="btn primary" id="imp" style="margin-top:12px" ${d.diff.length ? "" : "disabled"}>${icon("check")}<span>${esc(t("rep.apply_diff"))}</span></button>`;
        const b = $("#imp", view);
        if (b) b.addEventListener("click", async () => {
          b.disabled = true;
          try { applyToast(await api("/api/config/import", { body: imported })); App.refreshStatus(); } catch (e) { toast(e.message, "err"); }
          b.disabled = false;
        });
      } catch (e) { toast(t("rep.bad_json") + " " + e.message, "err"); }
    }
    loadReports(); loadSched();
  },
};
