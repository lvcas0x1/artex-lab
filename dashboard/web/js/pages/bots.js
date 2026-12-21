/* 06 Bot / attacker fingerprints. */
App.pages.bots = {
  mount(view, ctx) {
    let range = "1h";
    let filter = "";
    let data = null;
    const CLS = {
      scanner: { color: "#d20f39", pill: "red" }, script: { color: "#fe640b", pill: "peach" },
      suspicious: { color: "#df8e1d", pill: "yellow" }, normal: { color: "#40a02b", pill: "green" },
    };
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.bots"))}</h1><div class="sub">${esc(t("bots.sub"))}</div></div>
        <div class="head-actions"><span id="live">${liveBadge(false)}</span>
          ${segHTML("range", [{ v: "15m", label: t("range.15m") }, { v: "1h", label: t("range.1h") }, { v: "24h", label: t("range.24h") }], range)}</div>
      </div>
      <div class="grid g4">
        ${Object.keys(CLS).map((k) => `<div class="card kpi"><div class="label"><span class="dot" style="background:${CLS[k].color}"></span>${esc(t("bots.k." + k))}</div>
          <div class="value" id="k-${k}">—</div><div class="note">${esc(t("bots.n." + k))}</div></div>`).join("")}
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,0.75fr) minmax(0,1.6fr);align-items:start">
        <div class="card"><div class="card-head"><h2>${esc(t("bots.map"))}</h2></div>
          <div id="scatter" style="height:330px"></div>
          <div class="legend" style="margin-top:6px;flex-wrap:wrap">${Object.keys(CLS).map((k) => `<span><span class="dot" style="background:${CLS[k].color};margin-right:6px"></span>${esc(t("bots.c." + k))}</span>`).join("")}</div>
          <div class="muted" style="font-size:11px;margin-top:10px">${esc(t("bots.map_note"))}</div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("bots.fp"))}</h2>
          <div class="search" style="width:220px">${icon("search")}<input class="input" id="filter" placeholder="${esc(t("bots.search"))}"></div></div>
          <table class="tbl"><colgroup><col style="width:122px"><col style="width:96px"><col style="width:110px"><col style="width:96px"><col style="width:66px"><col style="width:48px"><col><col style="width:104px"></colgroup>
            <thead><tr><th>${esc(t("col.ip"))}</th><th>${esc(t("bots.class"))}</th><th>${esc(t("bots.risk"))}</th><th>${esc(t("bots.requests"))}</th><th class="right">${esc(t("bots.waf"))}</th><th class="right">404</th><th>User-Agent</th><th class="right">${esc(t("col.ops"))}</th></tr></thead>
            <tbody id="rows"></tbody></table>
          <div class="info" style="margin-top:12px">${icon("info")}<span>${esc(t("bots.info"))}</span></div></div>
      </div>`;
    const sc = ctx.chart($("#scatter", view));
    bindSeg(view, "range", (v) => { range = v; load(); });
    $("#filter", view).addEventListener("input", (e) => { filter = e.target.value.toLowerCase(); renderRows(); });

    function renderRows() {
      if (!data) return;
      const list = data.clients.filter((c) => !filter || (c.ip + " " + c.ua).toLowerCase().includes(filter)).slice(0, 60);
      $("#rows", view).innerHTML = list.map((c) => {
        const k = CLS[c.class];
        return `<tr><td class="mono">${esc(c.ip)}</td><td><span class="pill ${k.pill}">${esc(t("bots.c." + c.class))}</span></td>
          <td><span style="display:inline-flex;align-items:center;gap:6px"><span class="bar" style="width:46px;display:inline-block"><i style="width:${c.risk}%;background:${k.color}"></i></span><b class="mono" style="color:${k.color};font-size:12px">${c.risk}</b></span></td>
          <td class="mono" style="font-size:12px">${fmt.num(c.requests)} · ${c.rate_per_min.toFixed(c.rate_per_min < 10 ? 1 : 0)}/m</td>
          <td class="mono right" style="color:${c.waf_rate >= 0.5 ? "var(--red)" : "var(--text)"};font-weight:600">${fmt.pct(c.waf_rate)}</td>
          <td class="mono right muted">${fmt.pct(c.not_found_rate)}</td>
          <td><span class="mono ellipsis" style="display:block;font-size:12px" title="${esc(c.ua)}">${esc(c.ua || "—")}</span><span class="sub-line">${esc(t("bots.paths", { n: c.unique_paths }))} · ${esc(c.country)}</span></td>
          <td class="right"><a class="btn xs" href="#/logs?ip=${encodeURIComponent(c.ip)}">${esc(t("bots.log"))}</a>
            <button class="btn xs danger" data-ban="${esc(c.ip)}" ${c.denied ? "disabled" : ""}>${esc(c.denied ? t("bots.banned") : "Ban")}</button></td></tr>`;
      }).join("") || `<tr><td colspan="8" class="empty">${esc(t("empty.none"))}</td></tr>`;
    }
    $("#rows", view).addEventListener("click", async (e) => {
      const b = e.target.closest("[data-ban]");
      if (!b) return;
      b.disabled = true;
      try {
        const r = await api("/api/ip", { body: { kind: "deny", cidr: b.dataset.ban, ttl_hours: 24, reason: t("bots.ban_reason"), source: "fingerprint" } });
        applyToast(r);
        load();
      } catch (err) { toast(err.message, "err"); b.disabled = false; }
    });

    async function load() {
      try { data = await api("/api/bots?range=" + range); } catch (e) { return; }
      if (!ctx.alive) return;
      Object.keys(CLS).forEach((k) => ($("#k-" + k, view).textContent = fmt.num(data.summary[k] || 0)));
      renderRows();
      const maxReq = Math.max(1, ...data.clients.map((c) => c.requests));
      sc.setOption({
        animation: false,
        grid: { left: 40, right: 14, top: 10, bottom: 30 },
        tooltip: { trigger: "item", backgroundColor: "#eff1f5", borderColor: "#ccd0da", textStyle: { color: "#4c4f69", fontSize: 12 },
          formatter: (p) => `${esc(p.data.ip)}<br>${esc(t("bots.waf"))}: ${fmt.pct(p.data.value[1] / 100)}<br>${esc(t("bots.requests"))}: ${fmt.num(p.data.req)}` },
        xAxis: { type: "value", name: t("bots.x"), nameLocation: "end", nameGap: -60, nameTextStyle: { color: "#8c8fa1", fontSize: 10, padding: [32, 0, 0, 0] }, ...axisStyle, splitLine: { show: false } },
        yAxis: { type: "value", min: 0, max: 100, interval: 25, ...axisStyle, axisLabel: { ...axisStyle.axisLabel, formatter: "{value}%" } },
        series: [{
          type: "scatter",
          data: data.clients.map((c) => ({ value: [c.unique_paths, Math.round(c.waf_rate * 100)], ip: c.ip, req: c.requests,
            symbolSize: 8 + Math.sqrt(c.requests / maxReq) * 30, itemStyle: { color: CLS[c.class].color, opacity: 0.6, borderColor: CLS[c.class].color } })),
          markArea: { silent: true, itemStyle: { color: "rgba(210,15,57,0.05)" }, data: [[{ yAxis: 50 }, { yAxis: 100 }]] },
        }],
      }, true);
    }
    load();
    ctx.interval(load, Math.max(3000, (App.settings.refresh_sec || 1) * 1000));
  },
};
