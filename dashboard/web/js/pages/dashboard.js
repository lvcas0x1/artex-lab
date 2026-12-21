/* 01 Dashboard: KPIs, attack trend, categories, realtime log, top IPs. */
App.pages.dashboard = {
  mount(view, ctx) {
    let range = localStorage.getItem("wafc.dash.range") || "1h";
    let paused = false;
    let lastId = 0;
    let newCount = 0;
    let rows = [];

    const kpis = [
      { k: "requests", dot: "blue", color: "#1e66f5" },
      { k: "detected", dot: "yellow", color: "#df8e1d" },
      { k: "blocked", dot: "red", color: "#d20f39" },
      { k: "attacker_ips", dot: "mauve", color: "#8839ef" },
    ];
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.dashboard"))}</h1><div class="sub">${esc(t("dash.sub"))}</div></div>
        <div class="head-actions">
          <span id="live"></span>
          ${segHTML("range", [{ v: "15m", label: t("range.15m") }, { v: "1h", label: t("range.1h") }, { v: "24h", label: t("range.24h") }, { v: "7d", label: t("range.7d") }], range)}
          <button class="btn" id="pause">${icon("pause")}<span>${esc(t("btn.pause"))}</span></button>
        </div>
      </div>
      <div class="grid g4">
        ${kpis.map((x) => `<div class="card kpi"><div class="label"><span class="dot ${x.dot}"></span>${esc(t("kpi." + x.k))}</div>
          <div class="value" id="kv-${x.k}">—</div><div class="delta" id="kd-${x.k}"></div><div class="spark" id="ks-${x.k}"></div></div>`).join("")}
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,2fr) minmax(0,1fr)">
        <div class="card"><div class="card-head"><h2 id="trend-title"></h2>
          <div class="legend"><span><i style="background:#df8e1d"></i>${esc(t("kpi.detected"))}</span><span><i style="background:#d20f39"></i>${esc(t("kpi.blocked"))}</span></div></div>
          <div id="trend" style="height:230px"></div></div>
        <div class="card"><div class="card-head"><h2>${esc(t("dash.categories"))}</h2><span class="meta" id="cat-meta"></span></div>
          <div style="display:flex;align-items:center;gap:8px"><div id="donut" style="width:170px;height:200px;flex:0 0 170px"></div><div id="cat-list" style="flex:1;min-width:0"></div></div></div>
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,2fr) minmax(0,1fr)">
        <div class="card"><div class="card-head"><h2>${esc(t("dash.realtime"))}</h2>
          <div class="toolbar"><span class="pill blue hidden" id="newbadge"></span><a href="#/logs">${esc(t("dash.view_all"))} →</a></div></div>
          <table class="tbl"><colgroup><col style="width:96px"><col style="width:124px"><col style="width:62px"><col><col style="width:72px"><col style="width:92px"><col style="width:52px"><col style="width:76px"></colgroup>
          <thead><tr><th>${esc(t("col.time"))}</th><th>${esc(t("col.ip"))}</th><th>${esc(t("col.method"))}</th><th>${esc(t("col.path"))}</th><th>${esc(t("col.rule"))}</th><th>${esc(t("col.category"))}</th><th class="right">${esc(t("col.score"))}</th><th>${esc(t("col.action"))}</th></tr></thead>
          <tbody id="rt"></tbody></table></div>
        <div class="card"><div class="card-head"><h2>${esc(t("dash.top_ips"))}</h2><span class="meta" id="top-meta"></span></div><div id="top"></div></div>
      </div>`;

    const trend = ctx.chart($("#trend", view));
    const donut = ctx.chart($("#donut", view));
    const sparks = {};
    kpis.forEach((x) => (sparks[x.k] = ctx.chart($("#ks-" + x.k, view))));

    function renderLive() { $("#live", view).innerHTML = liveBadge(paused); }
    renderLive();

    bindSeg(view, "range", (v) => { range = v; localStorage.setItem("wafc.dash.range", v); loadStats(); });
    $("#pause", view).addEventListener("click", () => {
      paused = !paused;
      $("#pause", view).innerHTML = paused ? `${icon("play")}<span>${esc(t("btn.resume"))}</span>` : `${icon("pause")}<span>${esc(t("btn.pause"))}</span>`;
      renderLive();
    });

    async function loadStats() {
      let d;
      try { d = await api("/api/dashboard?range=" + range); } catch (e) { return; }
      if (!ctx.alive) return;
      const rangeLbl = t("range." + range);
      kpis.forEach((x) => {
        const v = d.kpi[x.k];
        $("#kv-" + x.k, view).textContent = fmt.num(v.value);
        const del = fmt.delta(v.value, v.prev);
        const up = v.value >= v.prev;
        $("#kd-" + x.k, view).innerHTML = `<span style="color:${x.color}">${esc(del)}</span> <span class="muted">${esc(t("dash.vs_prev"))}</span>`;
        sparks[x.k].setOption(sparkOption(d.series[x.k], x.color), true);
        void up;
      });
      const bucketLbl = t("bucket." + d.bucket_ms) || "";
      $("#trend-title", view).textContent = t("dash.trend", { b: bucketLbl });
      const labels = d.labels.map((ts) => (range === "7d" ? fmt.mdhm(ts) : fmt.hm(ts)));
      trend.setOption({
        ...chartBase, animation: false,
        xAxis: { type: "category", data: labels, boundaryGap: false, ...axisStyle, splitLine: { show: false } },
        yAxis: { type: "value", minInterval: 1, ...axisStyle, axisLine: { show: false } },
        series: [
          { name: t("kpi.detected"), type: "line", data: d.series.detected, smooth: 0.25, symbol: "none", lineStyle: { color: "#df8e1d", width: 1.8 }, areaStyle: { color: "rgba(223,142,29,0.12)" }, endLabel: { show: false } },
          { name: t("kpi.blocked"), type: "line", data: d.series.blocked, smooth: 0.25, symbol: "none", lineStyle: { color: "#d20f39", width: 1.8 }, areaStyle: { color: "rgba(210,15,57,0.12)" } },
        ],
      }, true);
      const total = d.categories.reduce((a, b) => a + b.count, 0);
      $("#cat-meta", view).textContent = t("dash.past", { r: rangeLbl });
      $("#top-meta", view).textContent = t("dash.past", { r: rangeLbl });
      const cats = d.categories.slice(0, 6);
      const rest = d.categories.slice(6).reduce((a, b) => a + b.count, 0);
      if (rest) cats.push({ key: "Other", count: rest });
      donut.setOption({
        animation: false,
        title: { text: fmt.num(total), subtext: t("unit.events"), left: "center", top: "38%", itemGap: 2,
          textStyle: { fontFamily: "IBM Plex Mono", fontSize: 20, fontWeight: 600, color: "#4c4f69" }, subtextStyle: { fontSize: 11, color: "#6c6f85" } },
        tooltip: { trigger: "item", backgroundColor: "#eff1f5", borderColor: "#ccd0da", textStyle: { color: "#4c4f69" } },
        series: [{ type: "pie", radius: ["58%", "80%"], label: { show: false }, itemStyle: { borderColor: "#eff1f5", borderWidth: 2 },
          data: cats.length ? cats.map((c) => ({ name: catLabel(c.key), value: c.count, itemStyle: { color: catColor(c.key) } })) : [{ name: "—", value: 1, itemStyle: { color: "#ccd0da" } }] }],
      }, true);
      $("#cat-list", view).innerHTML = cats.length ? cats.map((c) => `<div style="display:flex;justify-content:space-between;align-items:center;padding:4px 0;font-size:12px">
        <span><span class="dot" style="background:${catColor(c.key)};margin-right:8px"></span>${esc(catLabel(c.key))}</span>
        <span class="mono muted">${total ? Math.round((c.count / total) * 100) : 0}%</span></div>`).join("") : `<div class="empty">${esc(t("empty.none"))}</div>`;
      const max = Math.max(1, ...d.top_ips.map((x) => x.count));
      const colors = ["#d20f39", "#d20f39", "#fe640b", "#fe640b", "#fe640b"];
      $("#top", view).innerHTML = d.top_ips.length ? d.top_ips.map((x, i) => `<div style="margin-bottom:14px">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:5px">
          <a class="mono" style="color:var(--text);font-size:12.5px" href="#/logs?ip=${encodeURIComponent(x.ip)}">${esc(x.ip)} ${ccTag(x.country)}</a>
          <b class="mono" style="font-size:12.5px">${fmt.num(x.count)}</b></div>
        <div class="bar"><i style="width:${(x.count / max) * 100}%;background:${colors[i]}"></i></div></div>`).join("") : `<div class="empty">${esc(t("empty.none"))}</div>`;
    }

    function rowHTML(e, isNew) {
      return `<tr class="clickable ${isNew && App.settings.highlight_new ? "new" : ""}" data-id="${e.id}">
        <td class="mono">${esc(fmt.time(e.ts))}</td><td class="mono">${esc(e.ip)}</td><td class="mono" style="font-size:11px">${esc(e.method)}</td>
        <td class="mono" title="${esc(e.uri)}">${esc(e.uri)}</td><td class="mono">${esc(e.rule_id)}</td><td>${catText(e.category)}</td>
        <td class="mono right">${e.score}</td><td>${badge(e.action)}</td></tr>`;
    }
    async function loadRecent(initial) {
      if (paused && !initial) return;
      let d;
      try { d = await api("/api/events/recent?limit=8&after=" + (initial ? 0 : lastId)); } catch (e) { return; }
      if (!ctx.alive || !d.events.length) {
        if (initial) $("#rt", view).innerHTML = `<tr><td colspan="8" class="empty">${esc(t("empty.events"))}</td></tr>`;
        return;
      }
      const fresh = initial ? [] : d.events;
      if (!initial) {
        newCount += fresh.length;
        if (App.settings.sound_on_block && fresh.some((e) => e.action === "BLOCK")) beep();
      }
      rows = (initial ? d.events : fresh.concat(rows)).slice(0, 8);
      lastId = Math.max(lastId, ...d.events.map((e) => e.id));
      const freshIds = new Set(fresh.map((e) => e.id));
      $("#rt", view).innerHTML = rows.map((e) => rowHTML(e, freshIds.has(e.id))).join("");
      const nb = $("#newbadge", view);
      if (newCount) { nb.textContent = t("dash.new", { n: newCount }); nb.classList.remove("hidden"); }
    }
    $("#rt", view).addEventListener("click", (e) => {
      const tr = e.target.closest("tr[data-id]");
      if (tr) location.hash = "#/logs?id=" + tr.dataset.id;
    });

    loadStats();
    loadRecent(true);
    const ms = (App.settings.refresh_sec || 1) * 1000;
    ctx.interval(() => loadRecent(false), ms);
    ctx.interval(() => { if (!paused) loadStats(); }, Math.max(ms, 5000));
    ctx.interval(() => { newCount = 0; $("#newbadge", view).classList.add("hidden"); }, 30000);
  },
};
