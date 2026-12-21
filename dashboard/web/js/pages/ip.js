/* 08 IP deny/allow lists and GeoIP country blocking. */
App.pages.ip = {
  mount(view, ctx) {
    let tab = "deny";
    let ipData = null;
    let geo = null;
    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.ip"))}</h1><div class="sub">${esc(t("ip.sub"))}</div></div>
        <div class="head-actions"><span class="cc" id="geover" style="font-size:11px;padding:2px 8px"></span>
          <button class="btn" id="geo-update">${icon("refresh")}<span>${esc(t("ip.geo_update"))}</span></button></div>
      </div>
      <div class="grid g4">
        <div class="card kpi"><div class="label"><span class="dot red"></span>${esc(t("ip.k.deny"))}</div><div class="value" id="k-deny">—</div><div class="note" id="n-deny"></div></div>
        <div class="card kpi"><div class="label"><span class="dot"></span>${esc(t("ip.k.allow"))}</div><div class="value" id="k-allow">—</div><div class="note">${esc(t("ip.n.allow"))}</div></div>
        <div class="card kpi"><div class="label"><span class="dot peach"></span>${esc(t("ip.k.geo"))}</div><div class="value" id="k-geo">—</div><div class="note" id="n-geo"></div></div>
        <div class="card kpi"><div class="label"><span class="dot gray"></span>${esc(t("ip.k.unknown"))}</div><div class="value" id="k-unk">—</div><div class="note">${esc(t("ip.n.unknown"))}</div></div>
      </div>
      <div class="grid mt" style="grid-template-columns:minmax(0,0.9fr) minmax(0,1.1fr);align-items:start">
        <div class="card"><div class="card-head"><h2>${esc(t("ip.countries"))}</h2><span class="meta">${esc(t("ip.toggle_note"))}</span></div>
          <div id="geo-warn"></div>
          <table class="tbl"><colgroup><col><col style="width:80px"><col style="width:60px"><col style="width:120px"><col style="width:66px"></colgroup>
            <thead><tr><th>${esc(t("ip.country"))}</th><th class="right">${esc(t("ip.requests"))}</th><th class="right">${esc(t("ip.attacks"))}</th><th>${esc(t("ip.rate"))}</th><th class="right">${esc(t("ip.block"))}</th></tr></thead>
            <tbody id="geo-rows"></tbody></table>
          <div style="display:flex;gap:8px;margin-top:12px"><input class="input mono" id="cc-add" placeholder="${esc(t("ip.cc_ph"))}" maxlength="2" style="width:120px;text-transform:uppercase">
            <button class="btn sm" id="cc-block">${icon("ban")}<span>${esc(t("ip.cc_block"))}</span></button></div>
        </div>
        <div class="card"><div class="card-head"><h2>${esc(t("ip.list"))}</h2><span id="tabs"></span></div>
          <div style="display:flex;gap:8px;margin-bottom:12px">
            <input class="input mono" id="f-cidr" placeholder="${esc(t("ip.cidr_ph"))}" style="flex:1.2;min-width:0">
            <select class="input" id="f-ttl" style="flex:1;min-width:0">
              <option value="1">${esc(t("ip.ttl", { d: t("ip.h", { n: 1 }) }))}</option>
              <option value="24" selected>${esc(t("ip.ttl", { d: t("ip.h", { n: 24 }) }))}</option>
              <option value="168">${esc(t("ip.ttl", { d: t("ip.d", { n: 7 }) }))}</option>
              <option value="0">${esc(t("ip.ttl", { d: t("ip.forever") }))}</option></select>
            <input class="input" id="f-memo" placeholder="${esc(t("ip.memo_ph"))}" style="flex:1.2;min-width:0">
            <button class="btn primary" id="add">${icon("plus")}<span>${esc(t("btn.add"))}</span></button></div>
          <table class="tbl"><colgroup><col style="width:140px"><col style="width:46px"><col><col style="width:100px"><col style="width:110px"><col style="width:36px"></colgroup>
            <thead><tr><th>IP / CIDR</th><th>${esc(t("ip.cc"))}</th><th>${esc(t("ip.reason"))}</th><th>${esc(t("ip.source"))}</th><th>${esc(t("ip.expires"))}</th><th></th></tr></thead>
            <tbody id="ip-rows"></tbody></table></div>
      </div>`;

    const SRC = { auto: ["red", "ip.src.auto"], fingerprint: ["mauve", "ip.src.fingerprint"], logs: ["blue", "ip.src.logs"], manual: ["gray", "ip.src.manual"], import: ["gray", "ip.src.import"] };
    function renderTabs() {
      $("#tabs", view).innerHTML = segHTML("tab", [{ v: "deny", label: t("ip.tab.deny", { n: ipData ? ipData.deny.length : 0 }) }, { v: "allow", label: t("ip.tab.allow", { n: ipData ? ipData.allow.length : 0 }) }], tab);
      bindSeg(view, "tab", (v) => { tab = v; renderIPs(); });
    }
    function expTxt(ts) {
      if (!ts) return t("ip.forever");
      const now = Date.now();
      return (ts - now < 24 * 3600e3 ? fmt.hm(ts) : fmt.mdhm(ts)) + " " + t("ip.until");
    }
    function renderIPs() {
      const list = ipData ? ipData[tab] : [];
      $("#ip-rows", view).innerHTML = list.map((e) => {
        const s = SRC[e.source] || SRC.manual;
        return `<tr><td class="mono">${esc(e.cidr)}</td><td class="mono muted">${esc(e.country)}</td><td class="ellipsis" title="${esc(e.reason)}">${esc(e.reason || "—")}</td>
          <td><span class="pill ${s[0]}">${esc(t(s[1]))}</span></td><td class="mono" style="font-size:12px">${esc(expTxt(e.expires_at))}</td>
          <td><button class="icon-btn" data-del="${e.id}" title="${esc(t("btn.delete"))}">${icon("x")}</button></td></tr>`;
      }).join("") || `<tr><td colspan="6" class="empty">${esc(t("empty.none"))}</td></tr>`;
    }
    function renderGeo() {
      if (!geo) return;
      const g = geo.geoip || {};
      $("#geover", view).textContent = g.loaded ? `${g.source} · ${g.built}` : t("ip.geo_none");
      $("#k-geo", view).textContent = geo.geo_block.length;
      $("#n-geo", view).textContent = geo.geo_block.join(" · ") || "—";
      $("#k-unk", view).textContent = fmt.pct(geo.unknown_rate, 1);
      $("#geo-warn", view).innerHTML = !g.loaded ? `<div class="info" style="margin-bottom:10px">${icon("info")}<span>${esc(t("ip.geo_missing"))}</span></div>`
        : !geo.geoip_supported ? `<div class="info" style="margin-bottom:10px">${icon("info")}<span>${esc(t("ip.geo_unsupported"))}</span></div>` : "";
      $("#geo-rows", view).innerHTML = geo.countries.slice(0, 40).map((c) => {
        const rate = c.requests ? c.attacks / c.requests : (c.attacks ? 1 : 0);
        const col = rate >= 0.3 ? "var(--red)" : rate >= 0.1 ? "var(--peach)" : "var(--green)";
        const name = c.country === "--" ? t("ip.unknown") : countryName(c.country);
        return `<tr><td><span class="cc">${esc(c.country)}</span> <span style="font-weight:${c.blocked ? 600 : 400}">${esc(name)}</span>${c.blocked ? ` <span class="pill red" style="font-size:10px">${esc(t("ip.blocking"))}</span>` : ""}</td>
          <td class="mono right">${fmt.num(c.requests)}</td><td class="mono right" style="color:${rate >= 0.3 ? "var(--red)" : "var(--text)"};font-weight:600">${fmt.num(c.attacks)}</td>
          <td><span style="display:flex;align-items:center;gap:6px"><span class="bar" style="flex:1"><i style="width:${Math.min(100, rate * 100)}%;background:${col}"></i></span><span class="mono muted" style="font-size:10.5px;width:30px">${Math.round(rate * 100)}%</span></span></td>
          <td class="right">${c.country === "--" ? "" : `<label class="switch red"><input type="checkbox" data-cc="${esc(c.country)}" ${c.blocked ? "checked" : ""}><span></span></label>`}</td></tr>`;
      }).join("") || `<tr><td colspan="5" class="empty">${esc(t("empty.none"))}</td></tr>`;
    }
    function countryName(cc) {
      try { return new Intl.DisplayNames([App.lang === "zh" ? "zh-CN" : App.lang], { type: "region" }).of(cc) || cc; } catch (e) { return cc; }
    }
    async function load() {
      try { [ipData, geo] = await Promise.all([api("/api/ip"), api("/api/geo")]); } catch (e) { toast(e.message, "err"); return; }
      if (!ctx.alive) return;
      $("#k-deny", view).textContent = ipData.deny.length;
      $("#n-deny", view).textContent = t("ip.n.deny", { n: ipData.auto_count });
      $("#k-allow", view).textContent = ipData.allow.length;
      renderTabs();
      renderIPs();
      renderGeo();
    }
    async function setGeo(cc, block) {
      try { applyToast(await api("/api/geo/block", { body: { country: cc, block } })); } catch (e) { toast(e.message, "err"); }
      load();
    }
    $("#geo-rows", view).addEventListener("change", (e) => { const c = e.target.closest("[data-cc]"); if (c) setGeo(c.dataset.cc, c.checked); });
    $("#cc-block", view).addEventListener("click", () => { const cc = $("#cc-add", view).value.trim().toUpperCase(); if (cc) setGeo(cc, true); });
    $("#ip-rows", view).addEventListener("click", async (e) => {
      const b = e.target.closest("[data-del]");
      if (!b) return;
      try { applyToast(await api("/api/ip/" + b.dataset.del, { method: "DELETE" })); } catch (err) { toast(err.message, "err"); }
      load();
    });
    $("#add", view).addEventListener("click", async () => {
      const cidr = $("#f-cidr", view).value.trim();
      if (!cidr) return;
      const b = $("#add", view);
      b.disabled = true;
      try {
        applyToast(await api("/api/ip", { body: { kind: tab, cidr, ttl_hours: Number($("#f-ttl", view).value), reason: $("#f-memo", view).value, source: "manual" } }));
        $("#f-cidr", view).value = ""; $("#f-memo", view).value = "";
      } catch (err) { toast(err.message, "err"); }
      b.disabled = false;
      load();
    });
    $("#geo-update", view).addEventListener("click", async () => {
      const b = $("#geo-update", view);
      b.disabled = true;
      b.innerHTML = `${icon("refresh")}<span>${esc(t("ip.geo_updating"))}</span>`;
      try { await api("/api/geo/update", { method: "POST" }); toast(t("ip.geo_done"), "ok"); } catch (e) { toast(e.message, "err"); }
      b.disabled = false;
      b.innerHTML = `${icon("refresh")}<span>${esc(t("ip.geo_update"))}</span>`;
      load();
    });
    load();
    ctx.interval(load, 15000);
  },
};
