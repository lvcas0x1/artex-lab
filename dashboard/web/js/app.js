/* Shell: navigation, hash router, sidebar status, language switch. */
(function () {
  const NAV = [
    { group: "nav.g.monitor", items: [["dashboard", "dashboard"], ["logs", "logs"], ["bots", "bot"], ["replay", "replay"]] },
    { group: "nav.g.protect", items: [["rulesets", "shield"], ["custom", "code"], ["ip", "globe"], ["ratelimit", "gauge"]] },
    { group: "nav.g.ops", items: [["juice", "trophy"], ["reports", "file"], ["settings", "gear"]] },
  ];
  let current = null;
  let ctx = null;

  function renderNav() {
    const active = route().page;
    $("#nav").innerHTML = NAV.map((g) =>
      `<div class="nav-group">${esc(t(g.group))}</div>` +
      g.items.map(([id, ic]) => `<a href="#/${id}" class="${id === active ? "active" : ""}">${icon(ic)}<span>${esc(t("nav." + id))}</span></a>`).join("")
    ).join("");
    $$("#lang-switch button").forEach((b) => b.classList.toggle("on", b.dataset.lang === App.lang));
    $("#brand-logo").innerHTML = icon("shield", 20);
  }

  function renderStatus() {
    const s = App.status;
    const el = $("#side-status");
    if (!s) { el.innerHTML = ""; return; }
    const ok = s.waf_up;
    el.innerHTML = `
      <div class="head"><span class="dot ${ok ? "" : "red"}"></span>${esc(ok ? t("side.running") : t("side.down"))}</div>
      <div class="row"><span>${esc(t("side.upstream"))}</span><span>${esc(s.upstream)}</span></div>
      <div class="row"><span>OWASP CRS</span><span>${esc(s.crs_version || "—")}</span></div>
      <div class="row"><span>${esc(t("side.engine"))}</span><span>${esc(s.engine)}</span></div>
      <div class="row"><span>Paranoia</span><span>PL${esc(s.paranoia)} · Thr ${esc(s.threshold)}</span></div>`;
    $("#brand-sub").textContent = `ModSecurity v${(s.modsec_version || "3").split(".")[0]} · CRS v${(s.crs_version || "4").split(".")[0]}`;
  }

  async function refreshStatus() {
    try {
      const s = await api("/api/status");
      App.status = s;
      if (s.settings) App.settings = Object.assign(App.settings, s.settings);
      renderStatus();
    } catch (e) {
      App.status = null;
      $("#side-status").innerHTML = `<div class="head"><span class="dot red"></span>${esc(t("side.api_down"))}</div>`;
    }
  }
  App.refreshStatus = refreshStatus;

  function route() {
    const h = location.hash.replace(/^#\/?/, "");
    const [page, ...rest] = h.split("/");
    const qIdx = h.indexOf("?");
    const params = new URLSearchParams(qIdx >= 0 ? h.slice(qIdx + 1) : "");
    return { page: (page || "dashboard").split("?")[0], rest, params };
  }
  App.route = route;

  function mount() {
    const r = route();
    const page = App.pages[r.page] ? r.page : "dashboard";
    if (ctx) ctx.destroy();
    ctx = App.makeCtx();
    current = page;
    renderNav();
    const view = $("#view");
    view.innerHTML = "";
    window.scrollTo(0, 0);
    document.title = t("nav." + page) + " · WAF Console";
    try {
      App.pages[page].mount(view, ctx, r.params);
    } catch (e) {
      console.error(e);
      view.innerHTML = `<div class="card">${esc(e.message)}</div>`;
    }
  }
  App.remount = mount;

  $("#lang-switch").addEventListener("click", (e) => {
    const b = e.target.closest("button");
    if (!b) return;
    App.lang = b.dataset.lang;
    localStorage.setItem("wafc.lang", App.lang);
    document.documentElement.lang = App.lang === "zh" ? "zh-CN" : App.lang;
    renderStatus();
    mount();
  });
  window.addEventListener("hashchange", () => {
    if (route().page !== current) mount();
  });
  window.addEventListener("resize", () => ctx && ctx.resize());

  document.documentElement.lang = App.lang === "zh" ? "zh-CN" : App.lang;
  refreshStatus().then(mount);
  setInterval(refreshStatus, 5000);
})();
