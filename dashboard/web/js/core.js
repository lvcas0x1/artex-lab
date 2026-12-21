/* Shared helpers: i18n, API, formatting, icons, charts, page lifecycle. */
(function () {
  const App = (window.App = {
    lang: localStorage.getItem("wafc.lang") || "en",
    settings: { timezone: "Asia/Tokyo", refresh_sec: 1, highlight_new: true, sound_on_block: false },
    status: null,
    pages: {},
  });
  if (!["en", "ja", "zh"].includes(App.lang)) App.lang = "en";

  // ---------- i18n ----------
  window.t = function (key, params) {
    const d = window.I18N || {};
    let s = (d[App.lang] && d[App.lang][key]) ?? (d.en && d.en[key]) ?? key;
    if (params) for (const k in params) s = s.split("{" + k + "}").join(params[k]);
    return s;
  };
  window.histLabel = function (l) {
    if (!l || !l.k) return "";
    return t(l.k, l.p || {});
  };

  // ---------- DOM ----------
  window.esc = function (v) {
    return String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  };
  window.$ = (sel, root) => (root || document).querySelector(sel);
  window.$$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

  // ---------- API ----------
  window.api = async function (path, opts = {}) {
    const init = { method: opts.method || "GET", headers: {} };
    if (opts.body !== undefined) {
      init.body = typeof opts.body === "string" ? opts.body : JSON.stringify(opts.body);
      init.headers["Content-Type"] = "application/json";
      if (!opts.method) init.method = "POST";
    }
    const res = await fetch(path, init);
    const ct = res.headers.get("content-type") || "";
    const data = ct.includes("json") ? await res.json() : await res.text();
    if (!res.ok) throw new Error((data && data.error) || res.statusText);
    return data;
  };

  window.toast = function (msg, kind) {
    const el = document.createElement("div");
    el.className = "toast " + (kind || "");
    el.textContent = msg;
    $("#toasts").appendChild(el);
    setTimeout(() => el.remove(), kind === "err" ? 9000 : 4000);
  };
  // Report the outcome of an apply (nginx -t + reload).
  window.applyToast = function (res) {
    const r = res && res.result ? res.result : res;
    if (!r) return false;
    if (r.ok && !r.pending) toast(t("apply.ok"), "ok");
    else if (r.ok && r.pending) toast(t("apply.pending"), "");
    else toast(t("apply.fail") + "\n" + (r.error || "").slice(0, 600), "err");
    return !!r.ok;
  };

  // ---------- formatting ----------
  const fmtCache = {};
  function dtf(opts) {
    const key = App.settings.timezone + JSON.stringify(opts);
    if (!fmtCache[key]) {
      try { fmtCache[key] = new Intl.DateTimeFormat("en-GB", Object.assign({ timeZone: App.settings.timezone, hour12: false }, opts)); }
      catch (e) { fmtCache[key] = new Intl.DateTimeFormat("en-GB", Object.assign({ hour12: false }, opts)); }
    }
    return fmtCache[key];
  }
  function parts(ts, opts) {
    const o = {};
    for (const p of dtf(opts).formatToParts(new Date(ts))) o[p.type] = p.value;
    return o;
  }
  window.fmt = {
    num: (n) => (n == null ? "—" : Number(n).toLocaleString("en-US")),
    time: (ts) => { if (!ts) return "—"; const p = parts(ts, { hour: "2-digit", minute: "2-digit", second: "2-digit" }); return `${p.hour}:${p.minute}:${p.second}`; },
    hm: (ts) => { if (!ts) return "—"; const p = parts(ts, { hour: "2-digit", minute: "2-digit" }); return `${p.hour}:${p.minute}`; },
    md: (ts) => { if (!ts) return "—"; const p = parts(ts, { month: "2-digit", day: "2-digit" }); return `${p.month}-${p.day}`; },
    mdhm: (ts) => { if (!ts) return "—"; const p = parts(ts, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" }); return `${p.month}-${p.day} ${p.hour}:${p.minute}`; },
    mdhms: (ts) => { if (!ts) return "—"; const p = parts(ts, { month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }); return `${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}`; },
    date: (ts) => { if (!ts) return "—"; const p = parts(ts, { year: "numeric", month: "2-digit", day: "2-digit" }); return `${p.year}-${p.month}-${p.day}`; },
    full: (ts) => { if (!ts) return "—"; const p = parts(ts, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }); return `${p.year}-${p.month}-${p.day} ${p.hour}:${p.minute}:${p.second}.${String(ts % 1000).padStart(3, "0")}`; },
    pct: (v, d = 0) => (v == null ? "—" : (v * 100).toFixed(d) + "%"),
    bytes: (b) => { if (b == null) return "—"; const u = ["B", "KB", "MB", "GB"]; let i = 0; while (b >= 1024 && i < 3) { b /= 1024; i++; } return (i ? b.toFixed(b < 10 ? 1 : 0) : b) + " " + u[i]; },
    delta: (v, prev) => { if (!prev) return v ? "+100%" : "±0%"; const d = ((v - prev) / prev) * 100; return (d >= 0 ? "+" : "") + d.toFixed(1) + "%"; },
  };
  window.dateParts = (ts) => parts(ts, { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });

  // ---------- domain helpers ----------
  window.badge = function (action, status) {
    const a = String(action || "").toUpperCase();
    const cls = { BLOCK: "b-block", COUNT: "b-count", PASS: "b-pass", ERROR: "b-error", PROBE: "b-gray", NONE: "b-gray" }[a] || "b-gray";
    return `<span class="badge ${cls}">${esc(a)}${status !== undefined && status !== null ? " " + esc(status || "—") : ""}</span>`;
  };
  const CAT_COLORS = {
    SQLi: "#1e66f5", XSS: "#8839ef", RCE: "#fe640b", LFI: "#179299", RFI: "#209fb5", Scanner: "#04a5e5",
    Protocol: "#7287fd", PHP: "#ea76cb", Generic: "#dd7878", Java: "#e64553", Session: "#dc8a78",
    Multipart: "#df8e1d", Method: "#7c7f93", Leakage: "#40a02b", WebShell: "#d20f39", Custom: "#5c5f77",
    IPBlock: "#d20f39", GeoIP: "#e64553", Policy: "#8c8fa1", Other: "#9ca0b0",
  };
  window.catColor = (c) => CAT_COLORS[c] || "#9ca0b0";
  window.catLabel = (c) => t("cat." + c);
  window.catText = (c) => `<span style="color:${catColor(c)}">${esc(catLabel(c))}</span>`;
  window.ccTag = (cc) => `<span class="cc">${esc(cc || "--")}</span>`;
  window.debounce = function (fn, ms) { let h; return (...a) => { clearTimeout(h); h = setTimeout(() => fn(...a), ms); }; };

  // ---------- icons (24px stroke icons) ----------
  const P = {
    dashboard: '<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',
    logs: '<path d="M4 6h16M4 12h16M4 18h10"/>',
    bot: '<rect x="4" y="8" width="16" height="12" rx="2"/><path d="M12 8V4M9 13v2M15 13v2M2 14h2M20 14h2"/><circle cx="12" cy="3" r="1"/>',
    replay: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/>',
    shield: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
    code: '<path d="M8 6l-6 6 6 6M16 6l6 6-6 6"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.5 2.5 3.5 5.5 3.5 9s-1 6.5-3.5 9c-2.5-2.5-3.5-5.5-3.5-9s1-6.5 3.5-9z"/>',
    gauge: '<path d="M4.5 18a9 9 0 1 1 15 0"/><path d="M12 13l4-4"/>',
    trophy: '<path d="M8 21h8M12 17v4M7 4h10v5a5 5 0 0 1-10 0z"/><path d="M7 6H4a3 3 0 0 0 3 4M17 6h3a3 3 0 0 1-3 4"/>',
    file: '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="M14 3v5h5M9 13h6M9 17h6"/>',
    gear: '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
    pause: '<rect x="6" y="5" width="4" height="14" rx="1"/><rect x="14" y="5" width="4" height="14" rx="1"/>',
    play: '<path d="M7 5l12 7-12 7z"/>',
    download: '<path d="M12 4v11M7 10l5 5 5-5M4 20h16"/>',
    upload: '<path d="M12 20V9M7 14l5-5 5 5M4 4h16"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="M20 20l-4-4"/>',
    x: '<path d="M6 6l12 12M18 6L6 18"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    check: '<path d="M5 12l5 5 9-10"/>',
    send: '<path d="M21 3L10 14M21 3l-7 18-4-7-7-4z"/>',
    trash: '<path d="M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4"/>',
    external: '<path d="M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/>',
    info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
    flag: '<path d="M5 21V4M5 4h11l-2 4 2 4H5"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    db: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v14c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    bulb: '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.8.8 1 1.5 1 2.5h6c0-1 .2-1.7 1-2.5A6 6 0 0 0 12 3z"/>',
    undo: '<path d="M9 14L4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/>',
    chevron: '<path d="M6 9l6 6 6-6"/>',
  };
  window.icon = function (name, size) {
    const s = size || 18;
    return `<svg viewBox="0 0 24 24" width="${s}" height="${s}" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">${P[name] || ""}</svg>`;
  };

  // ---------- charts ----------
  window.chartBase = {
    textStyle: { fontFamily: "IBM Plex Sans, IBM Plex Sans JP, sans-serif", color: "#6c6f85" },
    grid: { left: 36, right: 16, top: 16, bottom: 28 },
    tooltip: { trigger: "axis", backgroundColor: "#eff1f5", borderColor: "#ccd0da", textStyle: { color: "#4c4f69", fontSize: 12 } },
  };
  window.axisStyle = {
    axisLine: { lineStyle: { color: "#ccd0da" } }, axisTick: { show: false },
    axisLabel: { color: "#8c8fa1", fontFamily: "IBM Plex Mono, monospace", fontSize: 10 },
    splitLine: { lineStyle: { color: "#ccd0da", type: "dashed" } },
  };
  window.sparkOption = function (data, color) {
    return {
      animation: false, grid: { left: 0, right: 0, top: 2, bottom: 2 },
      xAxis: { type: "category", show: false, data: data.map((_, i) => i), boundaryGap: false },
      yAxis: { type: "value", show: false, min: (v) => v.min - (v.max - v.min) * 0.1 - 0.0001 },
      series: [{ type: "line", data, smooth: true, symbol: "none", lineStyle: { color, width: 1.6 } }],
    };
  };

  // ---------- page lifecycle ----------
  App.makeCtx = function () {
    const cleanups = [];
    const charts = [];
    const ctx = {
      alive: true,
      interval(fn, ms) { const h = setInterval(() => ctx.alive && fn(), ms); cleanups.push(() => clearInterval(h)); return h; },
      onCleanup(fn) { cleanups.push(fn); },
      chart(el) {
        const c = echarts.init(el, null, { renderer: "canvas" });
        charts.push(c);
        return c;
      },
      resize() { charts.forEach((c) => c.resize()); },
      destroy() { ctx.alive = false; cleanups.forEach((f) => { try { f(); } catch (e) {} }); charts.forEach((c) => c.dispose()); },
    };
    return ctx;
  };

  window.liveBadge = function (paused, ok = true) {
    if (!ok) return `<span class="live bad"><span class="dot"></span>${esc(t("live.offline"))}</span>`;
    if (paused) return `<span class="live paused"><span class="dot"></span>${esc(t("live.paused"))}</span>`;
    const sec = App.settings.refresh_sec || 1;
    return `<span class="live"><span class="dot"></span>${esc(t("live.on", { n: sec }))}</span>`;
  };

  window.segHTML = function (name, options, value, extraClass) {
    return `<div class="seg ${extraClass || ""}" data-seg="${esc(name)}">` +
      options.map((o) => `<button type="button" data-v="${esc(o.v)}" class="${String(o.v) === String(value) ? "on " + (o.cls || "") : (o.cls || "")}">${o.html || esc(o.label)}</button>`).join("") +
      "</div>";
  };
  window.bindSeg = function (root, name, fn) {
    const el = root.querySelector(`[data-seg="${name}"]`);
    if (!el) return;
    el.addEventListener("click", (e) => {
      const b = e.target.closest("button");
      if (!b) return;
      el.querySelectorAll("button").forEach((x) => x.classList.remove("on"));
      b.classList.add("on");
      fn(b.dataset.v, b);
    });
  };

  // short beep for "sound on block"
  let audioCtx;
  window.beep = function () {
    try {
      audioCtx = audioCtx || new AudioContext();
      const o = audioCtx.createOscillator(), g = audioCtx.createGain();
      o.frequency.value = 880; g.gain.value = 0.05;
      o.connect(g); g.connect(audioCtx.destination);
      o.start(); o.stop(audioCtx.currentTime + 0.12);
    } catch (e) {}
  };

  window.download = function (url) {
    const a = document.createElement("a");
    a.href = url; a.download = "";
    document.body.appendChild(a); a.click(); a.remove();
  };
})();
