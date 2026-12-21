/* 04 Custom rules: raw SecRule editor with nginx -t syntax check. */
App.pages.custom = {
  mount(view, ctx, params) {
    let rules = [];
    let nextId = 100001;
    let cur = null; // {id, name, text, enabled, original_id}
    let lastCheck = null;

    const TEMPLATES = {
      ip: `SecRule REMOTE_ADDR "@ipMatch 203.0.113.0/24" \\\n    "id:{ID},\\\n    phase:1,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    msg:'Blocked network',\\\n    tag:'custom/ip'"`,
      path: `SecRule REQUEST_URI "@beginsWith /admin" \\\n    "id:{ID},\\\n    phase:1,\\\n    deny,\\\n    status:403,\\\n    log,\\\n    msg:'Admin area access from external network',\\\n    tag:'custom/admin',\\\n    chain"\n    SecRule REMOTE_ADDR "!@ipMatch 10.0.0.0/8,192.168.0.0/16"`,
      ua: `SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto nuclei masscan" \\\n    "id:{ID},\\\n    phase:1,\\\n    pass,\\\n    log,\\\n    msg:'Scanner User-Agent',\\\n    tag:'custom/ua'"`,
      method: `SecRule REQUEST_METHOD "!@within GET HEAD POST PUT PATCH DELETE OPTIONS" \\\n    "id:{ID},\\\n    phase:1,\\\n    deny,\\\n    status:405,\\\n    log,\\\n    msg:'Method not allowed',\\\n    tag:'custom/method'"`,
      body: `SecRule REQUEST_HEADERS:Content-Length "@gt 10485760" \\\n    "id:{ID},\\\n    phase:1,\\\n    deny,\\\n    status:413,\\\n    log,\\\n    msg:'Request body larger than 10MB',\\\n    tag:'custom/size'"`,
    };

    view.innerHTML = `
      <div class="page-head">
        <div><h1>${esc(t("nav.custom"))}</h1><div class="sub">${esc(t("cr.sub"))}</div></div>
        <div class="head-actions"><button class="btn primary" id="new">${icon("plus")}<span>${esc(t("cr.new"))}</span></button></div>
      </div>
      <div class="grid" style="grid-template-columns:minmax(0,1fr) minmax(0,1.1fr);align-items:start">
        <div class="card"><div class="card-head"><h2>${esc(t("cr.list"))}</h2><span class="meta" id="meta"></span></div>
          <table class="tbl"><colgroup><col style="width:84px"><col><col style="width:64px"><col style="width:84px"><col style="width:56px"></colgroup>
            <thead><tr><th>ID</th><th>${esc(t("col.name"))}</th><th>${esc(t("cr.phase"))}</th><th>${esc(t("col.action"))}</th><th>${esc(t("cr.enabled"))}</th></tr></thead>
            <tbody id="rows"></tbody></table></div>
        <div class="card" id="editor"></div>
      </div>`;

    function highlight(src) {
      const re = /('(?:[^'\\]|\\.)*')|(!?@\w+)|(\bSec[A-Za-z]+\b)|(\b(?:REQUEST_[A-Z_]+|REMOTE_ADDR|ARGS(?:_NAMES|_GET|_POST)?|RESPONSE_[A-Z_]+|TX|GEO|FILES|XML|QUERY_STRING|REQBODY_[A-Z_]+)\b(?::[\w.-]+)?)|(\b(?:deny|drop|block)\b)|(\b(?:id|phase|status|msg|tag|severity|ctl|setvar|t|log|nolog|auditlog|noauditlog|pass|allow|chain|capture|logdata|ver|skipAfter|ruleRemoveById|ruleEngine)\b)|(\b\d+(?:\.\d+)*(?:\/\d+)?\b)/g;
      let out = "", last = 0, m;
      while ((m = re.exec(src))) {
        out += esc(src.slice(last, m.index));
        const cls = m[1] ? "hl-str" : m[2] ? "hl-op" : m[3] ? "hl-kw" : m[4] ? "hl-kw" : m[5] ? "hl-deny" : m[6] ? "hl-act" : "hl-num";
        out += `<span class="${cls}">${esc(m[0])}</span>`;
        last = re.lastIndex;
      }
      return out + esc(src.slice(last)) + "\n";
    }
    function actionOf(text) {
      const s = text.toLowerCase();
      if (/\b(deny|drop)\b|redirect:/.test(s)) return "block";
      if (/\ballow\b|ruleengine=off|ctl:ruleremove/.test(s)) return "pass";
      return "count";
    }
    function phaseOf(text) { const m = /\bphase:\s*'?(\d)/.exec(text); return m ? Number(m[1]) : 2; }

    function renderList() {
      $("#meta", view).textContent = t("cr.meta", { n: rules.length });
      $("#rows", view).innerHTML = rules.map((r) => `<tr class="clickable ${cur && cur.original_id === r.id ? "sel" : ""} ${r.enabled ? "" : "off"}" data-id="${r.id}">
        <td class="mono t-blue">${r.id}</td>
        <td><span class="ellipsis" style="display:block;font-size:13.5px">${esc(r.name || "—")}</span><span class="sub-line">${esc(r.summary)}</span></td>
        <td class="mono">${r.phase}</td><td>${badge(r.action === "block" ? "BLOCK" : r.action === "pass" ? "PASS" : "COUNT")}</td>
        <td><label class="switch"><input type="checkbox" data-toggle="${r.id}" ${r.enabled ? "checked" : ""}><span></span></label></td></tr>`).join("")
        || `<tr><td colspan="5" class="empty">${esc(t("cr.empty"))}</td></tr>`;
    }

    function renderEditor() {
      const ed = $("#editor", view);
      if (!cur) { ed.innerHTML = `<div class="empty">${esc(t("cr.pick"))}</div>`; return; }
      const act = actionOf(cur.text);
      ed.innerHTML = `
        <div class="card-head"><h2>${esc(cur.original_id ? t("cr.edit") : t("cr.new"))}</h2><span class="meta">${cur.updated_at ? esc(t("cr.updated", { d: fmt.full(cur.updated_at).slice(0, 16) })) : ""}</span></div>
        <div style="display:grid;grid-template-columns:1fr 110px;gap:12px">
          <label class="field">${esc(t("cr.name"))}<input class="input" id="e-name" value="${esc(cur.name)}"></label>
          <label class="field">${esc(t("cr.id"))}<input class="input mono" id="e-id" type="number" value="${cur.id}"></label>
        </div>
        <div style="display:flex;gap:24px;margin-top:14px;align-items:flex-end;flex-wrap:wrap">
          <label class="field">${esc(t("col.action"))}${segHTML("act", [{ v: "count", label: "Count", cls: "count" }, { v: "block", label: "Block", cls: "block" }], act === "block" ? "block" : "count", "mode")}</label>
          <label class="field">${esc(t("cr.phase"))}${segHTML("phase", [1, 2, 3, 4, 5].map((n) => ({ v: n, label: String(n) })), phaseOf(cur.text))}</label>
          <label class="field">${esc(t("cr.state"))}<span style="display:flex;align-items:center;gap:8px;height:30px"><label class="switch"><input type="checkbox" id="e-en" ${cur.enabled ? "checked" : ""}><span></span></label>${esc(t("cr.enabled"))}</span></label>
        </div>
        <div class="chips" style="margin:14px 0 10px"><span class="muted" style="font-size:12px;margin-right:4px">${esc(t("cr.templates"))}</span>
          ${Object.keys(TEMPLATES).map((k) => `<span class="chip" data-tpl="${k}">${esc(t("cr.tpl." + k))}</span>`).join("")}</div>
        <div class="editor"><div class="gutter" id="gutter"></div><div class="layer"><pre id="hl"></pre><textarea id="e-text" spellcheck="false"></textarea></div></div>
        <div id="check" style="margin-top:12px"></div>
        <div style="display:flex;gap:10px;margin-top:14px">
          <button class="btn" id="b-check">${icon("play")}<span>${esc(t("cr.check"))}</span></button>
          ${cur.original_id ? `<button class="btn" id="b-del">${icon("trash")}<span>${esc(t("btn.delete"))}</span></button>` : ""}
          <span style="flex:1"></span>
          <button class="btn" id="b-cancel">${esc(t("btn.cancel"))}</button>
          <button class="btn primary" id="b-save">${icon("check")}<span>${esc(t("cr.save"))}</span></button>
        </div>`;
      const ta = $("#e-text", ed);
      ta.value = cur.text;
      const sync = () => {
        cur.text = ta.value;
        $("#hl", ed).innerHTML = highlight(ta.value);
        const n = ta.value.split("\n").length;
        $("#gutter", ed).textContent = Array.from({ length: Math.max(n, 12) }, (_, i) => i + 1).join("\n");
        ta.style.height = "auto";
        ta.style.height = Math.max(280, ta.scrollHeight) + "px";
      };
      ta.addEventListener("input", sync);
      sync();
      renderCheck();
      $("#e-name", ed).addEventListener("input", (e) => (cur.name = e.target.value));
      $("#e-id", ed).addEventListener("change", (e) => {
        const n = Number(e.target.value);
        cur.id = n;
        if (/\bid:\s*'?\d+/.test(ta.value)) ta.value = ta.value.replace(/\bid:\s*'?\d+/, "id:" + n);
        sync();
      });
      $("#e-en", ed).addEventListener("change", (e) => (cur.enabled = e.target.checked));
      bindSeg(ed, "act", (v) => {
        let s = ta.value;
        if (v === "block") {
          if (/\bpass\b/.test(s)) s = s.replace(/\bpass\b/, "deny,\\\n    status:403");
          else if (!/\bdeny\b/.test(s)) s = s.replace(/(phase:\s*\d)/, "$1,\\\n    deny,\\\n    status:403");
        } else {
          s = s.replace(/\bdeny\b(\s*,\s*\\?\s*status:\s*\d+)?/, "pass");
        }
        ta.value = s;
        sync();
      });
      bindSeg(ed, "phase", (v) => {
        if (/\bphase:\s*'?\d/.test(ta.value)) ta.value = ta.value.replace(/\bphase:\s*'?\d/, "phase:" + v);
        else ta.value = ta.value.replace(/(\bid:\s*\d+)/, "$1,phase:" + v);
        sync();
      });
      $$("[data-tpl]", ed).forEach((c) => c.addEventListener("click", () => {
        ta.value = TEMPLATES[c.dataset.tpl].replace("{ID}", cur.id);
        sync();
        lastCheck = null;
        renderCheck();
      }));
      $("#b-check", ed).addEventListener("click", runCheck);
      $("#b-save", ed).addEventListener("click", save);
      $("#b-cancel", ed).addEventListener("click", () => { cur = null; lastCheck = null; renderEditor(); renderList(); });
      const del = $("#b-del", ed);
      if (del) del.addEventListener("click", async () => {
        if (!confirm(t("cr.confirm_delete", { id: cur.original_id }))) return;
        try { applyToast(await api("/api/custom-rules/" + cur.original_id, { method: "DELETE" })); cur = null; await load(); renderEditor(); }
        catch (e) { toast(e.message, "err"); }
      });
    }
    function renderCheck() {
      const el = $("#check", view);
      if (!el) return;
      if (!lastCheck) { el.innerHTML = ""; return; }
      el.innerHTML = `<div class="okbox ${lastCheck.ok ? "" : "bad"}"><span style="color:${lastCheck.ok ? "var(--green)" : "var(--red)"}">${icon(lastCheck.ok ? "check" : "x")}</span>
        <div style="min-width:0"><b style="color:${lastCheck.ok ? "var(--green)" : "var(--red)"}">${esc(lastCheck.ok ? t("cr.check_ok") : t("cr.check_ng"))}</b>
        <div class="out">${esc(lastCheck.output || "")}</div></div></div>`;
    }
    function payload() {
      return { rule: { id: Number(cur.id), name: cur.name, text: cur.text, enabled: cur.enabled }, original_id: cur.original_id || 0 };
    }
    async function runCheck() {
      const b = $("#b-check", view);
      b.disabled = true;
      lastCheck = { ok: true, output: t("cr.checking") };
      renderCheck();
      try {
        const r = await api("/api/custom-rules/check", { body: payload() });
        lastCheck = { ok: r.ok, output: (r.output || "").replace(/\s{2,}/g, "\n").trim() };
      } catch (e) { lastCheck = { ok: false, output: e.message }; }
      b.disabled = false;
      renderCheck();
    }
    async function save() {
      const b = $("#b-save", view);
      b.disabled = true;
      try {
        const r = await api("/api/custom-rules", { body: payload() });
        const ok = applyToast(r);
        if (!ok) lastCheck = { ok: false, output: r.result.error };
        else { cur.original_id = Number(cur.id); lastCheck = { ok: true, output: "nginx: configuration file test is successful" }; }
        await load();
        const found = rules.find((x) => x.id === cur.original_id);
        if (found && ok) cur = Object.assign({}, found, { original_id: found.id });
        renderEditor();
        App.refreshStatus();
      } catch (e) { toast(e.message, "err"); lastCheck = { ok: false, output: e.message }; renderCheck(); }
      if ($("#b-save", view)) $("#b-save", view).disabled = false;
    }
    function newRule(prefill) {
      const id = nextId;
      cur = { id, name: prefill ? prefill.name : "", text: (prefill ? prefill.text : TEMPLATES.path).replace("{ID}", id), enabled: true, original_id: 0 };
      lastCheck = null;
      renderEditor();
      renderList();
    }

    $("#rows", view).addEventListener("click", async (e) => {
      const tg = e.target.closest("[data-toggle]");
      if (tg) {
        e.stopPropagation();
        try { applyToast(await api(`/api/custom-rules/${tg.dataset.toggle}/toggle`, { body: { enabled: tg.checked } })); } catch (err) { toast(err.message, "err"); }
        await load();
        return;
      }
      if (e.target.closest(".switch")) return;
      const tr = e.target.closest("tr[data-id]");
      if (!tr) return;
      const r = rules.find((x) => x.id === Number(tr.dataset.id));
      cur = Object.assign({}, r, { original_id: r.id });
      lastCheck = null;
      renderEditor();
      renderList();
    });
    $("#new", view).addEventListener("click", () => newRule());

    async function load() {
      const d = await api("/api/custom-rules");
      if (!ctx.alive) return;
      rules = d.rules;
      nextId = d.next_id;
      renderList();
    }
    load().then(() => {
      const pre = sessionStorage.getItem("wafc.newrule");
      if (params.get("new") && pre) {
        sessionStorage.removeItem("wafc.newrule");
        newRule(JSON.parse(pre));
      } else if (rules.length) {
        cur = Object.assign({}, rules[0], { original_id: rules[0].id });
        renderEditor();
        renderList();
      } else renderEditor();
    }).catch((e) => toast(e.message, "err"));
  },
};
