"use strict";
const { invoke, Channel } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const S = { lang: "en", theme: "dark", info: null, loaded: null, conv: null, busy: false };

const t = (k, v) => {
  let s = (I18N[S.lang] && I18N[S.lang][k]) || I18N.en[k] || k;
  if (v) for (const [a, b] of Object.entries(v)) s = s.replace("{" + a + "}", b);
  return s;
};
const fmtBytes = (n) => (n >= 2 ** 30 ? (n / 2 ** 30).toFixed(1) + " GiB" : (n / 2 ** 20).toFixed(0) + " MiB");
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

function toast(msg, bad) {
  const x = $("toast"); x.textContent = msg; x.className = "toast " + (bad ? "bad" : "ok"); x.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (x.hidden = true), 4500);
}
function errText(e) {
  const code = e && e.code ? e.code : "E_INTERNAL";
  const kk = e && e.message_key ? "errk." + e.message_key : "";
  if (kk && (I18N[S.lang][kk] || I18N.en[kk])) return I18N[S.lang][kk] || I18N.en[kk];
  const k = "err." + code;
  return I18N[S.lang][k] || I18N.en[k] || t("err.generic", { code }) + (e && e.message_key ? " [" + e.message_key + "]" : "");
}
async function call(cmd, args) {
  try { return await invoke(cmd, args || {}); } catch (e) { toast(errText(e), true); throw e; }
}

function applyLang() {
  document.documentElement.lang = S.lang;
  document.documentElement.dir = S.lang === "ar" ? "rtl" : "ltr";
  document.documentElement.dataset.theme = S.theme;
  document.querySelectorAll("[data-i18n]").forEach((n) => (n.textContent = t(n.dataset.i18n)));
  document.querySelectorAll("[data-i18n-ph]").forEach((n) => (n.placeholder = t(n.dataset.i18nPh)));
  document.querySelectorAll("[data-i18n-title]").forEach((n) => (n.title = t(n.dataset.i18nTitle)));
  $("btnLang").textContent = S.lang === "ar" ? "EN" : "عربي";
  renderDash(); refreshAll();
}

// ---------- views ----------
function show(view) {
  document.querySelectorAll(".view").forEach((v) => (v.hidden = v.id !== "v-" + view));
  document.querySelectorAll(".nav").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  if (view === "chat") loadConvs();
  if (view === "models") loadModels();
  if (view === "models" || view === "setup") loadCatalog();
  if (view === "engines") loadEngines();
}
document.querySelectorAll(".nav").forEach((b) => (b.onclick = () => show(b.dataset.view)));

function renderDash() {
  const i = S.info; if (!i) return;
  $("hwCpu").textContent = i.cpu_brand || "—";
  $("hwCores").textContent = t("dash.cores", { p: i.physical_cores, l: i.logical_threads });
  $("hwRam").textContent = fmtBytes(i.ram_total);
  $("hwTier").textContent = i.cpu_tier.toUpperCase();
  $("hwTierNote").textContent = t("dash.tier." + i.cpu_tier);
  $("hwOs").textContent = i.os; $("hwDisk").textContent = t("dash.disk", { v: fmtBytes(i.free_disk) });
  $("hwGpu").textContent = i.gpus.length ? t("dash.gpu", { v: i.gpus.join(", ") }) : t("dash.nogpu");
  const f = $("hwFeat"); f.replaceChildren();
  for (const [k, v] of Object.entries(i.features)) if (typeof v === "boolean") f.append(el("span", "chip" + (v ? " on" : ""), k));
  $("ver").textContent = "v" + i.version + "-" + i.channel;
  $("impMock").hidden = !i.mock_backend_available;
}
async function pollMonitor() {
  try {
    const m = await invoke("monitor");
    $("mCpu").style.width = Math.min(100, m.cpu_percent) + "%"; $("mCpuT").textContent = m.cpu_percent.toFixed(0) + "%";
    const p = (m.ram_used / m.ram_total) * 100;
    $("mRam").style.width = p + "%"; $("mRamT").textContent = fmtBytes(m.ram_used) + " / " + fmtBytes(m.ram_total);
  } catch (_) {}
}
async function refreshStatus() {
  const st = await invoke("engine_status").catch(() => null); if (!st) return;
  S.loaded = st.loaded;
  const d = $("engState"); d.replaceChildren();
  if (st.crashed) d.append(el("div", "bad", t("state.crashed", { v: st.crashed })));
  else if (st.loaded) d.append(el("div", "ok", t("state.loaded", { id: st.loaded.model_id, ctx: st.loaded.ctx, th: st.loaded.threads, tag: st.loaded.engine_tag, tier: st.loaded.engine_tier })));
  else d.append(el("div", "muted", t("state.none")));
  const mock = !!(st.loaded && st.loaded.engine_tag.startsWith("MOCK"));
  $("mockbanner").hidden = !mock;
  $("noModel").hidden = !!st.loaded;
  $("send").disabled = !st.loaded || S.busy;
}
function refreshAll() { refreshStatus(); }

// ---------- engines ----------
const TIER_ORDER = { x0: 0, x1: 1, x2: 2, x3: 3 };
async function loadEngines() {
  const list = await call("engine_list"); const box = $("engineList"); box.replaceChildren();
  if (!list.length) box.append(el("div", "muted", t("engines.empty")));
  for (const e of list) {
    const c = el("div", "card item"); const l = el("div");
    l.append(el("b", null, e.tag + " · " + e.tier.toUpperCase()), el("div", "muted", e.verified ? t("engines.verified") : t("engines.unverified")));
    const ok = TIER_ORDER[e.tier] <= TIER_ORDER[S.info.cpu_tier];
    c.append(l, el("span", "badge " + (ok ? "ok" : "bad"), ok ? t("engines.compat") : t("engines.incompat")));
    box.append(c);
  }
}
$("impEngine").onclick = async () => {
  const r = await call("engine_import", { tag: $("engTag").value.trim(), tier: $("engTier").value });
  if (r) { toast(t("ok.imported")); loadEngines(); }
};
$("impMock").onclick = async () => { await call("engine_import_mock"); toast(t("ok.imported")); loadEngines(); };

// ---------- models ----------
async function loadModels() {
  const list = await call("model_list"); const box = $("modelList"); box.replaceChildren();
  if (!list.length) box.append(el("div", "muted", t("models.empty")));
  for (const m of list) {
    const loaded = S.loaded && S.loaded.model_id === m.id;
    const c = el("div", "card item"); const l = el("div");
    const name = m.path.split(/[\\/]/).pop();
    l.append(el("b", null, name), el("div", "muted", [m.arch, m.quant, m.params ? (m.params / 1e9).toFixed(2) + "B" : null, fmtBytes(m.size), m.ctx_train ? "ctx " + m.ctx_train : null].filter(Boolean).join(" · ")));
    const fitCls = m.fit === "Comfortable" ? "ok" : (m.fit === "Tight" || m.fit === "Risky") ? "warn" : "bad";
    const acts = el("div", "row");
    if (m.fit) acts.append(el("span", "badge " + fitCls, t("fit." + m.fit)));
    const b1 = el("button", "primary", loaded ? t("models.unload") : t("models.load"));
    b1.onclick = async () => {
      b1.disabled = true;
      try {
        const rep = $("loadReport"); rep.hidden = true;
        if (loaded) await call("model_unload"); else {
          try { const li = await invoke("model_load", { id: m.id, profile: $("profile").value }); toast(t("ok.loaded")); if (li.plan) { rep.textContent = t("load.report") + ": " + li.load_ms + " ms\n" + JSON.stringify(li.plan); rep.hidden = false; } }
          catch (e) { toast(errText(e), true); rep.textContent = t("load.report") + "\n" + (e.details || e.message_key || ""); rep.hidden = false; throw e; }
        }
      } catch (_) {}
      await refreshStatus(); loadModels();
    };
    const b2 = el("button", "ghost", t("models.remove"));
    b2.onclick = async () => { await call("model_unregister", { id: m.id }); loadModels(); };
    l.append(el("div", "muted", [
      m.need_bytes ? t("models.need", { v: fmtBytes(m.need_bytes) }) : t("models.needUnknown"),
      m.engine_ready ? t("models.engineOk") : t("models.engineMissing"),
      m.thinking ? t("models.thinking") : null, m.tools ? t("models.tools") : null,
      m.measured_tps ? t("models.measured", { v: m.measured_tps.toFixed(1) }) : t("models.unmeasured"),
    ].filter(Boolean).join(" · ")));
    acts.append(b1, b2); c.append(l, acts); box.append(c);
  }
}
// ---------- model download and first-run setup ----------
async function loadCatalog() {
  const items = await call("model_catalog");
  document.querySelectorAll(".catalog").forEach((box) => {
    if (S.downloading) return;
    box.replaceChildren();
    for (const m of items) {
      const row = el("div", "item"); const l = el("div");
      l.append(el("b", null, m.name + (m.recommended ? " · " + t("setup.recommended") : "")),
        el("div", "muted", (m.size / 1e9).toFixed(2) + " GB · " + m.page), el("div", "muted", t("models.unmeasured")));
      const bar = el("div", "muted");
      const get = el("button", "primary", t("setup.get"));
      const stop = el("button", "danger", t("chat.stop")); stop.hidden = true;
      stop.onclick = () => call("model_download_cancel");
      get.onclick = async () => {
        S.downloading = true; get.hidden = true; stop.hidden = false;
        const ch = new Channel();
        ch.onmessage = ([done, total]) => { bar.textContent = Math.floor((done / total) * 100) + "% · " + fmtBytes(done) + " / " + fmtBytes(total); };
        let ok = false;
        try { await call("model_download", { id: m.id, onProgress: ch }); ok = true; } catch (_) {}
        S.downloading = false; get.hidden = false; stop.hidden = true;
        if (ok) { toast(t("ok.imported")); show("models"); }
      };
      l.append(bar); row.append(l, get, stop); box.append(row);
    }
  });
}
async function firstRun() {
  const list = await call("model_list");
  if (!list.length) show("setup");
}
$("setupSkip").onclick = () => show("dash");
$("setupImport").onclick = async () => { if (await call("model_import")) { toast(t("ok.imported")); show("models"); } };
$("impModel").onclick = async () => { const r = await call("model_import"); if (r) { toast(t("ok.imported")); loadModels(); } };

// ---------- chat ----------
async function loadConvs() {
  const list = await call("conv_list"); const ul = $("convList"); ul.replaceChildren();
  for (const c of list) {
    const li = el("li", c.id === S.conv ? "sel" : ""); li.append(el("span", null, c.title || t("chat.untitled")));
    const x = el("button", null, "✕"); x.onclick = async (ev) => { ev.stopPropagation(); if (confirm(t("chat.del"))) { await call("conv_delete", { id: c.id }); if (S.conv === c.id) { S.conv = null; $("msgs").replaceChildren(); } loadConvs(); } };
    li.append(x); li.onclick = () => openConv(c.id); ul.append(li);
  }
  if (S.conv == null && list.length) openConv(list[0].id);
}
function bubble(role) { const b = el("div", "msg " + role); $("msgs").append(b); return b; }
function fill(b, m) {
  b.replaceChildren();
  if (m.reasoning) { const d = el("details"); d.append(el("summary", null, t("chat.thinking")), el("div", null, m.reasoning)); b.append(d); }
  b.append(el("span", null, m.content));
  const meta = [];
  if (m.partial) meta.push(t("chat.partial"));
  if (m.tps) meta.push(m.tps.toFixed(1) + " tok/s");
  if (m.tokens_out) meta.push(m.tokens_out + " tok");
  if (meta.length) b.append(el("small", null, meta.join(" · ")));
}
// Background job progress (polls; the job itself runs in the app and survives restarts).
function trackJob(box, opId) {
  const line = el("div", "muted"), undo = el("button", "ghost", t("job.undo")); undo.hidden = true;
  undo.onclick = async () => { undo.disabled = true; try { const u = await invoke("job_undo", { opId }); toast(t("job.undone", { n: u.restored })); } catch (e) { toast(errText(e), true); } undo.disabled = false; };
  box.append(line, undo);
  const tick = async () => {
    try {
      const s = await invoke("job_status", { opId });
      const c = s.counts;
      line.textContent = t("job.progress", { done: c.done, total: s.total, skipped: c.skipped, state: s.state }) + (s.skipped_sample.length ? " — " + s.skipped_sample.slice(0, 3).map((x) => x.reason).join(", ") : "");
      if (s.state === "running") setTimeout(tick, 1000); else undo.hidden = c.done === 0;
    } catch (e) { line.textContent = errText(e); }
  };
  tick();
}
function toolCard(card) {
  const b = el("div", "msg tool " + (card.ok ? "ok" : "bad"));
  const head = el("b", null, "🛠 " + card.name + (card.ok ? "" : " ✕"));
  const body = el("pre", null, JSON.stringify(card.result, null, 1).slice(0, 1800));
  b.append(head, body);
  if (card.approval) {
    const btn = el("button", "primary", t("tool.approve"));
    btn.onclick = async () => {
      btn.disabled = true;
      try { const r = await invoke("tool_approval_apply", { id: card.approval.id, nonce: card.approval.nonce }); btn.remove();
        if (r.op_id) trackJob(b, r.op_id); else b.append(el("div", null, t("tool.done") + " " + JSON.stringify(r))); }
      catch (e) { toast(errText(e), true); btn.disabled = false; }
    };
    b.append(el("div", null, card.approval.summary), btn);
  }
  return b;
}
async function openConv(id) {
  S.conv = id; const msgs = await call("msg_list", { convId: id }); const box = $("msgs"); box.replaceChildren();
  for (const m of msgs) {
    if (m.role === "tool") { try { const c = JSON.parse(m.content); c.approval = null; box.append(toolCard(c)); } catch (_) {} continue; }
    if (m.role === "assistant" && !m.content && !m.reasoning) continue;
    fill(bubble(m.role), m);
  }
  box.scrollTop = box.scrollHeight;
}
$("newConv").onclick = async () => { S.conv = await call("conv_create", { title: t("chat.untitled") }); $("msgs").replaceChildren(); loadConvs(); };
async function send() {
  const text = $("input").value.trim(); if (!text || S.busy || !S.loaded) return;
  if (S.conv == null) S.conv = await call("conv_create", { title: text.slice(0, 40) });
  S.busy = true; $("send").hidden = true; $("stop").hidden = false; $("input").value = "";
  const ub = bubble("user"); ub.textContent = text;
  let ab = bubble("assistant"); let live = { content: "", reasoning: "" };
  const ch = new Channel();
  ch.onmessage = (ev) => {
    if (ev.kind === "tool") {
      if (!live.content && !live.reasoning) ab.remove();
      $("msgs").append(toolCard({ name: ev.name, ok: ev.ok, result: ev.result, approval: ev.approval }));
      ab = bubble("assistant"); live = { content: "", reasoning: "" }; $("msgs").scrollTop = $("msgs").scrollHeight; return;
    }
    if (ev.kind === "token") live.content += ev.text; else if (ev.kind === "reasoning") live.reasoning += ev.text;
    else if (ev.kind === "finished") { live.partial = ev.partial; live.tps = ev.tps; live.tokens_out = ev.tokens_out; }
    else if (ev.kind === "failed") toast(errText({ code: ev.code, message_key: ev.message_key }), true);
    fill(ab, live); $("msgs").scrollTop = $("msgs").scrollHeight;
  };
  try { const rid = S.researchId || null; S.researchId = null; await invoke("chat_send", { convId: S.conv, text, mode: $("mode").value, researchId: rid, onEvent: ch }); }
  catch (e) { toast(errText(e), true); }
  S.busy = false; $("send").hidden = false; $("stop").hidden = true; refreshStatus(); loadConvs();
}
$("send").onclick = send;
$("stop").onclick = () => invoke("chat_stop");
$("input").addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } });

// ---------- settings ----------
$("btnLang").onclick = async () => { S.lang = S.lang === "ar" ? "en" : "ar"; await invoke("setting_set", { key: "lang", value: S.lang }); applyLang(); };
$("btnTheme").onclick = async () => { S.theme = S.theme === "dark" ? "light" : "dark"; await invoke("setting_set", { key: "theme", value: S.theme }); applyLang(); };

(async function init() {
  S.info = await invoke("app_info");
  const sl = await invoke("setting_get", { key: "lang" });
  S.lang = sl || ((navigator.language || "en").startsWith("ar") ? "ar" : "en");
  S.theme = (await invoke("setting_get", { key: "theme" })) || "dark";
  await invoke("setting_set", { key: "tz_offset_min", value: -new Date().getTimezoneOffset() }).catch(() => {});
  applyLang(); firstRun(); pollMonitor(); setInterval(pollMonitor, 2000); setInterval(refreshStatus, 4000);
})();
