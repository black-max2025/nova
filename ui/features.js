"use strict";
// Feature pages. Every control calls a real backend command; nothing here decides security (Rust does).
const fmtB = (n) => (n >= 2 ** 30 ? (n / 2 ** 30).toFixed(1) + " GiB" : n >= 2 ** 20 ? (n / 2 ** 20).toFixed(1) + " MiB" : (n / 1024).toFixed(0) + " KiB");
const clear = (n) => n.replaceChildren();
const F = { root: null, files: [], sel: new Set(), table: null, tableList: [] };

// ---- hook into the existing view switcher / language refresh ----
const _show = show;
show = function (view) {
  _show(view);
  if (view === "files") loadRoots();
  if (view === "apps") { loadApps(); loadTop(); }
  if (view === "memory") loadMem();
  if (view === "reminders") loadRem();
  if (view === "settings" && window.loadSettings) loadSettings();
  if (view === "tables") loadTables();
};
const _applyLang = applyLang;
applyLang = function () { _applyLang(); const v = document.querySelector(".view:not([hidden])"); if (v) show(v.id.slice(2)); };

// ---------------- research (chat) ----------------
let pendingRes = null;
$("btnWeb").onclick = async () => {
  const q = $("input").value.trim(); if (!q) return;
  const v = await call("research_request", { query: q });
  pendingRes = { v, q }; $("resSummary").textContent = v.summary; $("resCard").hidden = false;
};
$("resDeny").onclick = async () => {
  if (pendingRes) await invoke("research_run", { id: pendingRes.v.id, nonce: pendingRes.v.nonce, query: pendingRes.q, approve: false }).catch(() => {});
  pendingRes = null; $("resCard").hidden = true;
};
$("resAllow").onclick = async () => {
  if (!pendingRes) return; const { v, q } = pendingRes; pendingRes = null; $("resCard").hidden = true;
  $("btnWeb").disabled = true;
  try {
    const r = await call("research_run", { id: v.id, nonce: v.nonce, query: q, approve: true });
    const box = $("resSources"); clear(box); box.hidden = false;
    if (!r || !r.pages.length) { box.textContent = t("res.none"); return; }
    box.append(el("b", null, t("res.sources") + " "));
    r.pages.forEach((p, i) => { const a = el("a", null, "[" + (i + 1) + "] " + (p.title || p.url)); a.href = "#"; a.onclick = (e) => { e.preventDefault(); invoke("open_link", { url: p.url }).catch((x) => toast(errText(x), true)); }; box.append(a, document.createTextNode("  ")); });
    if (r.injection_flagged) box.append(el("div", "warn", t("res.flag")));
    S.researchId = v.id;
    if (S.loaded) send(); else toast(t("chat.nomodel"), true);
  } finally { $("btnWeb").disabled = false; }
};

// ---------------- files ----------------
async function loadRoots() {
  const roots = await call("fs_roots"); clear($("fRoots")); const sel = $("fRoot"); clear(sel);
  roots.forEach((r) => { $("fRoots").append(el("span", "chip " + (r.writable ? "on" : ""), r.path)); const o = el("option", null, r.path); o.value = r.path; sel.append(o); });
  if (!roots.length) $("fRoots").append(el("span", "muted", t("files.noroot")));
}
$("fRootR").onclick = async () => { await call("fs_root_add", { writable: false }); loadRoots(); };
$("fRootW").onclick = async () => { await call("fs_root_add", { writable: true }); loadRoots(); };
const root = () => { const r = $("fRoot").value; if (!r) toast(t("files.noroot"), true); return r; };
function filter() {
  const exts = $("fExt").value.split(",").map((x) => x.trim().replace(/^\./, "")).filter(Boolean);
  const mb = parseFloat($("fMin").value);
  return { exts, name_contains: $("fName").value.trim() || null, min_size: isFinite(mb) && mb > 0 ? Math.round(mb * 1048576) : null, max_size: null, modified_after: null, modified_before: null };
}
function renderFiles(res) {
  const o = $("fOut2"); clear(o); F.files = res.files; F.sel.clear();
  const tot = res.files.reduce((a, f) => a + f.size, 0);
  o.append(el("div", "muted", t("files.count", { n: res.files.length, size: fmtB(tot) }) + (res.truncated ? " " + t("files.truncated") : "")));
  if (!res.files.length) { o.append(el("div", "muted", t("files.empty"))); return; }
  const card = el("div", "card"); card.style.maxHeight = "380px"; card.style.overflow = "auto";
  res.files.slice(0, 1000).forEach((f) => {
    const row = el("label", "item"); const cb = el("input"); cb.type = "checkbox"; cb.onchange = () => (cb.checked ? F.sel.add(f.path) : F.sel.delete(f.path));
    const n = el("span", null, f.path); n.style.unicodeBidi = "plaintext"; row.append(cb, n, el("span", "muted", fmtB(f.size))); card.append(row);
  });
  o.append(card);
}
$("fScan").onclick = async () => { const r = root(); if (r) renderFiles(await call("fs_scan", { root: r, filter: filter() })); };
$("fDup").onclick = async () => {
  const r = root(); if (!r) return; const g = await call("fs_duplicates", { root: r }); const o = $("fOut2"); clear(o);
  if (!g.length) { o.append(el("div", "muted", t("files.nodups"))); return; }
  o.append(el("div", "big", t("files.dupsum", { g: g.length, w: fmtB(g.reduce((a, x) => a + x.wasted, 0)) })));
  g.forEach((d) => { const c = el("div", "card"); c.append(el("b", null, t("files.dupgroup", { n: d.files.length, size: fmtB(d.size), waste: fmtB(d.wasted) })));
    d.files.forEach((p) => { const row = el("label", "item"); const cb = el("input"); cb.type = "checkbox"; cb.onchange = () => (cb.checked ? F.sel.add(p) : F.sel.delete(p)); row.append(cb, el("span", null, p)); c.append(row); }); o.append(c); });
  F.sel.clear();
};
$("fSpace").onclick = async () => {
  const r = root(); if (!r) return; const s = await call("fs_space_report", { root: r }); const o = $("fOut2"); clear(o);
  o.append(el("div", "big", t("files.count", { n: s.file_count, size: fmtB(s.total_bytes) })), el("div", "muted", t("files.dupsum", { g: s.duplicate_groups, w: fmtB(s.duplicate_wasted_bytes) })));
  const a = el("div", "card"); a.append(el("h3", null, t("files.bytype"))); s.by_ext.slice(0, 12).forEach(([e, b, n]) => a.append(el("div", "item", (e || "—") + "  ·  " + n + "  ·  " + fmtB(b)))); o.append(a);
  const b = el("div", "card"); b.append(el("h3", null, t("files.largest"))); s.largest.forEach((f) => b.append(el("div", "item", f.path + "  ·  " + fmtB(f.size)))); o.append(b);
};
const selected = () => { if (!F.sel.size) { toast(t("files.pick"), true); return null; } return [...F.sel]; };
$("fZip").onclick = async () => {
  const r = root(), files = selected(); if (!r || !files) return;
  const [rep, ver] = await call("fs_zip", { base: r, files, outName: $("fOut").value });
  toast(ver.ok ? t("files.zipok", { n: rep.entries.length, saved: fmtB(Math.max(0, rep.saved_bytes)) }) : t("files.zipbad"), !ver.ok);
};
$("fOrg").onclick = async () => {
  const r = root(); if (!r) return;
  const ops = await call("fs_organize_plan", { root: r, destName: $("fDest").value, by: $("fBy").value });
  if (!ops.length) { toast(t("files.empty")); return; }
  if (!confirm(t("files.orgplan", { n: ops.length }))) return;
  const n = await call("fs_organize_apply", { ops }); toast(t("files.moved", { n }));
};
$("fRec").onclick = async () => {
  const files = selected(); if (!files) return;
  const items = await call("fs_recycle_plan", { paths: files });
  const n = await call("fs_recycle", { items }); toast(t("files.recycled", { n })); $("fOut2").replaceChildren();
};

// ---------------- apps & system ----------------
async function loadTop() {
  const o = await call("sys_overview");
  $("aCpu").textContent = o.cpu_percent.toFixed(0) + "%"; $("aRam").textContent = fmtB(o.ram_used) + " / " + fmtB(o.ram_total); $("aProcs").textContent = o.process_count;
  const top = await call("sys_top", { n: 12, byMemory: $("aSort").value === "mem" }); const box = $("aTop"); clear(box);
  top.forEach((p) => { const row = el("div", "item"); row.append(el("span", null, p.name + (p.started_by_nova ? "  (" + t("apps.mine") + ")" : "")), el("span", "muted", p.cpu_percent.toFixed(0) + "%  ·  " + fmtB(p.memory)));
    if (p.started_by_nova) { const b = el("button", "danger", t("apps.stop")); b.onclick = async () => { await call("proc_stop", { pid: p.pid }); loadTop(); }; row.append(b); } box.append(row); });
}
$("aRefresh").onclick = loadTop; $("aSort").onchange = loadTop;
async function loadApps() {
  const apps = await call("app_list"); const box = $("aList"); clear(box);
  if (!apps.length) box.append(el("div", "muted", t("apps.empty")));
  apps.forEach((a) => { const c = el("div", "card item"); const info = el("div"); info.append(el("b", null, a.name), el("div", "muted", a.path)); const st = el("span", "muted");
    const l = el("button", "primary", t("apps.launch")); l.onclick = async () => { const pid = await call("app_launch", { id: a.id }); st.textContent = t("apps.running", { p: pid }); loadTop(); };
    const r = el("button", "ghost", t("apps.remove")); r.onclick = async () => { await call("app_remove", { id: a.id }); loadApps(); };
    c.append(info, st, l, r); box.append(c); });
}
$("aAdd").onclick = async () => { const n = $("aName").value.trim(); if (!n) { $("aName").focus(); return; } const a = await call("app_register", { name: n }); if (a) { $("aName").value = ""; loadApps(); } };
setInterval(() => { if (!$("v-apps").hidden) loadTop(); }, 3000);

// ---------------- memory ----------------
async function loadMem() {
  const items = await call("memory_list", { query: $("mQ").value.trim() || null }); const box = $("mList"); clear(box);
  $("mOn").checked = (await invoke("setting_get", { key: "memory_enabled" })) !== false;
  if (!items.length) box.append(el("div", "muted", t("mem.empty")));
  items.forEach((m) => { const c = el("div", "card item"); const tx = el("div"); tx.style.unicodeBidi = "plaintext"; tx.append(el("div", null, m.text)); if (m.tags) tx.append(el("div", "muted", m.tags));
    const e = el("button", "ghost", t("mem.edit")); e.onclick = async () => { const nt = prompt(t("mem.edit"), m.text); if (nt && nt.trim()) { await call("memory_update", { id: m.id, text: nt, tags: m.tags }); loadMem(); } };
    const d = el("button", "ghost", t("mem.del")); d.onclick = async () => { if (confirm(t("mem.delq"))) { await call("memory_delete", { id: m.id }); loadMem(); } };
    c.append(tx, e, d); box.append(c); });
}
$("mAdd").onclick = async () => { const x = $("mText").value.trim(); if (!x) return; await call("memory_add", { kind: "note", text: x, tags: $("mTags").value.trim() }); $("mText").value = ""; $("mTags").value = ""; loadMem(); };
$("mQ").oninput = () => loadMem();
$("mOn").onchange = async () => { await invoke("setting_set", { key: "memory_enabled", value: $("mOn").checked }); };

// ---------------- reminders ----------------
async function loadRem() {
  const rs = await call("reminder_list"); const box = $("rList"); clear(box);
  if (!rs.length) box.append(el("div", "muted", t("rem.empty")));
  rs.forEach((r) => { const c = el("div", "card item"); const tx = el("div"); tx.append(el("b", null, r.title), el("div", "muted", new Date(r.due * 1000).toLocaleString(S.lang === "ar" ? "ar-EG" : "en-GB") + (r.recurrence !== "none" ? "  ·  " + r.recurrence : "")));
    const on = el("button", "ghost", r.enabled ? t("rem.on") : t("rem.off")); on.onclick = async () => { await call("reminder_enable", { id: r.id, on: !r.enabled }); loadRem(); };
    const sz = el("button", "ghost", t("rem.snooze")); sz.onclick = async () => { await call("reminder_snooze", { id: r.id, minutes: 10 }); toast(t("rem.snoozed")); loadRem(); };
    const d = el("button", "ghost", t("rem.del")); d.onclick = async () => { await call("reminder_delete", { id: r.id }); loadRem(); };
    c.append(tx, on, sz, d); box.append(c); });
}
$("rAdd").onclick = async () => {
  const title = $("rTitle").value.trim(), when = $("rWhen").value; if (!title || !when) { toast(t("rem.needtitle"), true); return; }
  await call("reminder_add", { title, body: "", due: Math.floor(new Date(when).getTime() / 1000), recurrence: $("rRec").value }); $("rTitle").value = ""; loadRem();
};
window.__TAURI__.event.listen("reminder-fired", (e) => { toast(t("rem.fired", { t: e.payload.title })); if (!$("v-reminders").hidden) loadRem(); });

// ---------------- tables ----------------
async function loadTables(selectId) {
  F.tableList = await call("table_list"); const sel = $("tSel"); clear(sel);
  F.tableList.forEach(([id, name]) => { const o = el("option", null, name); o.value = id; sel.append(o); });
  if (!F.tableList.length) { F.table = null; clear($("tGrid")); $("tGrid").append(el("div", "muted", t("tab.none"))); return; }
  if (selectId) sel.value = selectId; await openTable(parseInt(sel.value, 10));
}
async function openTable(id) { F.table = await call("table_get", { id }); drawGrid(); }
function drawGrid() {
  const g = $("tGrid"); clear(g); const T = F.table; if (!T) return;
  const tb = el("table"); tb.style.borderCollapse = "collapse";
  const hr = el("tr"); T.columns.forEach((c, i) => { const th = el("th"); const inp = el("input"); inp.value = c; inp.oninput = () => (T.columns[i] = inp.value); th.append(inp); hr.append(th); }); tb.append(hr);
  T.rows.forEach((r) => { const tr = el("tr"); T.columns.forEach((_, i) => { const td = el("td"); const inp = el("input"); inp.value = r[i] || ""; inp.oninput = () => (r[i] = inp.value); td.append(inp); tr.append(td); }); tb.append(tr); });
  g.append(tb);
}
$("tSel").onchange = () => openTable(parseInt($("tSel").value, 10));
$("tNew").onclick = async () => { const n = $("tName").value.trim(); if (!n) { $("tName").focus(); return; } const id = await call("table_save", { name: n, columns: ["A", "B"], rows: [["", ""]] }); $("tName").value = ""; loadTables(String(id)); };
$("tAddCol").onclick = () => { if (!F.table) return; F.table.columns.push("C" + (F.table.columns.length + 1)); F.table.rows.forEach((r) => r.push("")); drawGrid(); };
$("tAddRow").onclick = () => { if (!F.table) return; F.table.rows.push(F.table.columns.map(() => "")); drawGrid(); };
async function saveTable() { const T = F.table; if (!T) return null; const rows = T.rows.map((r) => T.columns.map((_, i) => r[i] || ""));
  const id = await call("table_save", { name: T.name, columns: T.columns, rows }); await call("table_delete", { id: T.id }); return id; }
$("tSave").onclick = async () => { const id = await saveTable(); if (id != null) { toast(t("tab.saved")); loadTables(String(id)); } };
async function exp(fmt) { const id = await saveTable(); if (id == null) return; await loadTables(String(id)); const p = await call("table_export", { id, format: fmt }); if (p) toast(t("tab.exported", { p })); }
$("tCsv").onclick = () => exp("csv"); $("tXlsx").onclick = () => exp("xlsx");
$("tDel").onclick = async () => { if (!F.table || !confirm(t("tab.delq"))) return; await call("table_delete", { id: F.table.id }); loadTables(); };
$("mWipe").onclick = async () => { const x = prompt(t("mem.wipeq")); if (x == null) return; try { const n = await invoke("memory_wipe", { typed: x }); toast(t("mem.wiped", { n })); loadMem(); } catch (e) { toast(errText(e), true); } };
