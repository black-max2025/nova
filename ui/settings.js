"use strict";
// Permanent Settings page. The controls are generated from the validated schema returned by `settings_all`;
// every change goes through `setting_set`, which refuses unknown keys and invalid values.
const SET_SECTIONS = ["general", "engine", "tools", "memory", "reminders", "internet", "audit", "device"];

async function setVal(key, value) {
  try { await invoke("setting_set", { key, value }); toast(t("set.saved")); return true; }
  catch (e) { toast(errText(e), true); return false; }
}
function row(label, ctl) { const r = el("label", "row"); r.append(ctl, el("span", null, " " + label)); return r; }
function checkbox(item, label, after) {
  const c = el("input"); c.type = "checkbox"; c.checked = !!item.value;
  c.onchange = async () => { if (await setVal(item.key, c.checked)) { if (after) await after(c.checked); } else c.checked = !c.checked; };
  return row(label, c);
}
function select(item, label, opts) {
  const s = el("select");
  for (const [v, txt] of opts) { const o = el("option", null, txt); o.value = v; s.append(o); }
  s.value = item.value;
  s.onchange = async () => { if (await setVal(item.key, s.value)) { if (item.key === "lang") { S.lang = s.value; applyLang(); loadSettings(); } if (item.key === "theme") { S.theme = s.value; applyLang(); } } };
  const r = el("label", "row"); r.append(el("span", null, label + " "), s); return r;
}
function number(item, label, max) {
  const n = el("input"); n.type = "number"; n.min = item.kind.min; n.max = max || item.kind.max; n.value = item.value; n.style.width = "7em";
  n.onchange = async () => { const v = parseInt(n.value, 10); if (!(await setVal(item.key, v))) n.value = item.value; else item.value = v; };
  const r = el("label", "row"); r.append(el("span", null, label + " "), n); return r;
}
function section(id, body) {
  const c = el("div", "card"); c.append(el("h3", null, t("set.s." + id))); body.forEach((b) => c.append(b)); return c;
}

async function loadSettings() {
  const all = await call("settings_all");
  const by = Object.fromEntries(all.items.map((i) => [i.key, i]));
  const box = $("setBody"); box.textContent = "";
  box.append(
    section("general", [
      select(by.lang, t("set.lang"), [["en", "English"], ["ar", "العربية"]]),
      select(by.theme, t("set.theme"), [["dark", t("set.dark")], ["light", t("set.light")]]),
    ]),
    section("engine", [
      number(by["engine.ctx_max"], t("set.ctx")),
      number(by["engine.threads"], t("set.threads"), all.logical_threads),
    ]),
  );
  // tools: master switch + one box per tool
  const off = new Set(by["tools.disabled"].value);
  const toolRows = [checkbox(by["tools.enabled"], t("set.tools_on")), el("p", "muted", t("set.tools_note"))];
  for (const tool of all.tools) {
    const c = el("input"); c.type = "checkbox"; c.checked = !off.has(tool.name);
    c.onchange = async () => {
      c.checked ? off.delete(tool.name) : off.add(tool.name);
      if (!(await setVal("tools.disabled", [...off]))) { c.checked ? off.add(tool.name) : off.delete(tool.name); c.checked = !c.checked; }
    };
    const r = row(tool.name + (tool.mutating ? " — " + t("set.mut") : ""), c); toolRows.push(r);
  }
  box.append(section("tools", toolRows));
  box.append(section("memory", [checkbox(by.memory_enabled, t("set.mem")), el("p", "muted", t("set.mem_note"))]));
  // reminders + notification diagnostics
  const st = el("div", "muted"), nt = el("div", "muted");
  const showSt = (s) => {
    st.textContent = t("set.bg_state", { s: s.task_registered ? t("set.registered") : t("set.notreg") }) + (s.detail ? " — " + s.detail : "");
    nt.textContent = t("set.toasts", { s: s.toasts_enabled == null ? t("set.unknown") : s.toasts_enabled ? t("set.enabled") : t("set.disabled") });
  };
  const test = el("button", "ghost", t("set.test_notify"));
  test.onclick = async () => { const s = await call("notify_test"); showSt(s); toast(s.detail ? t("set.notify_fail", { m: s.detail }) : t("set.notify_ok"), !!s.detail); };
  box.append(section("reminders", [
    checkbox(by["reminders.background"], t("set.bg"), async (on) => showSt(await call("bg_set", { on }))),
    st, nt, test,
  ]));
  call("bg_status").then(showSt);
  box.append(section("internet", [
    checkbox(by["internet.enabled"], t("set.inet")),
    select(by["internet.safe_search"], t("set.safe"), [["strict", t("set.strict")], ["moderate", t("set.moderate")], ["off", t("set.off")]]),
    el("p", "muted", t("set.inet_note")),
  ]));
  // audit
  const au = el("div"), note = el("p", "muted"), rf = el("button", "ghost", t("set.refresh"));
  const loadAudit = async () => {
    const a = await call("audit_tail", { n: 50 }); au.textContent = "";
    const ch = a.chain && a.chain.ok ? t("set.chain_ok", { n: a.chain.entries }) : a.chain ? t("set.chain_bad", { n: a.chain.broken_at }) : t("set.unknown");
    note.textContent = t("set.audit_note", { c: ch });
    if (!a.entries.length) au.append(el("div", "muted", t("set.noaudit")));
    for (const e of a.entries) au.append(el("div", "muted", [(/^\d+$/.test(e.ts) ? new Date(Number(e.ts) * 1000) : new Date(e.ts)).toLocaleString(), e.tool, e.phase, e.result].join(" · ")));
  };
  rf.onclick = loadAudit; box.append(section("audit", [note, rf, au])); loadAudit();
  // device
  const info = await call("app_info");
  box.append(section("device", [el("div", "muted", t("set.dev", { cpu: info.cpu_brand, cores: info.physical_cores, thr: info.logical_threads, ram: fmtBytes(info.ram_total), tier: info.cpu_tier }))]));
}
window.loadSettings = loadSettings;
