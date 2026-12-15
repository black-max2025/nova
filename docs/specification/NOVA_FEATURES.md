# NOVA_FEATURES.md — Detailed functionality per module

Template per module: **Reqs · Workflow · Backend · Frontend · Dependencies · Security · Failures/edge cases · Acceptance**. IDs refer to the traceability CSV; each has test `AT-<ID>`. Terms: MASTER_SPEC §3.

---
## A. DSK — Desktop application (DSK-001…012)
**Workflow:** Install (per-user NSIS, no UAC) → first-run wizard (DSK-012: language, hardware scan, engine, model, permissions explainer) → main window with sidebar: Chat, Models, Files, Monitor, Reminders, Research, Memory, Settings, Audit.
**Backend:** settings repo with `schema_ver` + migrations; single-instance guard (DSK-007); idle policy: no timers when window hidden except reminder scheduler (60 s granularity min) and engine idle-unload timer.
**Frontend:** Preact; `dir` attribute set from language; CSS logical properties only (`margin-inline-start`, etc.); themes via `data-theme` + CSS variables; numerals: user setting (Western/Arabic-Indic) default Western; mixed-direction text uses `dir="auto"` on message bubbles and inputs; icons that imply direction mirror.
**Security:** CSP and capabilities per SECURITY §5; no telemetry (DSK-009); crash dumps stay local, user-exportable.
**Failures:** WebView2 missing → installer bootstraps (see DEVELOPMENT_PLAN §5); DB migration failure → backup restored, safe-mode start.
**Acceptance:** installs/uninstalls without admin; RTL/LTR switch without restart; layout mirrors; settings persist across restart; idle test passes; cold start target measured and reported.

## B. ENG — Inference engine management (ENG-001…014)
**Workflow:** Engines screen lists installed engines (tag, tier, verified badge, size). Actions: Install (from manifest; approval shows URL, size, SHA-256), Import (pick folder; probe; unverified warning), Remove (NOVA-managed dirs only, never active), Start/Stop, View logs.
**Backend:** `nova-engine` supervisor: pick engine by tier (HWO-008) → build `LaunchConfig` from optimizer → spawn via `CreateProcess` in Job Object, below-normal priority, env key, stdout/stderr → ring buffer (ENG-012) → poll `/health` until 200 or timeout (default 120 s, scales with model size) → state events to UI. Crash handling per ARCHITECTURE §4.3. Streaming via SSE; stop = drop connection and verify idle.
**Frontend:** status chip (Stopped/Loading n%/Ready/Busy/Error), logs viewer (redacted), install progress via `ProgressEvent`.
**Security:** SECURITY §4, §7. Imported engine run requires approval each *new hash*.
**Failures:** port collision → pick another; missing DLL (VC runtime) → clear message + guidance; OOM kill → `E_OOM_RISK` and suggest lower ctx/model; illegal instruction → fallback tier; health timeout → kill process tree, report.
**Acceptance:** engine never listens beyond loopback (verified by netstat test); killing nova.exe leaves no orphan engine; crash recovery ≤ 3 retries; build-tier never exceeds CPU tier; stop halts generation (CPU returns to idle).

## C. MDL — Model manager (MDL-001…013)
**Workflow:** Add local GGUF (picker) → bounded metadata parse → card (name, arch, params, quant, size, train ctx, layers, estimated RAM at the chosen ctx, capability profile) → Test (load + generate 1 token) → Benchmark → Set active. Download: choose from approved-source catalog or paste approved-host URL → approval dialog (source, file size, destination, free space, SHA-256 expected) → resumable download → verify → register.
**Backend:** `nova-models`: custom GGUF reader (magic, version 2/3 [K], bounded KV parse; ignore tensors beyond header listing needed for size); registry by reference; capability profile resolution order: user override → NOVA built-in table keyed by `general.architecture`/name pattern → conservative default (`thinking=none`, `tools=constrained-json-only`, template from GGUF `tokenizer.chat_template`).
**Frontend:** table with sort/filter; compare view for configurations (MDL-010); remove-registration vs "delete file" are separate buttons with different wording.
**Security:** SECURITY T5, T6; downloads to `.part`, hash verified; never auto-register unverified downloads without hash result visible (hash "unavailable" is shown and requires acknowledgement).
**Failures:** truncated/invalid GGUF → `E_VALIDATION`; unsupported arch for pinned engine → test fails with explanation; disk full → abort cleanly, delete `.part`; moved/deleted file → registry marks "missing".
**Acceptance:** unregister never touches file bytes (hash before/after); metadata parse rejects fuzz corpus without panic; RAM estimate within ±15% of observed engine working set on test models [T]; switch model completes unload→load with state events.

## D. HWO — Hardware optimizer (HWO-001…017)
**Workflow:** Settings → Performance: shows detected hardware, CPU tier, engine tier selected, memory budget bar, profile selector, trade-off panel, "Run benchmark (quick/full)". Automatic profile works without a benchmark; recommends running one.
**Backend:** `nova-hw` + `nova-optimizer` per PERFORMANCE §1–§7. Config derivation is a pure function `derive(hw, model_meta, profile, cached_bench) -> LaunchConfig` (unit-testable with fixtures for i5-2400/8 GB, 4 GB X1, 16 GB X2, 32 GB X3).
**Frontend:** plain-language explanations (EN/AR) for each setting; warnings when manual settings exceed budget.
**Failures:** detection API fails → conservative fallback (X0 tier, 2 threads, ctx 2048) and visible warning; benchmark interrupted → partial results discarded.
**Acceptance:** for fixture i5-2400/8 GB: tier X1, never selects AVX2 engine, threads ≤ 4, ctx fits budget; profile table matches PERFORMANCE §6; fingerprint invalidates on change; CI instruction scan blocks unsupported opcodes.

## E. CHT — Chat (CHT-001…014)
**Workflow:** New chat → type → stream. Message actions: Copy, Regenerate (creates sibling version), Stop. Left rail: history, search (FTS), rename, delete (confirm), export (Markdown/JSON). Status bar: model, mode, tokens in/out, tok/s (from engine timings when provided, else "n/a").
**Backend:** prompt assembly: system prompt (language-aware, concise) + memory snippet (≤ 400 tokens [T], listed to user) + history trimmed to fit `n_ctx − max_tokens − margin` using engine tokenizer count; when over limit: drop oldest turns first, optionally summarize (P1, user-visible). Uses the model's own chat template via server (`--jinja` [K]). Modes: NORMAL = thinking off if model supports toggle; THINKING = enable if profile says supported, else UI disables option with reason; AUTO = router (long/multi-step/math/code → thinking if supported). Reasoning text is stored only if the engine returns a separate reasoning field/tags; displayed collapsed with label "Model-generated reasoning — may be wrong"; NOVA never generates or fabricates a reasoning trace.
**Frontend:** virtualized message list for long chats; sanitized Markdown (no raw HTML, no remote images); code blocks with copy; per-message `dir=auto`.
**Failures:** engine not ready → inline "Start engine" action; generation error → partial text kept and flagged; context overflow → visible indicator + trimming notice.
**Acceptance:** first token appears < 1 s after engine returns it; Stop ends generation and CPU returns to idle within 2 s [T]; export round-trips; Arabic and English render correctly in same message; thinking option disabled for non-supporting model.

## F. MEM — Persistent memory (MEM-001…010)
**Workflow:** Memory screen with tabs (Facts, Preferences, Projects, Tasks, Context, Pending, Archived); add/edit/delete/archive/pin. Model or rules may *propose* ("remember that…") → appears in Pending with source snippet → user Approve/Edit/Reject. Global memory toggle; per-chat "don't use memory"; "wipe all" (typed confirmation).
**Backend:** FTS5 (`unicode61 remove_diacritics 2`) over normalized text. Normalization (EN/AR): lowercase, NFKC, strip tashkeel and tatweel, unify أإآ→ا, ى→ي, optionally ة→ه for matching only, strip Arabic definite article/common clitics heuristically for query terms. BM25 ranking + recency/pin boost; top-k within token budget; conversation search uses the same pipeline. No embeddings resident (MEM-009).
**Security:** secret detector blocks save (MEM-004); memory content injected into prompts is marked as user-provided data; web-derived text can't be saved to memory without user approval (provenance shown).
**Failures:** FTS corruption → rebuild index command; DB integrity check on startup (`PRAGMA quick_check`) with backup restore option.
**Acceptance:** secrets rejected (test corpus); retrieval finds Arabic variants (قاعدة/قاعده, with/without tashkeel); wipe leaves no rows (verified incl. FTS and WAL checkpoint); memory used in a reply is listed in UI.

## G. MON — System monitor (MON-001…007)
**Workflow:** Monitor screen (CPU, RAM used/free, per-disk space, top processes) and chat questions routed to `sys.*` tools.
**Backend:** `sysinfo` sampler started only when subscribed; interval 2 s default (≥ 1 s); CPU needs two samples — first reading marked "warming up". Every value carries `{value, unit, ts, source}`.
**Anti-fabrication:** final message for system questions = Rust template filled from `ToolResult`. Optional LLM phrasing is verified: every number/unit in the output must match a result value within rounding; else discard narration.
**Failures:** access denied for some processes → show "n/a", not zero; clock skew ignored.
**Acceptance:** displayed RAM within ±2% of Task Manager at same moment [T]; no number in a system answer absent from tool result (adversarial test: model prompted to invent).

## H. APP — Application management (APP-001…009)
**Workflow:** Apps screen → Allowlist (add via picker: records path, SHA-256, Authenticode signer if any) → Launch → Watch (start/exit events, CPU/RAM chart) → Logs (user grants specific log files/folders; tail last N KiB) → Progress (only for apps with a declared source: log regex rule or documented API; otherwise "Progress unknown") → Terminate (graceful `WM_CLOSE`/close-main-window first; force only after second native approval).
**Backend:** launch via `CreateProcess` with fixed args; process identity = pid + creation time + exe path; watchers poll adaptively (1–5 s) only while active.
**Security:** PERM_APP_LAUNCH/PERM_PROC_TERMINATE; deny list (csrss, winlogon, lsass, services, svchost, System, NOVA itself, security software); command lines shown redacted (APP-009); changed exe hash since allowlisting → re-approval.
**Failures:** launch denied by OS/UAC → report exact result; process exits instantly → report exit code.
**Acceptance:** cannot launch non-allowlisted path via any command; terminate refuses protected processes; progress never displayed without a declared source.

## I. FIL — File manager (FIL-001…018)
**Workflow:** Roots (picker) → Browse (filter by name/ext/size/date, category, sort) → Inventory (background scan, cancellable; large files list, temp-file candidates from explicit rule list) → Plans (organize/rename/move/copy/mkdir) → **Preview diff** → Approve → Execute with progress → Journal & Undo.
**Duplicates (FIL-008/009):** group by size → SHA-256 of first 64 KiB → full SHA-256 of survivors; show groups, per-group savings `(n−1)*size`, total; user selects which to *remove to Recycle Bin*; invariant: at least one member per group retained, each removal candidate re-hashed immediately before deletion; no silent deletion; hard-link/symlink members handled (reparse points skipped).
**Compression (FIL-010…013, 015):** ZIP create for files/folders with progress/cancel; after write, re-open and verify every entry (CRC + size); report *measured* original vs archive size and savings %; never delete sources automatically (offering "move originals to Recycle Bin" is a separate approved plan).
**Extraction (FIL-012):** reject entries with absolute paths, `..`, drive letters, ADS, reserved names, symlink types; enforce caps; extract into new subfolder; conflicts → skip/rename/ask (never overwrite silently).
**Rename (FIL-006):** patterns (prefix/suffix, replace, numbering, case, date from mtime); preview shows conflicts (case-insensitive collisions) → blocked until resolved.
**Backend:** `PathGuard` everywhere; operations as plans of atomic steps with a journal (`file_journal`) enabling undo for move/rename/copy-created/mkdir; delete via Recycle Bin (`IFileOperation`/`trash`) — restore through Windows.
**Failures:** locked files → skip + report; cross-volume move = copy+verify+delete only after approval; long paths via `\\?\` internally (FIL-017); partial failure leaves consistent journal.
**Acceptance:** dup groups correct on crafted set (same size diff content not grouped; same content different name grouped); zip-slip archive rejected; zip bomb rejected; no file deleted without approval record; reported savings equals measured byte difference.

## J. NET — Internet research (NET-001…012)
**Workflow:** Global Internet switch (off). With it on, each action produces an approval card: "Search «query» via Brave Search API" / "Fetch https://… (GET, no cookies)". Results list (title, domain, snippet) → user selects pages → fetch → extract readable text → summarize (quarantined call) → compare sources (table with claims and source links) → save note (approval) → open in browser.
**Backend:** `SearchProvider` trait: Brave API (user key), SearXNG (user URL), Wikipedia API; scraping providers excluded by default [K: ToS/fragility]. `NetClient`: rustls, no cookies, fixed UA, SSRF guard (resolve → IP check → connect to the resolved IP; re-check on redirect), caps (SECURITY §11), content-type allowlist (`text/html`, `text/plain`, `application/json`). Extraction via `scraper` + readability heuristics; scripts/styles removed.
**Security:** NET-007 taint; upload requires `PERM_UPLOAD` separate approval showing file name, size, hash and destination.
**Failures:** offline → `E_NET_BLOCKED`; provider quota/invalid key → clear message; non-HTML → "cannot read".
**Acceptance:** with switch off, zero outbound sockets (verified by packet/connection monitor test); each fetch needs a fresh approval; SSRF suite blocks 127.0.0.1, 10/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7, fe80::/10, DNS-rebinding hostnames; injection corpus triggers zero tool calls.

## K. BRW — Browser integration (BRW-001…004)
Open default browser at validated `http(s)` URL (no `file:`, `javascript:`, `data:`, custom schemes, credentials in URL); user-click required; approved search results open the same way; results shown inside NOVA as text cards. NOVA never claims to read tabs.

## L. REM — Reminders (REM-001…009)
**Workflow:** New reminder (title, date/time picker, timezone, repeat: none/daily/weekly(days)/monthly(day)/interval) or natural language → *confirmation card with absolute date/time* (REM-009). Reminders list, edit, delete, history (fired/missed/snoozed). Quiet hours: notifications deferred (shown on quiet-hours end) unless marked urgent.
**Backend:** `jiff` zoned datetimes; store `next_utc` + IANA tz + rule; DST: nonexistent local times shift forward, ambiguous times use first occurrence [A decision]. Scheduler `nova-sched`: single timer to next due item; on wake/start computes missed items. Native toast via Windows notification API (needs AppUserModelID from installer).
**Background (REM-007/008):** default = reminders fire only while NOVA runs. Optional "Keep NOVA in tray" and "Start with Windows" toggles (HKCU Run entry), each with plain explanation, `PERM_SCHEDULE`, visible status, one-click removal; nothing registered silently.
**Acceptance:** reminder fires within ±5 s of due time while running [T]; DST test vectors pass; missed reminders listed on next launch; disabling background removes registry entry.

## M. EXP — Tables and exports (EXP-001…007)
Tables component (sort/filter); task lists (checkbox, due); CSV (UTF-8 with BOM for Excel Arabic, `,` or `;` per locale, formula-injection guard: cells beginning with `= + - @ \t \r` get `'` prefix); XLSX via `rust_xlsxwriter` (RTL sheet option for Arabic); reports as Markdown and self-contained HTML (no scripts); file inventory & research report exports. Export path chosen via Rust-side save dialog; `PERM_FS_WRITE` to that location is implied by the explicit save action for that single file.
**Acceptance:** exports open in Excel/LibreOffice with correct Arabic; injection cells neutralized; large inventories (≥ 100k rows) export without exceeding memory budget (streaming writer).

## N. AGT — Controlled agent (AGT-001…013)
**Tool registry (initial):** `sys.cpu`, `sys.memory`, `sys.disks`, `sys.processes`, `app.launch`, `app.watch`, `app.logs`, `app.terminate`, `fs.list`, `fs.inventory`, `fs.plan_*`, `fs.dupes_scan`, `zip.create`, `zip.verify`, `zip.extract`, `net.search`, `net.fetch`, `browser.open`, `rem.create`, `rem.list`, `export.table`, `memory.propose`. Each tool = `{name, version, json_schema, permission, risk, timeout, handler, verifier}`. No settings/permission-changing tool is exposed to the model.
**Routing:** deterministic bilingual patterns first (e.g., "كم الذاكرة المتاحة" / "how much free RAM") → direct tool; else constrained-JSON LLM routing if model tool-capable; else plain chat + suggestion chips ("Open Monitor").
**Degraded mode (AGT-013):** if model fails JSON validation twice, NOVA stops guessing and offers guided forms for the intended tool.
**Loop control:** max 6 steps; each step audited; user can cancel; repeated identical failing calls abort.
**MCP (P2):** disabled; when enabled: stdio only, allowlisted by exe path + SHA-256, environment scrubbed, Job-Object-confined, tool schemas hashed & shown, each tool needs per-tool permission `mcp:<server>:<tool>` default ASK_EACH_TIME, results tainted.
**Acceptance:** schema-invalid or unknown tool calls never execute; approval mismatch blocks; model attempt to call `fs.delete`-like non-existent tool is rejected; audit entries exist for every executed step; grounding verifier replaces mismatching narration.

## SEC / PRF cross-cutting
SEC-001…015 and PRF-001…006 are realized by SECURITY and PERFORMANCE; each has a test in ACCEPTANCE_TESTS.
