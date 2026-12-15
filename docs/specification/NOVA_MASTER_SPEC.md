# NOVA_MASTER_SPEC.md — NOVA Local AI: Product Requirements

Document set version: 1.0 (handoff). Companion files: ARCHITECTURE, SECURITY, PERFORMANCE, FEATURES, ACCEPTANCE_TESTS, DEVELOPMENT_PLAN, DECISIONS_AND_RISKS, HANDOFF_README, REQUIREMENTS_TRACEABILITY.csv.

## 0. Evidence convention (applies to ALL documents)
| Tag | Meaning |
|---|---|
| **[V]** | Verified during authoring against upstream sources (llama.cpp CMake/CI/README snippets). Still re-verify against the pinned version in Phase 2. |
| **[K]** | Engineering knowledge not re-verified in this session. Implementer MUST verify before relying on it. |
| **[A]** | Assumption or hypothesis. Must be validated by test. |
| **[T]** | Target value. Not a measurement. No result has been measured; no hardware test has been performed by the authors. |

No benchmark numbers in this package are measured results. Every number tagged [T] or [A] is a design target or analytical estimate.

## 1. Vision
NOVA is a lightweight, secure, bilingual (Arabic RTL / English LTR), local-first desktop AI assistant and controlled computer-management agent. It runs on very weak PCs and adapts upward. Priorities, in strict order when they conflict: **1 Security, 2 Accuracy/reliability, 3 Low resource use, 4 Fast startup, 5 Fast inference, 6 UX.**

NOVA is an agent, not just a chatbot: the model proposes structured tool calls; Rust code validates, authorizes, executes, verifies and logs them. The model never executes anything itself.

## 2. Reference device (mandatory target)
Windows 10 x64; Intel Core i5-2400 (Sandy Bridge, 4C/4T) [K]; 8 GB RAM; no dedicated GPU; AVX1 yes; AVX2/FMA/F16C/BMI1/BMI2 **no** [K — Sandy Bridge predates Haswell/Ivy Bridge additions; confirm via runtime detection HWO-002]. Newer compatible machines are supported through tiered engine selection.

## 3. Canonical glossary (used identically in all documents)
- **CPU tiers:** `X0` = x86-64 baseline (SSE4.2 or lower, no AVX); `X1` = AVX without AVX2 (reference device); `X2` = AVX2+FMA+F16C+BMI2; `X3` = AVX-512 (F+CD+VL+DQ+BW as required by build).
- **Engine build tiers:** `engine-x0`, `engine-x1`, `engine-x2`, `engine-x3`. Rule: select the highest build tier ≤ detected CPU tier (HWO-008).
- **Profiles:** `AUTOMATIC`, `MAX_SPEED`, `MAX_QUALITY`, `MANUAL`.
- **Chat modes:** `NORMAL`, `THINKING`, `AUTO`.
- **Permission classes (Rust-enforced):** `PERM_FS_READ`, `PERM_FS_WRITE`, `PERM_FS_DELETE`, `PERM_NET`, `PERM_DOWNLOAD`, `PERM_APP_LAUNCH`, `PERM_PROC_TERMINATE`, `PERM_UPLOAD`, plus `PERM_SYS_READ` (system measurements; granted by default) and `PERM_SCHEDULE` (background reminders; opt-in).
- **Security classes (requirement classification):** `S0` none; `S1` local read-only; `S2` local modification of NOVA-owned data; `S3` modification/deletion of user data, or launching/terminating processes; `S4` network egress, untrusted-input parsing, or code/engine acquisition.
- **Priorities:** `P0` = MVP-mandatory (first usable release gate); `P1` = mandatory for v1.0 release; `P2` = optional / future.
- **Module codes:** DSK desktop, ENG engine, MDL models, HWO hardware optimizer, CHT chat, MEM memory, MON monitor, APP application mgmt, FIL files, NET internet research, BRW browser, REM reminders, EXP exports, AGT agent, SEC security, PRF performance. Requirement ID format `MOD-NNN`; its acceptance test ID is `AT-MOD-NNN` (1:1).
- **Phases:** Phase 0–9 (see DEVELOPMENT_PLAN). Test gates G0–G9.

## 4. Scope
All 14 modules (A–N) of the project brief are in scope; mapping:
A→DSK; B→ENG; C→MDL; D→HWO; E→CHT; F→MEM; G→MON; H→APP; I→FIL; J→NET; K→BRW; L→REM; M→EXP; N→AGT. Cross-cutting: SEC, PRF.
The authoritative list of requirements is `NOVA_REQUIREMENTS_TRACEABILITY.csv`. FEATURES holds detailed behavior; if prose conflicts with the CSV, the CSV ID wins and the discrepancy must be reported as a documentation defect.

### Mandatory vs optional
- **P0 (MVP):** app shell, bilingual UI, engine management with AVX1 build, model registration, hardware detection and tier selection, streaming chat, policy engine + audit, system monitor, basic memory.
- **P1 (v1.0):** optimizer benchmark, model downloads, full memory, apps, file manager + ZIP, reminders, exports, internet research, browser, hardening.
- **P2 (optional/future):** MCP integrations (AGT-012), remote OpenAI-compatible backends (ENG-014), on-demand embeddings, model licence display, GPU backends beyond probing.

## 5. Non-goals (explicit)
No arbitrary shell/PowerShell; no cloud account; no telemetry; no permanent-delete in v1 (Recycle Bin only); no browser-tab access; no remote MCP servers; no custom inference engine; no admin elevation; no promise of GPT-class reasoning from small models.

## 6. Principal user workflows (summary; detail in FEATURES)
1. **First run:** language → hardware scan (local only) → engine setup (bundled/pinned or approved download) → model add/download (approval) → optional benchmark → privacy/permission explainer → chat.
2. **Chat:** type → stream → stop/regenerate/copy; optionally thinking mode; memory suggestions appear as pending items.
3. **System question:** "How much RAM is free?" → router → `system.memory` tool → measured values rendered by Rust template; LLM may only phrase around them and is verified (MON-006, AGT-009).
4. **Organize files:** pick root folder (picker) → inventory → plan preview → approve → execute → journal/undo.
5. **Find duplicates:** scan (SHA-256 staged) → groups + potential savings → user selects what to remove → native confirmation → Recycle Bin → re-measure.
6. **Research:** user enables internet (global switch off by default) → each search/fetch needs approval showing exact query/URL → results (untrusted) → summaries with source links → optional note save.
7. **Reminder:** "remind me Friday 9:00" → parsed → confirmation card with absolute date/time/timezone → saved → toast.

## 7. Honest capability statement
Small local models (≈1–4B parameters at 4-bit) hallucinate, follow multi-step instructions poorly and may fail structured output. NOVA compensates by: deterministic routing before LLM routing, grammar-constrained tool JSON, strict validation, measured-fact templating, mandatory approvals, and a degraded "guided forms" mode (AGT-013). NOVA does not promise accuracy parity with large models.

## 8. Success criteria for v1.0
All P0 and P1 acceptance tests pass on (a) the reference i5-2400 device or an Intel SDE Sandy-Bridge emulation plus at least one real X1-class machine, and (b) one modern X2 machine; all security tests pass; no known S3/S4 defects open. Performance targets in PERFORMANCE are met or the shortfall is documented with measured data.
