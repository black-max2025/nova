# NOVA_DEVELOPMENT_PLAN.md

Terms: MASTER_SPEC §3. Phases 0–9, gates G0–G9. A phase may not start feature work that depends on an unmet gate. Security-relevant foundations (policy, audit, path guard) are built **before** any tool that uses them.

## 1. Technical dependencies
Rust stable (pin in `rust-toolchain.toml`), MSVC Build Tools 2022, Node LTS + pnpm, CMake ≥ 3.14 [V ggml minimum], Ninja, WebView2 runtime [K], Tauri CLI 2.x, WiX/NSIS via Tauri bundler, Intel SDE (CI instruction emulation) [K], `cargo-deny`, `cargo-audit`, `cargo-fuzz` (nightly), Playwright, CycloneDX generators, signing certificate (blocker B6).
Crate set (initial, pinned by lockfile): tauri 2, serde, serde_json, tokio, reqwest(rustls, stream), rusqlite(bundled, fts5), sysinfo, windows, sha2, zip, csv, rust_xlsxwriter, jiff, scraper, ed25519-dalek, keyring, tracing, thiserror, ts-rs, jsonschema, url, unicode-normalization, trash or IFileOperation wrapper.

## 2. Phases and gates
| Phase | Content | Exit gate |
|---|---|---|
| 0 Foundations | Repo, workspace, CI (build, clippy, fmt, deny/audit, TS lint), Tauri skeleton, capability lint, i18n shell AR/EN, theme | G0: CI green; capability lint active; empty app launches |
| 1 Core platform | nova-types errors, nova-db + migrations, nova-audit chain, nova-policy (PathGuard, grants, approvals, native dialog), IPC contracts via ts-rs, settings, single instance | G1: policy/audit/path-guard unit + SEC-S3/S4/S9/S13 pass; fuzz targets scaffolded |
| 2 Hardware & engine | nova-hw, tier classification, engine-build pipeline (engine-x1/x2 + instruction scan + SDE smoke), manifest signing, supervisor, Job Object, streaming client, mock engine | G2: HW-1..3, SEC-S1/S2/S6, ENG tests; **blocker B1 resolved**; first measured numbers recorded |
| 3 Models, optimizer, chat | GGUF parser + fuzz, model registry/download, capability profiles, optimizer + benchmark, chat UI/storage/streaming/stop/export, modes | G3: E2E-01/02/11, PF-1..5, chat tests; measured reference-device report |
| 4 Memory, agent core, monitor | nova-memory, normalizer, retrieval; nova-agent pipeline, router, validators, grounding; nova-tools::sys | G4: E2E-03/10/12; SEC-S8 (partial)/S10/S11 |
| 5 Apps & files | App allowlist/launch/watch/logs/terminate; fs roots, browse, inventory, plans/journal/undo, dupes, ZIP | G5: E2E-04..07; SEC-S4/S5; PF-7 |
| 6 Reminders & exports | nova-sched, notifications, quiet hours, background opt-in; CSV/XLSX/reports | G6: E2E-09/13; DST vectors; registry opt-in tests |
| 7 Internet & browser | NetClient, SSRF guard, providers, extraction, quarantine summarization, taint, browser open, notes | G7: E2E-08; SEC-S7/S8/S15 full |
| 8 Hardening & optional MCP | Fuzz runs, dependency audit, perf regression gate, a11y pass, optional MCP behind flag (P2), docs | G8: all SEC-S*, BL-*, HW matrix H1–H3 |
| 9 Packaging & release | NSIS per-user installer, WebView2 strategy, signing, updater, release notes, SBOM | G9: install/uninstall tests on clean Win10 VM and H1; E2E-14; signature verify; PF-9 baseline |

## 3. Internal implementation sequence (within phases)
Types/errors → DB → audit → policy → IPC command skeleton → UI shell → hardware → engine → models → optimizer → chat → memory → agent core → tools (sys → app → fs → zip → remind → export → net → browser) → hardening. Each tool lands with: schema, policy mapping, verifier, audit, tests (unit+integration+security), FEATURES acceptance, UI.

## 4. Build strategy
- Workspace `cargo build --release` with `lto="thin"`, `codegen-units=1`, `opt-level="s"`/`3` (decide by size/perf measurement), `panic="abort"` only for the engine-free helper binaries; the main binary keeps unwinding for tool isolation [A decision].
- Target `x86_64-pc-windows-msvc`; **Rust code must not be compiled with `target-cpu=native`**; baseline x86-64 (with runtime dispatch if any SIMD crate is added) so nova.exe itself runs on X0/X1 (HWO-016 applies to nova.exe too: instruction scan).
- Engine pipeline (`engine-build/`): GitHub Actions on `windows-latest`; checkout pinned llama.cpp tag; configure per tier flags (PERFORMANCE §2); build `llama-server` and (optional) `llama-bench`; run instruction scan; run SDE smoke; package zip + SHA-256; sign manifest with offline Ed25519 key (key custody ADR-008); publish to NOVA release.
- Frontend `pnpm build` → static assets embedded by Tauri; no CDN assets, bundled fonts only.
- Reproducibility: lockfiles committed; CI caches keyed by lockfile hash; third-party actions pinned by SHA.

## 5. Packaging
NSIS installer, `installMode: currentUser` [K], language selection AR/EN, WebView2 handling: `embedBootstrapper` or offline installer for machines without runtime [K choose after testing clean Win10 VM], no engine/model bundled by default (installer size small); optional "offline bundle" with engine-x1 + manifest for air-gapped install. Uninstaller removes program files and optionally user data; removes startup registration if present. AppUserModelID set for toast support. Code signing per SEC-015.

## 6. Release strategy
Channels: `dev` (CI artifacts), `beta` (signed, opt-in), `stable`. SemVer. Release checklist: all gates, SBOM, licence notices (llama.cpp MIT [K verify], dependencies), known-issues list, manifest signed, performance report with fingerprints (measured only). Updates: app updater (signed, user-approved), engine updates via manifest (user-approved), rollback supported (ENG-009).

## 7. Test gates policy
PR gate: fmt, clippy `-D warnings`, unit, integration (mock engine), security suite, capability lint, TS tests. Nightly: fuzz, real-engine integration on SDE, perf micro. Release gate: hardware matrix, E2E, perf regression, a11y, install tests.

## 8. Requirement-to-phase map (generated)
Every requirement is assigned to exactly one phase (where it first becomes testable); later phases may extend it. Phase names: see §2.

**Phase 0** (6): DSK-001(P0), DSK-002(P0), DSK-003(P0), DSK-008(P0), SEC-003(P0), SEC-010(P1)

**Phase 1** (8): DSK-004(P0), DSK-007(P1), SEC-001(P0), SEC-002(P0), SEC-005(P0), SEC-007(P0), SEC-008(P0), SEC-011(P0)

**Phase 2** (28): ENG-001(P0), ENG-002(P0), ENG-003(P0), ENG-004(P0), ENG-005(P0), ENG-006(P1), ENG-007(P0), ENG-008(P0), ENG-009(P1), ENG-010(P0), ENG-011(P0), ENG-012(P1), ENG-013(P0), ENG-014(P2), HWO-001(P0), HWO-002(P0), HWO-003(P0), HWO-004(P1), HWO-005(P0), HWO-006(P1), HWO-007(P0), HWO-008(P0), HWO-009(P0), HWO-010(P0), HWO-011(P0), HWO-016(P0), SEC-004(P0), SEC-006(P0)

**Phase 3** (43): DSK-005(P0), DSK-006(P0), DSK-009(P0), DSK-010(P1), DSK-011(P1), DSK-012(P0), MDL-001(P0), MDL-002(P0), MDL-003(P0), MDL-004(P0), MDL-005(P1), MDL-006(P0), MDL-007(P0), MDL-008(P0), MDL-009(P0), MDL-010(P1), MDL-011(P0), MDL-012(P1), MDL-013(P2), HWO-012(P0), HWO-013(P1), HWO-014(P1), HWO-015(P1), HWO-017(P0), CHT-001(P0), CHT-002(P0), CHT-003(P1), CHT-004(P0), CHT-005(P1), CHT-006(P0), CHT-007(P1), CHT-008(P0), CHT-009(P0), CHT-010(P0), CHT-011(P0), CHT-012(P0), CHT-013(P1), CHT-014(P1), PRF-001(P0), PRF-002(P1), PRF-003(P1), PRF-004(P0), PRF-005(P1)

**Phase 4** (30): MEM-001(P0), MEM-002(P1), MEM-003(P1), MEM-004(P0), MEM-005(P1), MEM-006(P1), MEM-007(P1), MEM-008(P1), MEM-009(P0), MEM-010(P1), MON-001(P0), MON-002(P0), MON-003(P0), MON-004(P0), MON-005(P1), MON-006(P0), MON-007(P1), AGT-001(P0), AGT-002(P0), AGT-003(P0), AGT-004(P1), AGT-005(P0), AGT-006(P0), AGT-007(P0), AGT-008(P0), AGT-009(P0), AGT-010(P0), AGT-011(P0), AGT-012(P2), AGT-013(P1)

**Phase 5** (27): APP-001(P1), APP-002(P1), APP-003(P1), APP-004(P1), APP-005(P1), APP-006(P1), APP-007(P1), APP-008(P1), APP-009(P1), FIL-001(P0), FIL-002(P0), FIL-003(P1), FIL-004(P1), FIL-005(P1), FIL-006(P1), FIL-007(P1), FIL-008(P1), FIL-009(P1), FIL-010(P1), FIL-011(P1), FIL-012(P1), FIL-013(P1), FIL-014(P0), FIL-015(P1), FIL-016(P1), FIL-017(P1), FIL-018(P1)

**Phase 6** (16): REM-001(P1), REM-002(P1), REM-003(P1), REM-004(P1), REM-005(P1), REM-006(P1), REM-007(P1), REM-008(P1), REM-009(P1), EXP-001(P1), EXP-002(P1), EXP-003(P1), EXP-004(P1), EXP-005(P1), EXP-006(P1), EXP-007(P1)

**Phase 7** (18): NET-001(P1), NET-002(P1), NET-003(P1), NET-004(P1), NET-005(P1), NET-006(P1), NET-007(P1), NET-008(P1), NET-009(P1), NET-010(P1), NET-011(P1), NET-012(P1), BRW-001(P1), BRW-002(P1), BRW-003(P1), BRW-004(P1), SEC-009(P1), SEC-014(P1)

**Phase 8** (2): SEC-013(P1), PRF-006(P1)

**Phase 9** (2): SEC-012(P1), SEC-015(P1)

Total mapped: 180.
