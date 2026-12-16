# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation (HEAD 9b8041d + this file). `main` untouched. Spec: docs/specification (unchanged).

## VERIFIED (with CI evidence)
- Crates: nova-types, nova-audit, nova-policy (PathGuard/identity/approvals/taint), nova-hw, nova-db, nova-models, nova-engine (supervisor+SSE, mock-server process tests), nova-core (import/load/chat/stop/unload workflow, mock engine).
- Windows CI run 49673300658 and ci run 49673300607 at 9b8041d: success (Windows native tests incl. junction/symlink/8.3/ADS/long-path, supervisor, nova-core 11 tests). Earlier run 49672461590 had every test passing; only artifact upload failed (repo artifact storage quota exhausted; uploads now non-fatal, retention 2 days).
- Hardware tier results come from fixtures and CI runners (AMD EPYC); NOT real i5-2400.
- Toolchain: engine-build now uses the clang-cl shipped with Visual Studio (clang 22.1.3, evidence in run 49673200816); the STL compatibility bypass macro is REMOVED and the compile completed without it (header requires Clang >= 11).

## IN FLIGHT (not yet verified)
- Tauri 2 shell (src-tauri, thin over nova-core), UI in ui/ (AR/EN, themes, dashboard+monitor, engines, models, chat), bundled dev MOCK backend (red banner). Written without a local Windows build: first compile happens in release.yml on CI; may need fixes.
- release.yml: tests -> NSIS + portable zip -> silent install/launch/db/uninstall acceptance -> checksums/manifest/notes -> pre-release only on tag v*-alpha.N and only if acceptance passed. First tag NOT yet created.
- engine-build for 294bb5d (scanner with attribution + guard evidence) running; scan result not yet read.

## UNRESOLVED
- AVX1/X1 engine: engine-build run 49673200816 (bc85f55) built with clang but the instruction scan FAILED: llama-server/llama-cli 757 and llama-bench 259 forbidden instructions; summary violations=480 (244 in one binary), guarded-heuristic 260, allowed-CRT 0. Not yet analysed: which functions, whether the linker map attributed anything (lld map format differs from MSVC's, attribution likely broken), and whether hits are real (clang built with -mavx should not emit AVX2). Possibilities to test with evidence: ggml per-ISA files compiled with their own flags, the prebuilt CRT, or scanner misattribution. Scanner has NOT been weakened; "guarded" is only a label and does not make a finding pass except the explicitly listed dr_flac lzcnt (upstream cpuid flag, source-verified) and tzcnt (soft, reported).
- Earlier MSVC-cl attempts (2 variants: /arch:AVX, /Qvec-) failed: cl auto-vectorizer emits AVX2/AVX-512 loops behind __isa_available; /Qvec- is not a valid cl option. Not repeated.
- SDE Sandy Bridge dynamic test never reached (URL unverified; host not reachable from the dev container). No real i5-2400 test.
- Engine must NOT be described as X1-compatible.
- Tauri shell + UI not started (nova-core API is ready: engine_import, model_import/list/load/unload, chat_send with UiChatEvent, chat_stop, conv_* in nova-db). Destructive file operations remain disabled.

## NEXT SINGLE PRIORITY (updated)
Read release.yml result; fix compile/acceptance failures; tag v0.1.0-alpha.1 only after acceptance passes. Then read engine scan with attribution and document the X1 strategy.

## PREVIOUS PRIORITY
Analyse run 49673200816's scan-report.txt for the clang build (per-function attribution, flags actually used per object from arch-flags.txt, rationale per mnemonic), fix map attribution for lld/clang if broken, then decide the engine strategy from that evidence. After that: Tauri shell + UI batch.

## Working rules in force
Evidence policy: no compiler/STL bypasses, no scanner weakening, no X1 claim before static + dynamic verification; no CI polling loops (push, check once, continue other work); report verified / assumed / unresolved separately.
