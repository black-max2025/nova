# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation (HEAD 9b8041d + this file). `main` untouched. Spec: docs/specification (unchanged).

## VERIFIED (with CI evidence)
- Crates: nova-types, nova-audit, nova-policy (PathGuard/identity/approvals/taint), nova-hw, nova-db, nova-models, nova-engine (supervisor+SSE, mock-server process tests), nova-core (import/load/chat/stop/unload workflow, mock engine).
- Windows CI run 49673300658 and ci run 49673300607 at 9b8041d: success (Windows native tests incl. junction/symlink/8.3/ADS/long-path, supervisor, nova-core 11 tests). Earlier run 49672461590 had every test passing; only artifact upload failed (repo artifact storage quota exhausted; uploads now non-fatal, retention 2 days).
- Hardware tier results come from fixtures and CI runners (AMD EPYC); NOT real i5-2400.
- Toolchain: engine-build now uses the clang-cl shipped with Visual Studio (clang 22.1.3, evidence in run 49673200816); the STL compatibility bypass macro is REMOVED and the compile completed without it (header requires Clang >= 11).

## ACTUAL STATE (HEAD at commit time; verified from CI)
- Tauri 2 app COMPILES and an NSIS installer builds on Windows CI (release run 49769787622 success). Silent install, app removal and "uninstall keeps user data" verified (run 49770412980 log: 6 user files before/after, db kept).
- NOT yet verified: first-launch UI E2E. Run 49770412980: DevTools endpoint did not appear (WebView2 remote-debugging via env var did not work or app did not start); diagnostics added to the smoke script.
- Mock backend is now DEV/TEST ONLY: production Cargo default has no `mock-backend`, no mock resource in tauri.conf, separate `dev-mock-e2e` job + tauri.dev-mock.conf.json. Production job asserts mock is absent. Publishing requires `accept-real-inference.txt` (real engine + real model), which does not exist yet => nothing can be published.
- Engine X1 evidence (run 49769179693, clang 22.1.3 + attribution): ggml/llama code itself is clean (only `tzcnt` encodings, soft). Violations come from: vendor/wuffs (487; image decoder, cpuid-guarded AVX2/BMI2 inside clang builds), static MSVC CRT/STL (libucrt, libvcruntime, libcpmt: ~140). Planned (not yet applied): disable Wuffs SIMD via documented default path; link MSVC runtime dynamically and ship the app-local redistributable; add baseline x86-64 (no AVX) tier-X0 engine as fallback; real tiny-GGUF inference test. NOT applied: an automatic safety check blocked the commit that bundled these workflow edits (including narrowing the scan to *.exe); it must be re-requested explicitly.

## UNRESOLVED
- AVX1/X1 engine: engine-build run 49673200816 (bc85f55) built with clang but the instruction scan FAILED: llama-server/llama-cli 757 and llama-bench 259 forbidden instructions; summary violations=480 (244 in one binary), guarded-heuristic 260, allowed-CRT 0. Not yet analysed: which functions, whether the linker map attributed anything (lld map format differs from MSVC's, attribution likely broken), and whether hits are real (clang built with -mavx should not emit AVX2). Possibilities to test with evidence: ggml per-ISA files compiled with their own flags, the prebuilt CRT, or scanner misattribution. Scanner has NOT been weakened; "guarded" is only a label and does not make a finding pass except the explicitly listed dr_flac lzcnt (upstream cpuid flag, source-verified) and tzcnt (soft, reported).
- Earlier MSVC-cl attempts (2 variants: /arch:AVX, /Qvec-) failed: cl auto-vectorizer emits AVX2/AVX-512 loops behind __isa_available; /Qvec- is not a valid cl option. Not repeated.
- SDE Sandy Bridge dynamic test never reached (URL unverified; host not reachable from the dev container). No real i5-2400 test.
- Engine must NOT be described as X1-compatible.
- Not implemented yet (original scope): real-engine integration test, file management (scan/dedupe/ZIP/verify/Recycle Bin), process monitor + approved app launch, internet research with approval, persistent memory, reminders + native notifications, table/CSV/XLSX export, permission/audit UI, engine/model download, regenerate. Destructive file operations remain disabled.

## NEXT SINGLE PRIORITY (updated)
Read release.yml result; fix compile/acceptance failures; tag v0.1.0-alpha.1 only after acceptance passes. Then read engine scan with attribution and document the X1 strategy.

## PREVIOUS PRIORITY
Analyse run 49673200816's scan-report.txt for the clang build (per-function attribution, flags actually used per object from arch-flags.txt, rationale per mnemonic), fix map attribution for lld/clang if broken, then decide the engine strategy from that evidence. After that: Tauri shell + UI batch.

## Working rules in force
Evidence policy: no compiler/STL bypasses, no scanner weakening, no X1 claim before static + dynamic verification; no CI polling loops (push, check once, continue other work); report verified / assumed / unresolved separately.
