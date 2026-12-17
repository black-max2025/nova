# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation. `main` untouched. Spec: docs/specification (unchanged). Last updated 2026-12-17.

## BLOCKER (outside the code)
GitHub Actions currently refuses to start ANY job: "recent account payments have failed or your spending limit needs to be increased" (check-run annotation on commits 3cb299f and later). Until billing is fixed there is no Windows CI, no engine build/scan, no installer, no release. Everything below marked "local" was run on Linux only.

## VERIFIED
- Windows CI (before the billing block, up to 9b8041d / 9007251): Rust workspace tests of the then-existing crates, Tauri compile, NSIS installer build, silent install, uninstall keeping user data. Details in older DEVLOG entries.
- Local (Linux), 2026-12-17: `cargo test --workspace --locked` all green; clippy clean for nova-web and nova-core; src-tauri type-checks (`cargo check`).
  - nova-web: 15 unit tests (DNS rebinding re-resolution, redirect to non-approved address blocked, connected peer is the approved address, IPv4/IPv6/IPv4-mapped IPv6, streaming size cap with endless body, Content-Length precheck, untrusted-block escaping, DDG parser).
  - nova-core feature layer: approval gate (high risk only resolvable by native dialog, plan-hash binding, replay refusal, query-bound research approval), files (roots, scan, duplicates, space report, ZIP+verify, organize), app launch (hash pinned), memory (CRUD, FTS, secret detector, typed-DELETE wipe), reminders, tables + CSV/XLSX export.
- Static UI checks (local): JS syntax, every data-i18n key exists in en+ar, every element id used exists, all 52 invoked commands are registered.

## NOT VERIFIED (assumed / untested)
- Windows behaviour of the new crates and shell code (Recycle Bin, explorer.exe link opening, toast notifications, native dialogs, app launch of .exe), UI end-to-end in a real WebView2 window, installer/E2E acceptance after these changes.
- LIVE web search/fetch: the sandbox has no direct internet; `cargo test -p nova-web -- --ignored live` must be run on a machine with internet. Parser tests do NOT prove the provider works.
- No real inference has ever been run. No X1/AVX1 engine is verified. No i5-2400 measurement.

## ENGINE (X1) STATE
- Applied (pushed, unverified until CI works): `WUFFS_CONFIG__AVOID_CPU_ARCH` defined for the X1 build (documented upstream switch in the pinned wuffs-v0.4.c; no source patch). Decision D-ENG-WUFFS in docs/DECISIONS.md. Effect must be confirmed by rescanning the binaries (487 Wuffs findings must disappear).
- NOT decided yet: dynamic vs static MSVC runtime (libvcruntime/libucrt/libcpmt findings). Needs: actual runtime dependency inspection, redistribution licence/deployment check, no copying of arbitrary DLLs.
- Scanner coverage is unchanged and must stay: all engine .exe, all bundled .dll, all other executable dependencies. No narrowing.
- Baseline X0 (no AVX) engine, SDE dynamic test, real tiny-GGUF inference test: not done.

## NEXT PRIORITIES
1. When billing is restored: run ci + windows on HEAD, then engine-build (Wuffs flag) and read the rescan; then release dev-mock E2E / production acceptance.
2. Remaining scope: permission/audit viewer UI, engine/model download with verified checksums, regenerate, benchmark, per-chat memory disable + memory pending queue (MEM-003/006/007/010), file journal/undo, batch rename, extract UI, interval reminders in UI/quiet hours, research notes/report export, Credential Manager.
3. Release notes template still has alpha wording; rewrite for Beta before any release.

## Working rules in force
Evidence policy: no compiler/STL bypasses, no scanner weakening, no X1 claim before static + dynamic verification; no CI polling loops (push, check once, continue other work); report verified / assumed / unresolved separately.
