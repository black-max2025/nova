# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation. `main` untouched. Spec: docs/specification (unchanged). Last updated 2026-12-17.

## STATE (CI on a5a9227, repo black-max2025/nova)
- Green: ci, windows (workspace tests), release production acceptance (install/launch/uninstall), dev-mock E2E.
- Engine X1 (b13326): real inference (Qwen2.5-0.5B-Instruct q4_k_m) passed through nova-engine on the runner, and under Intel SDE `-snb` via llama-server.
- Test installer (engine-build run 50156440270, artifact NOVA-test-installer, expires 2026-12-31): installs, launches, registers bundled engine + model.
- FAILING: static instruction scan. 133-142 findings per exe, all in libucrt / libvcruntime / libcpmt. Gate unchanged; owner decision pending. Publishing stays blocked.
- NOT verified: real i5-2400 / 8 GB; model load and chat through the installed UI; live web search; Recycle Bin, notifications, app launch on a real desktop.

## NEXT PRIORITIES
1. Owner: run the test installer on the i5-2400; decide the CRT scan gate.
2. Remaining scope: permission/audit viewer UI, in-app model download with checksums, regenerate, benchmark, memory controls (MEM-003/006/007/010), file journal/undo, batch rename, extract UI, interval reminders/quiet hours, report export, Credential Manager, browser integration.
3. Rewrite release notes before any release.

## Working rules in force
Evidence policy: no compiler/STL bypasses, no scanner weakening, no X1 claim before static + dynamic verification; no CI polling loops (push, check once, continue other work); report verified / assumed / unresolved separately.
