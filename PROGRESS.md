# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation. `main` untouched. Spec: docs/specification (unchanged). Last updated 2026-12-17.

## STATE (CI on d1ed153)
- Product rule (owner): NOVA ships NO model weights and registers none. Qwen3.5-2B Q4_K_M is the recommended catalog entry (crates/nova-core/models-catalog.json), not the only supported model.
- Green: ci, windows, release (production + dev-mock E2E incl. first-run setup screen).
- Installer proof: tools/verify_no_weights.py on the installed tree (engine test installer: 5 files, ~29 MB, 1 engine, 0 models).
- Engine X1 b13326: real inference with Qwen3.5-2B through nova-engine and under Intel SDE -snb.
- Test installer: artifact NOVA-test-installer-no-model (engine-build run 50166986932, expires 2026-12-31).
- FAILING: static instruction scan (CRT libs only); gate unchanged, owner decision pending; publishing blocked.
- NOT verified: real i5-2400 / 8 GB; in-app download from Hugging Face; model load/chat via installed UI; live web search; Recycle Bin, notifications, app launch on a real desktop.

## NEXT PRIORITIES
1. Owner: test on the i5-2400; decide the CRT scan gate.
2. Remaining scope: permission/audit viewer, regenerate, benchmark, memory controls (MEM-003/006/007/010), file journal/undo, batch rename, extract UI, interval reminders/quiet hours, report export, Credential Manager, browser integration.
3. Rewrite release notes before any release.

## Working rules in force
Evidence policy: no compiler/STL bypasses, no scanner weakening, no X1 claim before static + dynamic verification; no CI polling loops (push, check once, continue other work); report verified / assumed / unresolved separately.
