# NOVA Alpha — Desktop UI and System Shell Preview (@VERSION@)

> **Real LLM inference and a verified X1 (AVX1) engine are not included.**

**This is an alpha. It is not production software and the installer is not code-signed** (Windows SmartScreen will warn).

## What works (verified by CI where stated)
- Windows desktop application (Tauri 2), per-user install, no administrator rights needed.
- Arabic (RTL) and English (LTR) interface, dark and light themes, choice saved in a local SQLite database.
- Hardware detection (CPU, cores, RAM, disk, CPU feature flags) with capability-tier classification (X0–X3); live CPU and memory monitor.
- Engine manager: import a local llama.cpp engine folder (recorded as *unverified*), compatibility badge against this CPU.
- Model manager: import local GGUF files (bounded, validated parsing), memory-fit estimate, load/unload, remove from list (never deletes the file).
- Chat with streaming, stop, saved conversation history, Normal / Thinking / Automatic modes.
- Automated release gate on a Windows runner: Rust workspace tests; silent install → first launch → database created → AR/EN and dark/light switching → persistence after restart → engine/model native dialogs open and cancel → mock engine + synthetic file → chat reply from the MOCK with banner visible → uninstall removes the app and keeps user data. Results are in `smoke-results.json`.

## What does NOT work yet / honest limitations
- **No verified AVX1 (X1) llama.cpp engine is included.** The X1 build is still failing its static instruction scan, so real inference on an Intel Core i5-2400-class CPU is **not** claimed.
- The package includes a **development MOCK backend** (`mock-llama-server`). If you add it from Engines, replies are scripted test output, **not a real AI**; a red banner is shown while it is in use.
- Not tested on real i5-2400 hardware. Not tested with real GGUF models end-to-end.
- Not implemented yet: file management, web research, reminders, long-term memory, exports, permissions/audit viewer UI, model/engine downloads, and the remaining requirements in the tracker (docs/TRACKER.csv).
- UI flows are not covered by automated UI tests in this release; core logic is tested at the crate level.

Verify downloads with `SHA256SUMS.txt`; see `build-manifest.json` for commit, run and toolchain.
