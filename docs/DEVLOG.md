# NOVA development log

## 2026-12-15 — Phase 0 start, Phase 1 foundations

**Work completed**
- Spec package committed unchanged to `docs/specification/` (on `main`); work continues on `dev/implementation`.
- Cargo workspace, `rust-toolchain.toml`, `deny.toml` (telemetry crates banned, DSK-009), CI workflow (fmt, clippy `-D warnings`, tests on Windows and Linux).
- `nova-types`: stable error codes, permission/risk/taint enums.
- `nova-audit`: SQLite hash-chained audit log, `verify_chain`, JSONL export (SEC-005).
- `nova-policy`: `PathGuard` (lexical + reparse-point + root containment + deny list), canonical action hashing, approval store (nonce, expiry, replay, native-dialog requirement for high risk), grants with taint downgrade, `Capability` minting.

**Tests executed** (Linux container, `cargo test --workspace`): 37 passed, 0 failed (audit 8, policy 29). `cargo clippy -D warnings` clean.
These are NOT Windows results. The Windows CI job has not run yet.

**Not yet done / known gaps in what exists**
- PathGuard: handle-based re-verification via `GetFinalPathNameByHandle`, Windows reparse attribute path, UNC roots and Unicode-normalization vectors are not tested on Windows. SEC-007 stays *partial*.
- No native dialog implementation yet (approval store only enforces that high-risk approvals declare a native source).
- Third-party GitHub actions are not yet pinned by SHA.
- Cannot be done in this container: Windows build, NSIS installer, Tauri build (no WebView/Windows toolchain, no access to static.rust-lang.org for extra targets), Intel SDE, real i5-2400 measurements (blockers B1, B2).

**Next:** nova-db (migrations, settings), Tauri skeleton + capability lint, nova-hw tier classification, engine-build pipeline.

## 2026-12-16 — Windows CI evidence, engine X1 investigation
- Windows CI (run 49672461590, 5ed6d44): audit 8, hw 13, policy 36, db 8, models 6, engine 8 supervisor, core 11 tests passed on Windows Server; ci (Linux+Windows) green. Artifact upload failed only because the repo artifact storage quota is exhausted (uploads now non-fatal, retention 2 days).
- Engine X1 build is NOT verified. Findings so far: MSVC cl emits runtime-dispatched (`cmp __isa_available,5/6`) AVX2/AVX-512 auto-vectorized loops (vpmullq, vpsravd) even with /arch:AVX; `/Qvec-` is not a valid cl option; dr_flac lzcnt is guarded by upstream cpuid flag (source-verified); scanner fixed to exact BMI mnemonics (andnps false positive). Moving to the clang bundled with Visual Studio (matches the STL; the earlier standalone clang 20 failed STL1000, bypass macro removed).
- Not claimed: real i5-2400 compatibility.

## 2026-12-17
- Billing blocker: GitHub refuses to start jobs (payments failed / spending limit). No Windows CI for 3cb299f and later.
- nova-web: SSRF/rebinding/redirect/peer-IP/streaming tests added; resolver policy injectable only under cfg(test).
- Engine: WUFFS_CONFIG__AVOID_CPU_ARCH added to X1 flags (upstream switch). Dynamic CRT is a separate undecided item; scanner untouched.
- nova-core feature layer + Tauri commands + UI pages (Files, Apps & system, Memory, Reminders, Tables, web research in chat); secret detector and wipe for memory.
