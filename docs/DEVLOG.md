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
