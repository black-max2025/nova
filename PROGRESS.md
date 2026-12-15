# NOVA progress (compact checkpoint; details in docs/DEVLOG.md, docs/TRACKER.csv)
Branch: dev/implementation. Spec: docs/specification (unchanged).

## Done and verified
- nova-types, nova-audit (hash chain), nova-policy (PathGuard, identity, approvals, taint), nova-hw (tiers, budget), nova-db (migrations, chat+FTS, registries), nova-models (bounded GGUF), nova-engine (supervisor + SSE client, mock-server process tests), nova-core (workflow tests).
- Windows CI (windows.yml) green at bbace72 for all crates up to nova-engine. Linux CI green.
- llama.cpp b13326 builds on Windows with X1 flags (/arch:AVX confirmed in configure log).

## Open
- engine-build instruction scan FAILED at 7ee78ae: 474 hits in llama-bench.exe (vpmullq, tzcnt). Not yet attributed; scanner now takes linker maps (this commit). Do NOT call the engine X1-verified.
- Tauri shell + UI not started. Destructive file ops stay disabled (Windows path tests pass, journal/UI not built).
- No real i5-2400 testing. SDE emulation step never reached yet.

## Next
1. Attribute scan hits (ggml vs CRT), fix, get engine-x1 artifact.
2. Tauri shell (thin over nova-core) + UI + Windows build/NSIS in CI.
3. E2E on Windows CI with real engine + tiny GGUF.
