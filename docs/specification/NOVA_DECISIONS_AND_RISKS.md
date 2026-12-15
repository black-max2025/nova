# NOVA_DECISIONS_AND_RISKS.md

Terms: MASTER_SPEC §3. Evidence tags: MASTER_SPEC §0.

## 1. Architecture Decision Records
Format: Context → Decision → Alternatives → Consequences. Status: Accepted unless noted. Changing an ADR requires updating every referencing document (see HANDOFF_README §6).

**ADR-001 Tauri 2 + Rust + Preact/TypeScript.** Context: low RAM, small binary, Rust security. Decision: Tauri 2 shell, Preact UI, no heavy UI kit. Alternatives: Electron (RAM), egui/Slint (RTL/Arabic shaping and a11y risk [A]), WinUI (not Rust-first). Consequences: depends on WebView2 on Windows 10 (R3); Arabic text shaping handled by the web engine (good).

**ADR-002 llama.cpp `llama-server` as a child process over loopback REST (not in-process FFI).** Context: crash isolation, ISA-tier selection per process, swap engines without rebuilding NOVA, memory unload by killing process. Alternatives: `llama-cpp-2`/FFI bindings (a crash or illegal instruction kills NOVA; single ISA build baked in). Consequences: auth key + port management, IPC latency negligible, extra process memory overhead small.

**ADR-003 NOVA-built tiered engines + signed manifest.** Context: AVX1 compatibility (B1) and supply-chain trust. Decision: CI builds `engine-x1..x3` with explicit ISA flags (`GGML_NATIVE=OFF`), scans instructions, signs manifest (Ed25519). Official upstream assets allowed for X2+ only after verification. Alternatives: rely on upstream binaries (unverified for X1); `GGML_BACKEND_DL`+`CPU_ALL_VARIANTS` single package [V used upstream in Docker; Windows applicability unverified — evaluate in Phase 2 as an optimization to reduce packages]. Consequences: NOVA owns a build pipeline and must track upstream releases.

**ADR-004 SQLite (rusqlite, FTS5), no resident embeddings.** Context: 8 GB device. BM25 over normalized text is cheap and deterministic. Alternatives: vector DB/embedding model (RAM + CPU). Consequences: weaker semantic recall; P2 on-demand embeddings.

**ADR-005 Rust policy engine with action-hash-bound approvals; native dialogs for high-risk actions.** Context: webview is not a security boundary. Consequences: some friction; UX mitigated by plan previews and batch approvals of one plan hash.

**ADR-006 Deterministic-first intent routing, constrained JSON for tool calls, grounding verifier, guided-forms fallback.** Context: small models are unreliable. Consequences: more engineering in routing tables (EN/AR); fewer hallucinated actions.

**ADR-007 Recycle Bin only; no permanent delete in v1.** Consequence: disk space isn't freed until bin emptied; UI says so.

**ADR-008 Signing key custody.** Ed25519 manifest key kept offline (hardware token or offline machine); CI produces unsigned manifest; release engineer signs manually. App embeds the public key and supports a second backup key for rotation. Authenticode cert (B6) is separate.

**ADR-009 Search providers.** Default: user-supplied Brave Search API key or user SearXNG instance, plus Wikipedia API; HTML scraping of consumer search sites excluded by default [K: ToS/fragility]. Consequence: first-run research needs a one-time configuration.

**ADR-010 Scheduler is in-process; background persistence is opt-in.** Consequence: reminders don't fire when NOVA isn't running unless the user enables tray/login startup.

**ADR-011 Engine process policy.** Below-normal priority, threads = physical cores by default, idle unload 10 min [T]. Consequence: UI stays responsive at some throughput cost; benchmark may choose `phys−1`.

**ADR-012 No telemetry, ever (v1).** Diagnostics only by explicit export.

**ADR-013 Quarantined summarization + taint tracking** for web content (SECURITY §8).

**ADR-014 MCP deferred to P2**, stdio-only, pinned, off by default.

**ADR-015 Frontend never performs privileged I/O.** Even pickers and save dialogs are opened from Rust.

## 2. Risk register
| ID | Risk | Likelihood / Impact | Mitigation | Owner phase |
|---|---|---|---|---|
| R1 (B1) | Official `win-cpu-x64` asset may not run on AVX1-only CPUs; naming has changed over time [V evidence of older `avx`/`avx2`/`avx512`/`noavx` assets and newer `win-cpu-x64`] | High / Critical | Own tiered builds + instruction scan + SDE + real H1 test; do not rely on upstream until verified | 2 |
| R2 (B2) | No authored or measured data on real i5-2400; all performance numbers are targets | Certain / High | Phase 2–3 measurement on H1; replace [T]/[A] values; release gate requires report | 2–3 |
| R3 | WebView2 availability and RAM overhead on Windows 10 [K]; renderer may consume a large share of 8 GB | Med / High | Measure; keep UI minimal; destroy/hide webview when minimized (evaluate); report overhead in budget (`nova_overhead` may need raising) | 3 |
| R4 | Windows 10 out of mainstream support [K: Oct 2025]; reference OS unpatched | High / Med | Document; recommend ESU/upgrade; do not rely on newest Win APIs (min API level check) | 9 |
| R5 | Small models fail at tool JSON, Arabic quality, long context | High / High | ADR-006; model capability profiles; benchmark-based recommendations; never auto-run risky tools | 3–4 |
| R6 (B6) | No code-signing certificate → SmartScreen warnings, tamper trust | High / Med | Procure OV/EV cert or Azure Trusted Signing [K]; document unsigned beta behavior | 9 |
| R7 (B7) | Tauri 2 capability/permission identifiers and CSP origins differ from [K] text | Med / Med | Verify against pinned Tauri docs in Phase 0; CI capability lint | 0 |
| R8 (B8) | llama-server flags/endpoints drift between tags (`--no-webui`, `--jinja`, reasoning flags, `/slots`, timings fields, `LLAMA_API_KEY`) | Med / Med | Pin tag; `--help` snapshot test; adapter contract tests; capability probing via `/props` | 2 |
| R9 | Thinking/tool-call template differences per model family | High / Med | Capability profile table + per-family tests; treat unknown as non-thinking | 3 |
| R10 | Hugging Face/CDN host or redirect changes break allowlist | Med / Low | Allowlist managed in signed config; clear error and manual import path | 3 |
| R11 | Model licences restrict redistribution/use | Med / Med | Do not bundle models; display licence (MDL-013); legal review before curating a catalog | 3 |
| R12 | Toast notifications need AppUserModelID; fail in dev runs | Med / Low | Installer sets; dev fallback documented | 6 |
| R13 | Arabic FTS recall limits (no true stemmer) | Med / Low | Normalizer + prefix matching; P2 on-demand embeddings | 4 |
| R14 | DDR3 bandwidth bounds token speed [A] | High / Med | Set honest expectations; offer smaller models; Max Speed profile | 3 |
| R15 | Path/TOCTOU edge cases on Windows | Med / High | PathGuard handle verification; fuzz; security suite | 1 |
| R16 | Supply-chain compromise (crates/npm) | Low / Critical | cargo-deny/audit, pinned actions, minimal deps, SBOM | 0–8 |
| R17 | Same-user process reads engine key | Med / Low-Med | Documented residual risk; short-lived key per launch | 2 |
| R18 | Scope creep (MCP, GPU, embeddings) | Med / Med | P2 flags; phase gates | all |
| R19 | WebView2 or Windows updates change IPC/CSP behavior | Low / Med | Pin Tauri; regression E2E | 9 |
| R20 | Benchmarks disturb the user's machine (heat/slowdown) | Med / Low | Explicit start button, quick mode, cancel, warnings | 3 |

## 3. Compatibility limitations (explicit)
- X1 CPUs (no AVX2/FMA/F16C): supported only through `engine-x1`; expect lower throughput than X2 for the same model [A]. IQ-quant formats likely poor on CPU; not recommended [A].
- X0 CPUs (no AVX): best-effort `engine-x0` [K], expected very slow; not a v1 acceptance target. Fallback only.
- Non-x64 / Windows < 10 x64: unsupported.
- GPU acceleration: not part of v1 acceptance; probing only.

## 4. Unresolved questions (must be answered by Phase gates)
1. Does upstream `win-cpu-x64` contain an AVX-only runtime variant? (G2)
2. Does `GGML_BACKEND_DL` with CPU variants work reliably on Windows MSVC builds? (G2; optional optimization)
3. `GGML_LLAMAFILE` on/off effect on X1 speed and instruction set? (G2)
4. Best default model for 8 GB X1 in English + Arabic by measured quality/speed? (G3; candidates in PERFORMANCE §4)
5. WebView2 steady-state RAM on reference device; does hiding the window reduce it? (G3)
6. Does aborting the SSE connection stop generation immediately in the pinned build? (G2)
7. Exact Tauri 2 capability identifiers for the minimal allowlist and `ts-rs` integration shape? (G0)
8. Which code-signing route? (before G9)
9. Which notification crate works with unpackaged and packaged modes reliably? (G6)
10. Legal review of model catalog and bundled engine licences. (before beta)
