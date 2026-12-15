# NOVA_HANDOFF_README.md — Instructions for the implementation session

You are the implementation engineer for NOVA Local AI with GitHub access. You have **no access** to the authoring conversation. This package is the entire specification.

## 1. What is in the package
| File | Purpose |
|---|---|
| NOVA_MASTER_SPEC.md | Vision, scope, glossary (canonical terms), evidence tags |
| NOVA_ARCHITECTURE.md | Processes, crates, flows, IPC contract, schema |
| NOVA_SECURITY.md | Threat model, permissions, enforcement points |
| NOVA_PERFORMANCE.md | Hardware detection, AVX1 facts, budgets, benchmark protocol |
| NOVA_FEATURES.md | Per-module behavior and acceptance criteria |
| NOVA_ACCEPTANCE_TESTS.md | Test infrastructure, suites, E2E scenarios, per-requirement catalog |
| NOVA_DEVELOPMENT_PLAN.md | Phases 0–9, gates, build/packaging/release, requirement→phase map |
| NOVA_DECISIONS_AND_RISKS.md | ADRs, risk register, limitations, open questions |
| NOVA_REQUIREMENTS_TRACEABILITY.csv | 180 requirements with IDs, security class, guidance, test ID, priority |

## 2. How to consume
1. Read MASTER_SPEC §0 and §3 first (evidence tags and glossary).
2. Treat the CSV as the source of truth for *what*; FEATURES/ARCHITECTURE/SECURITY for *how*; DEVELOPMENT_PLAN for *order*.
3. Work phase by phase. Do not start a phase before its predecessor's gate passes. For each requirement implement code + `AT-<ID>` test in the same PR.
4. Anything tagged **[K]** must be verified against the pinned upstream documentation before you rely on it; anything **[A]** must be validated by test; **[T]** targets must be replaced by measured values in `docs/perf-results/`.
5. If you find a contradiction, the order of precedence is: SECURITY > CSV > ARCHITECTURE > FEATURES > PERFORMANCE > PLAN. File an issue labeled `spec-defect` and fix the lower document in the same PR.

## 3. Repository setup (first commit)
- Create the monorepo layout of ARCHITECTURE §3; copy this package into `docs/`.
- `rust-toolchain.toml`, `Cargo.lock`, `pnpm-lock.yaml`, `deny.toml`, `.github/workflows/{ci,nightly,engine-build,release}.yml` (actions pinned by SHA).
- Branch protection: PR checks per DEVELOPMENT_PLAN §7. CODEOWNERS for `crates/nova-policy`, `crates/nova-audit`, `src-tauri/capabilities`, `engine-build/`.
- Issue labels: `P0 P1 P2`, `S0..S4`, module codes, `spec-defect`, `blocked`.
- Create a GitHub issue per requirement ID from the CSV (generate them from the CSV).

## 4. Important technical decisions (do not silently change)
ADR-001…015 in DECISIONS_AND_RISKS. Highlights: separate `llama-server` process, loopback + env-passed key; NOVA-built `engine-x1` with `GGML_NATIVE=OFF` and explicit ISA flags; Rust-enforced permissions with action-hash approvals; no shell tools; Recycle-Bin-only deletion; Internet off by default; no telemetry.

## 5. Known blockers and open questions
- **B1** AVX1 availability in official Windows assets unverified → build your own `engine-x1`; verify with instruction scan + SDE + real device.
- **B2** No real-device measurements exist. Obtain an i5-2400 class machine (or equivalent Sandy/Ivy Bridge X1) before G3.
- **B6** Code-signing certificate procurement.
- **B7/B8** Tauri capability identifiers and llama-server flags must be checked against pinned versions.
- Full list: DECISIONS_AND_RISKS §2 and §4.

## 6. Required first actions (in order)
1. Phase 0: scaffold repo + CI; verify Tauri 2 capability identifiers and CSP origins; commit capability lint.
2. Resolve **B1** early (spike, ≤ 2 days): download a pinned llama.cpp release; inspect asset list; run `llama-server` under Intel SDE `-snb` and on any available X1 machine; record in `docs/spikes/B1.md`. Independently build `engine-x1` with flags from PERFORMANCE §2 and run the instruction scan.
3. Capture `llama-server --help` and `/props` output from the pinned build into `tests/fixtures/engine/` and diff any flag listed [K] in this package (`--no-webui`, `--jinja`, `-np`, `-tb`, `-b/-ub`, cache-type flags, reasoning options).
4. Build policy/audit/path-guard (Phase 1) before any tool.
5. Keep a `CHANGELOG-spec.md` for every spec change; update CSV + docs together; run `tools/audit_docs.py` (included) before merging spec changes.

## 7. Definition of done for any requirement
Code merged; unit/integration/security tests per `AT-<ID>` pass; audit entries present for S3/S4 actions; i18n keys AR+EN; accessibility labels; FEATURES acceptance verified; no TODOs without issue links; measured values (if any) recorded with fingerprint.

## 8. Honesty rules
Never present estimated numbers as measured; never claim hardware testing not performed; never claim browser-tab access; never fabricate reasoning traces or application progress; never add telemetry; never widen permissions silently.
