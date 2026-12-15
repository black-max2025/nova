# NOVA_PERFORMANCE.md

Terms: MASTER_SPEC §3. **No measured results exist.** All numbers are [T] targets or [A] analytical estimates and must be replaced by measurements recorded in `docs/perf-results/` during Phase 2–3 gates.

## 1. Hardware detection (HWO-001…HWO-007)
| Item | Method |
|---|---|
| CPU brand | CPUID brand string (`raw-cpuid` or registry `HARDWARE\DESCRIPTION\System\CentralProcessor\0`) |
| Physical cores / logical threads | `GetLogicalProcessorInformationEx` (RelationProcessorCore) via `windows` crate |
| ISA flags | `is_x86_feature_detected!`: `sse4.2, avx, avx2, fma, f16c, bmi1, bmi2, avx512f, avx512cd, avx512vl, avx512dq, avx512bw` — runtime detection also checks OS XSAVE/YMM state support |
| RAM | `GlobalMemoryStatusEx` (total, available) |
| Disk | free bytes of models/engines volume |
| GPU | DXGI `EnumAdapters1` (name, dedicated VRAM, vendor); Vulkan probe = can `vulkan-1.dll` load + enumerate (only when GPU backend is installed). GPU acceleration is **off by default** and offered only after a passing compatibility test [A: Sandy Bridge HD 2000 has no usable Vulkan driver on Windows → CPU only] |
| Pressure | composite: available-RAM ratio, commit ratio, CPU load 5 s avg, disk queue; classified `LOW/MED/HIGH` |

CPU tier: `X3` if AVX-512 set complete; else `X2` if avx2∧fma∧f16c∧bmi2; else `X1` if avx; else `X0`. Expected for i5-2400: `X1` [K].

## 2. AVX1 compatibility facts
- [V] ggml CMake exposes `GGML_AVX`, `GGML_AVX2`, `GGML_FMA`, `GGML_F16C`, `GGML_BMI2`, `GGML_AVX512*`, `GGML_NATIVE`. [V] When `GGML_NATIVE` is ON (default for non-cross builds), per-ISA options default OFF and `-march=native` is used — a binary built on a modern CI host with native defaults **will emit AVX2 and crash with illegal instruction on X1**. Therefore NOVA CI sets `-DGGML_NATIVE=OFF` and explicit flags.
- [V] Upstream's own Docker CPU variants used `-DGGML_AVX=ON -DGGML_AVX2=OFF` for an "avx" variant and `GGML_BACKEND_DL` + `GGML_CPU_ALL_VARIANTS` for runtime selection on Linux.
- [V] Old upstream Windows release naming had separate `avx`, `avx2`, `avx512`, `noavx` zips; newer listings show `win-cpu-x64`. **[A/Blocker B1]** It is unverified whether the current official `win-cpu-x64` asset contains a Sandy-Bridge-compatible variant. Do not assume. Phase 2 task: download the pinned release, run it under Intel SDE (`-snb`) [K] and/or on real hardware.
- Sandy Bridge lacks FMA3, F16C, AVX2, BMI1/2 [K]. Build flags for `engine-x1`: `-DGGML_NATIVE=OFF -DGGML_AVX=ON -DGGML_AVX2=OFF -DGGML_FMA=OFF -DGGML_F16C=OFF -DGGML_BMI2=OFF -DGGML_AVX512=OFF -DGGML_AVX_VNNI=OFF -DGGML_LLAMAFILE=?` (decide in Phase 2; test) `-DLLAMA_CURL=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_BUILD_TYPE=Release` plus MSVC `/arch:AVX`.
- **CI instruction guard (HWO-016):** after build, disassemble all `.exe/.dll` (objdump/dumpbin) and fail if any instruction outside the X1 set appears (VEX-encoded integer ymm ops, `vfmadd*`, `vcvtph2ps/ps2ph`, `andn/bzhi/pdep/pext/…`, EVEX). Then run the smoke test under SDE Sandy Bridge emulation and, in release gate, on a real X1 machine.
- **Runtime guard:** if child exits with `0xC000001D` or `STATUS_ILLEGAL_INSTRUCTION`, mark build incompatible for this machine fingerprint and fall back one tier; surface `E_ENGINE_INCOMPATIBLE`.
- Expected consequence [A]: the AVX-only path has no 256-bit integer SIMD; quantized matmul kernels are slower than AVX2. K-quants and Q4_0/Q8_0 are expected to work; IQ-quants are expected to be notably slower on CPU — avoid recommending them. Verify by benchmark.

## 3. Engine supply & versioning
Manifest entries: `{tag, tier, asset, sha256, size, licence, min_windows, flags_doc}`. NOVA pins one tested llama.cpp tag per NOVA release; upgrade requires re-running the full guard + benchmark suite. Rollback keeps previous engine directory.

## 4. Memory budget (HWO-009)
Let `A` = available RAM at planning time, `T` = total RAM.
```
os_reserve   = max(1.5 GiB, 0.15*T)          # Windows + other apps headroom
nova_overhead= 0.35 GiB (Rust core ~40 MiB [T] + WebView2 renderer allowance [A])
budget       = max(0, min(A, T - 2.0 GiB) - os_reserve - nova_overhead)
need         = weights_resident + kv_cache + compute_buffers(≈ 0.3–0.6 GiB [A])
```
`kv_cache = 2 * n_layer * n_ctx * n_head_kv * head_dim * bytes_per_elem` (f16 → 2 bytes; quantized KV cache reduces size but may need flash attention and affects quality [K verify]). Values come from GGUF metadata (`<arch>.block_count`, `.attention.head_count_kv`, `.attention.head_count`, `.embedding_length`, `.context_length`).
For 8 GB: `T=8`, if `A≈5.5` → budget ≈ min(5.5,6.0) − 1.5 − 0.35 ≈ **3.6 GiB** (illustrative, [A]). Model files ≲ 2.5–3 GiB + ctx 4096 are therefore the target class (≈ 3–4B params at ~4-bit) — **candidate** models to evaluate (not endorsements; check licences): Qwen3 4B-class, Gemma 3 4B-class, Llama 3.2 3B-class, Phi-4-mini-class, plus 1–1.7B fallbacks.
Decision rule: if `need > budget` → derive smaller `n_ctx` (min 1024, steps of 512); if still `> budget` → `E_OOM_RISK`, recommend a smaller quant/model; MANUAL may override down to hard limit `need ≤ 0.85*A` with explicit warning; never beyond.
`mmap` on (default) so weights are file-backed and reclaimable; `--mlock` off; engine in Job Object with optional memory cap = budget + 10% [T].
Idle policy: unload engine after idle timeout (default 10 min [T]); preload-on-launch is optional.

## 5. CPU tuning (HWO-010)
- Threads: candidates `{phys−1, phys}` (4-core device → {3,4}); `-t` = generation, `-tb` = batch; no hyper-thread siblings counted. Automatic default = `phys` with engine at **below-normal priority** so UI/OS stay responsive; benchmark may select `phys−1` if p95 UI frame/hitch metric or throughput-per-stability criteria favor it.
- Batch `-b`: 512, `-ub`: 256–512 on low RAM [K flags]; `-np 1` (single slot saves KV memory).
- Prompt caching (`cache_prompt`) enabled for multi-turn.
- Analytical upper bound for token generation (memory-bound): `tps_max ≈ mem_bandwidth / model_bytes_read_per_token`. DDR3-1333 dual-channel theoretical ≈ 21 GB/s [K]; 4B Q4 (~2.5 GB) → ≤ ~8 tok/s ceiling, real expected well below [A]. This is a hypothesis for sanity-checking benchmark results, not a result.

## 6. Profiles (HWO-012) — derivation table
| Param | AUTOMATIC | MAX_SPEED | MAX_QUALITY | MANUAL |
|---|---|---|---|---|
| Model choice | active model; suggest smaller if `need>budget` | prefer smaller/lower-bit registered model fitting ≤ 70% budget | prefer highest-quality quant fitting ≤ 90% budget | user |
| n_ctx | largest of {2048,4096,8192} fitting budget; default 4096 | 2048 | largest fitting, cap model train ctx | user |
| Threads | benchmark-cached, else `phys` | `phys` | `phys−1` if benchmark shows stability gain else `phys` | user |
| Sampling | model-recommended defaults | lower max_tokens (512 default) | lower temperature; max_tokens 1024+ | user |
| Thinking | AUTO router | off | AUTO/on if supported | user |
| KV cache | f16 | f16 (q8_0 only if benchmark-approved) | f16 | user |
| Guardrails | OOM check | OOM check | OOM check | warnings + hard limit |
UI shows a trade-off panel: expected RAM, estimated speed *from last benchmark on this machine or "not measured"*, and quality note ("lower-bit quantization and smaller context may reduce answer quality").

## 7. Benchmark design (HWO-013, MDL-009, PRF-003)
1. Preconditions: AC power if laptop [K], pressure ≠ HIGH, no other NOVA operation running; warn the user to close heavy apps.
2. Fixed prompts (EN & AR; 128-token and 512-token prompt-processing sets; generation of 128 tokens, temperature 0, fixed seed).
3. Per configuration: 1 warm-up discarded + 5 timed runs; collect prompt-eval tok/s, generation tok/s (from server timings [K]), time-to-first-token, peak working set of engine, hard-page-fault delta, CPU temperature if available (optional).
4. Statistics: median + IQR; accept config only if coefficient of variation ≤ 10% [T]; otherwise repeat up to 2 more times, then mark `unstable`.
5. Selection score: `median_gen_tps` primary; configs with hard-fault spikes, `need > budget`, or high CV are disqualified. Prefer the **lowest-variance** config within 5% of best median (stability over peaks).
6. Fingerprint = hash(CPU brand, tier, RAM total, engine tag+tier, model sha256, quant, flags). Results cached; invalidated on any change; shown with timestamp. Never extrapolated to other machines.
7. Duration cap: quick (≈1–2 min [T]) and full (≈5–10 min [T]) modes; cancellable.

## 8. Model loading (PRF-005)
Measure and display cold vs warm load. Use mmap; avoid second-copy buffers; warm-up request optional. Progress from `/health` 503 → 200 transitions [V: 503 while loading]. Target (reference device, ~2.5 GB model): cold load ≤ 30 s, warm ≤ 8 s [T].

## 9. Targets [T] (reference device unless stated)
| Metric | Target | Req |
|---|---|---|
| UI interactive after launch | ≤ 2 s (engine not started) | DSK-006 |
| Rust core idle private memory (engine stopped) | ≤ 60 MiB | PRF-001 |
| Idle CPU (UI hidden/minimized, no watch) | ≈ 0% (no timers faster than 60 s) | DSK-005 |
| UI hitch during generation | no main-thread task > 100 ms; input latency < 150 ms | PRF-004 |
| Monitor sampling overhead | < 1% CPU at 2 s interval | MON-005 |
| Duplicate scan SHA-256 throughput | report MB/s measured; no target until measured | FIL-008 |
| Generation speed | report measured; acceptance = "≥ 2 tok/s for the recommended 3–4B Q4 model, else flag" [T] | PRF-002 |

## 10. Performance testing (PRF-001…006)
- Harness `tests/perf/` (Rust `criterion` for micro, scripted E2E for macro) writes JSON results with fingerprint.
- Measure: memory via `GetProcessMemoryInfo` (working set, private bytes) sampled 1 Hz; CPU via process times; startup via timestamps from process creation to `ui_ready` event.
- Regression gate (G9): >15% degradation in median generation tps or >20% in idle memory vs the last accepted baseline on the same fingerprint fails the build [T]. Requires a self-hosted runner or manual gate on the reference device.
- Hardware matrix: H1 reference X1 (real, mandatory before v1.0); H2 X2 laptop/desktop; H3 low-RAM 4 GB X1/X2 (stress); H4 Intel SDE emulated X1 (CI substitute; does NOT measure speed).
