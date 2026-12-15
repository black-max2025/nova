//! Hardware detection, CPU tier classification, engine-tier selection, memory budget and
//! context derivation (HWO-001..012, PERFORMANCE §1, §4–§6).
//!
//! Tier and budget logic are pure functions over `HwInfo`, so they are tested with fixtures
//! (i5-2400/8 GB, 4 GB X1, 16 GB X2, 32 GB X3). `detect()` fills `HwInfo` from the running machine.

use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::{Deserialize, Serialize};

pub const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    X0,
    X1,
    X2,
    X3,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuFeatures {
    pub sse42: bool,
    pub avx: bool,
    pub avx2: bool,
    pub fma: bool,
    pub f16c: bool,
    pub bmi1: bool,
    pub bmi2: bool,
    pub avx512f: bool,
    pub avx512cd: bool,
    pub avx512vl: bool,
    pub avx512dq: bool,
    pub avx512bw: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HwInfo {
    pub cpu_brand: String,
    pub physical_cores: u32,
    pub logical_threads: u32,
    pub features: CpuFeatures,
    pub ram_total: u64,
    pub ram_available: u64,
    pub os: String,
    pub free_disk: u64,
    pub gpus: Vec<String>,
}

/// HWO-007: X3 needs the full AVX-512 set; X2 needs AVX2+FMA+F16C+BMI2; X1 needs AVX; else X0.
/// AVX2 without FMA (e.g. some hypervisors/VMs) is NOT X2.
pub fn classify_tier(f: &CpuFeatures) -> Tier {
    if f.avx512f
        && f.avx512cd
        && f.avx512vl
        && f.avx512dq
        && f.avx512bw
        && f.avx2
        && f.fma
        && f.f16c
        && f.bmi2
    {
        Tier::X3
    } else if f.avx2 && f.fma && f.f16c && f.bmi2 {
        Tier::X2
    } else if f.avx {
        Tier::X1
    } else {
        Tier::X0
    }
}

/// HWO-008: highest available engine build tier that does not exceed the CPU tier.
/// Returns `E_ENGINE_INCOMPATIBLE` if nothing fits (never picks a higher tier).
pub fn select_engine_tier(cpu: Tier, available: &[Tier]) -> NovaResult<Tier> {
    available
        .iter()
        .copied()
        .filter(|t| *t <= cpu)
        .max()
        .ok_or_else(|| {
            NovaError::new(
                ErrorCode::E_ENGINE_INCOMPATIBLE,
                "engine.no_compatible_tier",
            )
        })
}

/// HWO-009 memory budget in bytes (PERFORMANCE §4).
pub fn memory_budget(total: u64, available: u64) -> u64 {
    let (t, a) = (total as f64 / GIB, available as f64 / GIB);
    let os_reserve = f64::max(1.5, 0.15 * t);
    let nova_overhead = 0.35;
    let b = f64::min(a, t - 2.0) - os_reserve - nova_overhead;
    (b.max(0.0) * GIB) as u64
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ModelDims {
    pub weights_bytes: u64,
    pub n_layer: u32,
    pub n_head: u32,
    pub n_head_kv: u32,
    pub n_embd: u32,
    pub ctx_train: u32,
}

/// KV cache bytes: 2 * n_layer * n_ctx * n_head_kv * head_dim * bytes_per_elem (f16 = 2).
pub fn kv_cache_bytes(d: &ModelDims, n_ctx: u32) -> u64 {
    if d.n_head == 0 {
        return 0;
    }
    let head_dim = (d.n_embd / d.n_head) as u64;
    2 * d.n_layer as u64 * n_ctx as u64 * d.n_head_kv as u64 * head_dim * 2
}

/// MDL-004: weights (mmap-resident) + KV + compute buffers (0.45 GiB estimate [A]).
pub fn estimate_need(d: &ModelDims, n_ctx: u32) -> u64 {
    d.weights_bytes + kv_cache_bytes(d, n_ctx) + (0.45 * GIB) as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Profile {
    Automatic,
    MaxSpeed,
    MaxQuality,
    Manual,
}

/// HWO-011/012: pick a context size. Never exceeds the model's trained context.
pub fn derive_ctx(d: &ModelDims, budget: u64, profile: Profile) -> NovaResult<u32> {
    let cap = d.ctx_train.max(1024);
    let candidates: Vec<u32> = match profile {
        Profile::MaxSpeed => vec![2048],
        Profile::MaxQuality => vec![8192, 4096, 2048],
        _ => vec![4096, 2048],
    };
    for c in candidates {
        let c = c.min(cap);
        if estimate_need(d, c) <= budget {
            return Ok(c);
        }
    }
    // Step down by 512 to the minimum of 1024.
    let mut c = 2048u32.min(cap);
    while c >= 1024 {
        if estimate_need(d, c) <= budget {
            return Ok(c);
        }
        if c < 1024 + 512 {
            break;
        }
        c -= 512;
    }
    Err(NovaError::new(ErrorCode::E_OOM_RISK, "optimizer.oom_risk"))
}

/// HWO-010: automatic default is `phys`; engine runs at below-normal priority.
pub fn default_threads(hw: &HwInfo) -> u32 {
    hw.physical_cores.clamp(1, hw.logical_threads.max(1))
}

/// HWO-017 hard limit for MANUAL: need must stay within 0.85 x available.
pub fn manual_within_hard_limit(need: u64, available: u64) -> bool {
    (need as f64) <= 0.85 * available as f64
}

// ---------- detection on the running machine ----------

#[cfg(target_arch = "x86_64")]
pub fn detect_features() -> CpuFeatures {
    // `is_x86_feature_detected!` checks CPUID and, for AVX-class features, OS XSAVE/YMM support.
    CpuFeatures {
        sse42: is_x86_feature_detected!("sse4.2"),
        avx: is_x86_feature_detected!("avx"),
        avx2: is_x86_feature_detected!("avx2"),
        fma: is_x86_feature_detected!("fma"),
        f16c: is_x86_feature_detected!("f16c"),
        bmi1: is_x86_feature_detected!("bmi1"),
        bmi2: is_x86_feature_detected!("bmi2"),
        avx512f: is_x86_feature_detected!("avx512f"),
        avx512cd: is_x86_feature_detected!("avx512cd"),
        avx512vl: is_x86_feature_detected!("avx512vl"),
        avx512dq: is_x86_feature_detected!("avx512dq"),
        avx512bw: is_x86_feature_detected!("avx512bw"),
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub fn detect_features() -> CpuFeatures {
    CpuFeatures::default()
}

pub fn detect(models_dir: Option<&std::path::Path>) -> HwInfo {
    use sysinfo::{Disks, System};
    let mut sys = System::new();
    sys.refresh_memory();
    sys.refresh_cpu_all();
    let logical = sys.cpus().len() as u32;
    let physical = sys
        .physical_core_count()
        .map(|n| n as u32)
        .unwrap_or(logical.max(1));
    let brand = sys
        .cpus()
        .first()
        .map(|c| c.brand().trim().to_string())
        .unwrap_or_default();
    let free_disk = models_dir
        .and_then(|p| {
            let disks = Disks::new_with_refreshed_list();
            disks
                .list()
                .iter()
                .filter(|d| p.starts_with(d.mount_point()))
                .max_by_key(|d| d.mount_point().as_os_str().len())
                .map(|d| d.available_space())
        })
        .unwrap_or(0);
    HwInfo {
        cpu_brand: brand,
        physical_cores: physical.max(1),
        logical_threads: logical.max(1),
        features: detect_features(),
        ram_total: sys.total_memory(),
        ram_available: sys.available_memory(),
        os: System::long_os_version().unwrap_or_else(|| "unknown".into()),
        free_disk,
        gpus: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fx(name: &str) -> HwInfo {
        let p = format!(
            "{}/../../tests/fixtures/hw/{name}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }

    // 3B-class Q4 model used for fixture maths: ~2.0 GB weights, 28 layers, GQA 8 kv heads.
    fn model() -> ModelDims {
        ModelDims {
            weights_bytes: 2_000_000_000,
            n_layer: 28,
            n_head: 24,
            n_head_kv: 8,
            n_embd: 3072,
            ctx_train: 131_072,
        }
    }

    // HWO-007 / acceptance: i5-2400 fixture must be X1, never AVX2.
    #[test]
    fn i5_2400_is_x1_avx_only() {
        let hw = fx("i5-2400-8gb");
        assert!(
            hw.features.avx
                && !hw.features.avx2
                && !hw.features.fma
                && !hw.features.f16c
                && !hw.features.bmi2
        );
        assert_eq!(classify_tier(&hw.features), Tier::X1);
        assert_eq!(hw.physical_cores, 4);
    }

    #[test]
    fn other_fixture_tiers() {
        assert_eq!(classify_tier(&fx("x1-4gb").features), Tier::X1); // has F16C but not AVX2 => still X1
        assert_eq!(classify_tier(&fx("x2-16gb").features), Tier::X2);
        assert_eq!(classify_tier(&fx("x3-32gb").features), Tier::X3);
        assert_eq!(
            classify_tier(&CpuFeatures {
                sse42: true,
                ..Default::default()
            }),
            Tier::X0
        );
    }

    #[test]
    fn avx2_without_fma_is_not_x2() {
        let f = CpuFeatures {
            avx: true,
            avx2: true,
            bmi2: true,
            f16c: true,
            fma: false,
            ..Default::default()
        };
        assert_eq!(classify_tier(&f), Tier::X1);
    }

    // ENG-007 / HWO-008
    #[test]
    fn engine_tier_never_exceeds_cpu_tier() {
        let all = [Tier::X0, Tier::X1, Tier::X2, Tier::X3];
        assert_eq!(select_engine_tier(Tier::X1, &all).unwrap(), Tier::X1);
        assert_eq!(select_engine_tier(Tier::X2, &all).unwrap(), Tier::X2);
        assert_eq!(
            select_engine_tier(Tier::X1, &[Tier::X2, Tier::X3])
                .unwrap_err()
                .code,
            ErrorCode::E_ENGINE_INCOMPATIBLE
        );
        assert_eq!(select_engine_tier(Tier::X3, &[Tier::X1]).unwrap(), Tier::X1);
    }

    #[test]
    fn engine_selection_property_over_all_feature_subsets() {
        let all = [Tier::X0, Tier::X1, Tier::X2, Tier::X3];
        for mask in 0u32..(1 << 12) {
            let b = |i: u32| mask & (1 << i) != 0;
            let f = CpuFeatures {
                sse42: b(0),
                avx: b(1),
                avx2: b(2),
                fma: b(3),
                f16c: b(4),
                bmi1: b(5),
                bmi2: b(6),
                avx512f: b(7),
                avx512cd: b(8),
                avx512vl: b(9),
                avx512dq: b(10),
                avx512bw: b(11),
            };
            let cpu = classify_tier(&f);
            if let Ok(sel) = select_engine_tier(cpu, &all) {
                assert!(
                    sel <= cpu,
                    "selected {sel:?} for cpu {cpu:?} mask {mask:#x}"
                );
            }
        }
    }

    #[test]
    fn budget_matches_spec_example_and_is_sane() {
        let hw = fx("i5-2400-8gb");
        let b = memory_budget(hw.ram_total, hw.ram_available) as f64 / GIB;
        // PERFORMANCE §4 example (A=5.5 GiB) gives ~3.65 GiB; fixture A=5.5 GiB.
        assert!((3.5..3.8).contains(&b), "budget {b}");
        assert_eq!(memory_budget(8 * 1024 * 1024 * 1024, 0), 0);
        assert_eq!(
            memory_budget(2 * 1024 * 1024 * 1024, 2 * 1024 * 1024 * 1024),
            0
        );
        // monotonic in available RAM
        let mut last = 0;
        for a in (0..=8u64).map(|g| g * 1024 * 1024 * 1024) {
            let b = memory_budget(8 * 1024 * 1024 * 1024, a);
            assert!(b >= last);
            last = b;
        }
    }

    #[test]
    fn ctx_fits_budget_on_reference_device() {
        let hw = fx("i5-2400-8gb");
        let budget = memory_budget(hw.ram_total, hw.ram_available);
        let ctx = derive_ctx(&model(), budget, Profile::Automatic).unwrap();
        assert!(ctx >= 1024);
        assert!(estimate_need(&model(), ctx) <= budget);
        assert_eq!(
            derive_ctx(&model(), budget, Profile::MaxSpeed).unwrap(),
            2048
        );
    }

    #[test]
    fn oom_risk_when_model_too_large() {
        let hw = fx("x1-4gb");
        let budget = memory_budget(hw.ram_total, hw.ram_available);
        let big = ModelDims {
            weights_bytes: 4_500_000_000,
            ..model()
        };
        assert_eq!(
            derive_ctx(&big, budget, Profile::Automatic)
                .unwrap_err()
                .code,
            ErrorCode::E_OOM_RISK
        );
    }

    #[test]
    fn ctx_never_exceeds_trained_context() {
        let small = ModelDims {
            ctx_train: 2048,
            weights_bytes: 100_000_000,
            ..model()
        };
        let ctx = derive_ctx(&small, 10 * (GIB as u64), Profile::MaxQuality).unwrap();
        assert!(ctx <= 2048);
    }

    #[test]
    fn kv_cache_formula() {
        let d = model();
        // 2 * 28 * 4096 * 8 * 128 * 2 bytes = 469,762,048
        assert_eq!(kv_cache_bytes(&d, 4096), 2 * 28 * 4096 * 8 * 128 * 2);
        assert_eq!(kv_cache_bytes(&ModelDims { n_head: 0, ..d }, 4096), 0);
    }

    #[test]
    fn threads_for_reference_device_at_most_4() {
        let hw = fx("i5-2400-8gb");
        assert_eq!(default_threads(&hw), 4);
        assert!(default_threads(&fx("x2-16gb")) <= 12);
    }

    #[test]
    fn manual_hard_limit() {
        assert!(manual_within_hard_limit(85, 100));
        assert!(!manual_within_hard_limit(86, 100));
    }

    #[test]
    fn live_detection_is_consistent() {
        let hw = detect(None);
        assert!(hw.logical_threads >= 1 && hw.physical_cores >= 1);
        assert!(hw.ram_total > 0);
        // On x86_64, an AVX2 CPU must also report AVX.
        if hw.features.avx2 {
            assert!(hw.features.avx);
        }
        let _ = classify_tier(&hw.features);
    }
}
