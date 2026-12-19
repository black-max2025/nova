//! Application core: everything the desktop shell calls. Contains no UI or Tauri types, so the whole
//! milestone workflow (import engine → import GGUF → load → chat → stop → unload) is testable
//! headlessly. Tauri commands are thin wrappers over `Core`.
//!
//! Security notes: paths reach `engine_import`/`model_import` only from Rust-side native pickers
//! (the shell never forwards a UI-supplied path); the engine binary is hash-checked before every
//! launch; one model is loaded at a time; the engine runs as a separate process (nova-engine).

use nova_audit::{AuditEntry, AuditLog};
use nova_db::{Db, EngineRow, ModelRow, MsgStats};
use nova_engine::{ChatEvent, ChatMessage, ChatRequest, Engine, EngineConfig, EngineState};
use nova_hw::{HwInfo, Profile, Tier};
use nova_models::Fit;
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub mod features;
pub mod jobs;
pub mod settings;
pub mod storage;
pub mod timeparse;
pub mod tools;

pub const ENGINE_EXE: &str = if cfg!(windows) {
    "llama-server.exe"
} else {
    "llama-server"
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThinkMode {
    Normal,
    Thinking,
    Automatic,
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadedInfo {
    pub model_id: i64,
    pub ctx: u32,
    pub threads: u32,
    pub engine_tag: String,
    pub engine_tier: String,
    pub load_ms: u64,
    pub plan: Option<nova_hw::LoadPlan>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ModelView {
    #[serde(flatten)]
    pub row: ModelRow,
    pub fit: Option<Fit>,
    pub need_bytes: Option<u64>,
    /// Template mentions thinking / tools. Declared by the file, not tested.
    pub thinking: bool,
    pub tools: bool,
    /// An imported engine exists that this CPU can run. Says nothing about the model architecture.
    pub engine_ready: bool,
    /// Tokens per second of the last reply on THIS PC; None = never measured.
    pub measured_tps: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EngineStatus {
    pub loaded: Option<LoadedInfo>,
    pub crashed: Option<String>,
}

/// Events delivered to the UI while generating.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiChatEvent {
    Started {
        message_id: i64,
    },
    Token {
        text: String,
    },
    Reasoning {
        text: String,
    },
    Finished {
        message_id: i64,
        partial: bool,
        tokens_out: Option<u64>,
        tps: Option<f64>,
    },
    Failed {
        message_id: i64,
        code: ErrorCode,
        message_key: String,
    },
    /// A real tool ran (or created an approval request). Shown to the user as a card.
    Tool {
        name: String,
        ok: bool,
        result: serde_json::Value,
        approval: Option<features::ApprovalView>,
    },
}

struct Loaded {
    engine: Engine,
    info: LoadedInfo,
}

pub struct Core {
    pub data_dir: PathBuf,
    pub db: Mutex<Db>,
    audit: Mutex<AuditLog>,
    pub hw: HwInfo,
    /// Tests pin memory; production re-reads it on every load (see `mem`).
    mem_override: Option<nova_hw::MemSnapshot>,
    loaded: Mutex<Option<Loaded>>,
    /// Set by `chat_stop`/`unload`; reset at the start of each generation.
    cancel: Arc<AtomicBool>,
    session: String,
    crashed: Mutex<Option<String>>,
    pub(crate) feat: features::FeatureState,
}

fn io_err(key: &str) -> NovaError {
    NovaError::new(ErrorCode::E_INTERNAL, key)
}

fn sha256_path(p: &Path) -> NovaResult<String> {
    let mut f = std::fs::File::open(p).map_err(|_| io_err("io.open_failed"))?;
    let mut h = Sha256::new();
    let mut b = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut b).map_err(|_| io_err("io.read_failed"))?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Tell the user WHY the engine failed, from what the engine itself printed. Memory is only blamed when
/// the engine says so; everything else keeps the engine's own output as details.
pub(crate) fn classify_engine_failure(e: NovaError, report: &str) -> NovaError {
    if matches!(e.code, ErrorCode::E_CANCELLED) {
        return e;
    }
    let out = e.details.clone().unwrap_or_default();
    let l = out.to_lowercase();
    let has = |ks: &[&str]| ks.iter().any(|k| l.contains(k));
    let (code, key) = if has(&[
        "invalid argument",
        "unknown argument",
        "unrecognized option",
        "unknown option",
    ]) {
        (ErrorCode::E_ENGINE_UNAVAILABLE, "engine.invalid_arguments")
    } else if has(&[
        "illegal instruction",
        "sigill",
        "0xc000001d",
        "3221225501",
        "unsupported cpu",
    ]) {
        (ErrorCode::E_ENGINE_INCOMPATIBLE, "engine.unsupported_cpu")
    } else if has(&[
        "unknown model architecture",
        "unsupported architecture",
        "unknown architecture",
    ]) {
        (
            ErrorCode::E_ENGINE_INCOMPATIBLE,
            "engine.unsupported_architecture",
        )
    } else if has(&[
        "invalid magic",
        "failed to read magic",
        "not a gguf",
        "gguf_init_from_file",
        "tensor data is not within the file",
        "invalid gguf",
        "unsupported gguf version",
    ]) {
        (ErrorCode::E_VALIDATION, "model.invalid_gguf")
    } else if has(&[
        "out of memory",
        "bad_alloc",
        "failed to allocate",
        "unable to allocate",
        "not enough memory",
        "insufficient memory",
        "cannot allocate",
        "vk::outofhostmemory",
    ]) {
        (ErrorCode::E_OOM_RISK, "engine.out_of_memory")
    } else if e.code == ErrorCode::E_TIMEOUT {
        (ErrorCode::E_TIMEOUT, "engine.ready_timeout")
    } else {
        (ErrorCode::E_ENGINE_UNAVAILABLE, "engine.load_failed")
    };
    NovaError::new(code, key).with_details(format!("{report}\n--- engine output ---\n{out}"))
}

fn tier_str(t: Tier) -> &'static str {
    match t {
        Tier::X0 => "x0",
        Tier::X1 => "x1",
        Tier::X2 => "x2",
        Tier::X3 => "x3",
    }
}

fn parse_tier(s: &str) -> Option<Tier> {
    Some(match s {
        "x0" => Tier::X0,
        "x1" => Tier::X1,
        "x2" => Tier::X2,
        "x3" => Tier::X3,
        _ => return None,
    })
}

/// Conservative history trimming: keep the newest messages that fit `budget_tokens`, always keeping
/// the last user message. Token estimate is deliberately pessimistic for Arabic (1 token ≈ 2 chars).
pub fn trim_history(msgs: Vec<ChatMessage>, budget_tokens: usize) -> Vec<ChatMessage> {
    let est = |m: &ChatMessage| m.content.chars().count() / 2 + 8;
    let mut kept: Vec<ChatMessage> = Vec::new();
    let mut used = 0usize;
    for m in msgs.into_iter().rev() {
        let c = est(&m);
        if !kept.is_empty() && used + c > budget_tokens {
            break;
        }
        used += c;
        kept.push(m);
    }
    kept.reverse();
    kept
}

impl Core {
    pub fn open(data_dir: &Path) -> NovaResult<Core> {
        for d in ["db", "engines", "models", "logs", "exports", "tmp"] {
            std::fs::create_dir_all(data_dir.join(d))
                .map_err(|_| io_err("io.create_dir_failed"))?;
        }
        let db = Db::open(&data_dir.join("db").join("nova.db"))?;
        let audit = AuditLog::open(&data_dir.join("db").join("audit.db")).map_err(|e| {
            NovaError::new(ErrorCode::E_INTERNAL, "audit.open_failed").with_details(e.to_string())
        })?;
        let hw = nova_hw::detect(Some(&data_dir.join("models")));
        Ok(Core {
            data_dir: data_dir.to_path_buf(),
            db: Mutex::new(db),
            audit: Mutex::new(audit),
            hw,
            mem_override: None,
            loaded: Mutex::new(None),
            cancel: Arc::new(AtomicBool::new(false)),
            session: format!(
                "s{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0)
            ),
            crashed: Mutex::new(None),
            feat: features::FeatureState::new(data_dir)?,
        })
    }

    /// Replace detected hardware (tests and the "simulate hardware" developer diagnostic).
    pub fn with_hw(mut self, hw: HwInfo) -> Self {
        self.mem_override = Some(nova_hw::MemSnapshot {
            total: hw.ram_total,
            available: hw.ram_available,
        });
        self.hw = hw;
        self
    }

    fn mem(&self) -> nova_hw::MemSnapshot {
        self.mem_override.unwrap_or_else(nova_hw::read_memory)
    }

    /// Append a load report line (JSON) to `<data>/load-report.log`; also returned to the UI.
    fn log_load(&self, v: serde_json::Value) {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.data_dir.join("load-report.log"))
        {
            let _ = writeln!(f, "{v}");
        }
    }

    pub fn cpu_tier(&self) -> Tier {
        nova_hw::classify_tier(&self.hw.features)
    }

    pub(crate) fn audit(&self, tool: &str, phase: &str, args: serde_json::Value, result: &str) {
        let e = AuditEntry {
            ts: format!(
                "{}",
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            ),
            session: self.session.clone(),
            actor: "user".into(),
            tool: tool.into(),
            phase: phase.into(),
            args_redacted: args,
            perm: "none".into(),
            decision: "user_initiated".into(),
            approval_id: None,
            result: result.into(),
            duration_ms: None,
        };
        let _ = self.audit.lock().unwrap().append(&e);
    }

    pub fn audit_verify(&self) -> NovaResult<nova_audit::VerifyResult> {
        self.audit.lock().unwrap().verify_chain().map_err(|e| {
            NovaError::new(ErrorCode::E_INTERNAL, "audit.verify_failed").with_details(e.to_string())
        })
    }

    // ---------------- engines ----------------

    /// Import a locally built/extracted engine folder. Copies it under `engines/<tag>-<tier>/`, records the
    /// SHA-256 of the executable and refuses tiers the CPU cannot run (never assumes AVX2).
    pub fn engine_import(&self, src_dir: &Path, tag: &str, tier: &str) -> NovaResult<EngineRow> {
        let mut tag = tag.to_string();
        let mut tier_s = tier.to_string();
        // A manifest produced by NOVA's engine-build workflow overrides user-supplied labels.
        if let Ok(rd) = std::fs::read_dir(src_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if n.starts_with("engine-manifest-") && n.ends_with(".json") {
                    if let Ok(v) = std::fs::read_to_string(e.path())
                        .map_err(|_| ())
                        .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).map_err(|_| ()))
                    {
                        if let Some(t) = v.get("tag").and_then(|x| x.as_str()) {
                            tag = t.to_string();
                        }
                        if let Some(t) = v.get("tier").and_then(|x| x.as_str()) {
                            tier_s = t.to_string();
                        }
                    }
                }
            }
        }
        let tier_e = parse_tier(&tier_s)
            .ok_or_else(|| NovaError::new(ErrorCode::E_VALIDATION, "engine.bad_tier"))?;
        if tier_e > self.cpu_tier() {
            return Err(NovaError::new(
                ErrorCode::E_ENGINE_INCOMPATIBLE,
                "engine.tier_exceeds_cpu",
            ));
        }
        if tag.is_empty()
            || tag.len() > 40
            || !tag
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
        {
            return Err(NovaError::new(ErrorCode::E_VALIDATION, "engine.bad_tag"));
        }
        if !src_dir.join(ENGINE_EXE).is_file() {
            return Err(NovaError::new(
                ErrorCode::E_VALIDATION,
                "engine.exe_not_in_folder",
            ));
        }
        self.audit(
            "engine_import",
            "intent",
            json!({"tag": tag, "tier": tier_s}),
            "pending",
        );
        let dest = self
            .data_dir
            .join("engines")
            .join(format!("{tag}-{tier_s}"));
        std::fs::create_dir_all(&dest).map_err(|_| io_err("io.create_dir_failed"))?;
        let (mut count, mut total) = (0, 0u64);
        for e in std::fs::read_dir(src_dir)
            .map_err(|_| io_err("io.read_dir_failed"))?
            .flatten()
        {
            let md = match std::fs::symlink_metadata(e.path()) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if !md.is_file() {
                continue; // skip dirs, symlinks, reparse points
            }
            count += 1;
            total += md.len();
            if count > 200 || total > 1_500_000_000 {
                return Err(NovaError::new(
                    ErrorCode::E_VALIDATION,
                    "engine.folder_too_large",
                ));
            }
            std::fs::copy(e.path(), dest.join(e.file_name()))
                .map_err(|_| io_err("io.copy_failed"))?;
        }
        let exe = dest.join(ENGINE_EXE);
        let sha = sha256_path(&exe)?;
        let id = self.db.lock().unwrap().engine_upsert(
            &tag,
            &tier_s,
            &exe.to_string_lossy(),
            &sha,
            false,
        )?;
        self.audit(
            "engine_import",
            "outcome",
            json!({"tag": tag, "tier": tier_s, "sha256": sha}),
            "ok",
        );
        self.db
            .lock()
            .unwrap()
            .engine_list()?
            .into_iter()
            .find(|e| e.id == id)
            .ok_or_else(|| io_err("db.inconsistent"))
    }

    /// Register the engine (`<res>/engine/`) shipped with the installer. Idempotent. Model weights are
    /// never shipped or auto-registered: the user imports or downloads them separately.
    pub fn register_bundled(&self, res: &Path) -> NovaResult<usize> {
        let engine_dir = res.join("engine");
        if engine_dir.join(ENGINE_EXE).is_file() {
            let sha = sha256_path(&engine_dir.join(ENGINE_EXE))?;
            if !self.engine_list()?.iter().any(|e| e.sha256 == sha) {
                self.engine_import(&engine_dir, "bundled", "x1")?;
                return Ok(1);
            }
        }
        Ok(0)
    }

    pub fn engine_list(&self) -> NovaResult<Vec<EngineRow>> {
        self.db.lock().unwrap().engine_list()
    }

    /// Highest-tier imported engine not exceeding the CPU tier; hash re-verified before use (ENG-006).
    fn pick_engine(&self) -> NovaResult<EngineRow> {
        let all = self.db.lock().unwrap().engine_list()?;
        let tiers: Vec<Tier> = all.iter().filter_map(|e| parse_tier(&e.tier)).collect();
        let chosen = nova_hw::select_engine_tier(self.cpu_tier(), &tiers)?;
        let row = all
            .into_iter()
            .filter(|e| e.tier == tier_str(chosen))
            .max_by_key(|e| e.id)
            .ok_or_else(|| {
                NovaError::new(
                    ErrorCode::E_ENGINE_INCOMPATIBLE,
                    "engine.no_compatible_tier",
                )
            })?;
        if sha256_path(Path::new(&row.path))
            .map_err(|_| NovaError::new(ErrorCode::E_ENGINE_UNAVAILABLE, "engine.exe_missing"))?
            != row.sha256
        {
            return Err(NovaError::new(
                ErrorCode::E_ENGINE_UNAVAILABLE,
                "engine.hash_mismatch",
            ));
        }
        Ok(row)
    }

    // ---------------- models ----------------

    pub fn model_import(&self, path: &Path) -> NovaResult<ModelRow> {
        self.audit(
            "model_import",
            "intent",
            json!({"file": path.file_name().map(|n| n.to_string_lossy().to_string())}),
            "pending",
        );
        let info = nova_models::inspect(path)?;
        let mtime = std::fs::metadata(path)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let meta = serde_json::to_string(&info).map_err(|_| io_err("json.failed"))?;
        let canonical =
            std::fs::canonicalize(path).map_err(|_| io_err("io.canonicalize_failed"))?;
        let id = self.db.lock().unwrap().model_upsert(
            &canonical.to_string_lossy(),
            false,
            info.file_size as i64,
            mtime,
            None,
            Some(&info.architecture),
            Some(info.params as i64),
            info.quant.as_deref(),
            info.ctx_train.map(|c| c as i64),
            &meta,
        )?;
        self.audit(
            "model_import",
            "outcome",
            json!({"id": id, "arch": info.architecture, "quant": info.quant}),
            "ok",
        );
        self.db.lock().unwrap().model_get(id)
    }

    pub fn model_list(&self) -> NovaResult<Vec<ModelView>> {
        let rows = self.db.lock().unwrap().model_list()?;
        let mem = self.mem();
        let cpu = self.cpu_tier();
        let engine_ready = self
            .engine_list()?
            .iter()
            .any(|e| parse_tier(&e.tier).is_some_and(|t| t <= cpu));
        let measured: Vec<Option<f64>> = {
            let db = self.db.lock().unwrap();
            rows.iter()
                .map(|r| {
                    db.setting_get(&format!("measured_tps.{}", r.id))
                        .ok()
                        .flatten()
                        .and_then(|v| v.as_f64())
                })
                .collect()
        };
        Ok(rows
            .into_iter()
            .zip(measured)
            .map(|(row, measured_tps)| {
                let info: Option<nova_models::ModelInfo> =
                    serde_json::from_str(&row.meta_json).ok();
                let template = info
                    .as_ref()
                    .and_then(|i| i.chat_template.clone())
                    .unwrap_or_default();
                let plan = info
                    .as_ref()
                    .map(|i| nova_hw::plan_load(mem, i.dims().as_ref(), i.file_size, false));
                let need = plan.as_ref().map(|p| p.required);
                ModelView {
                    fit: plan.as_ref().map(|p| match p.fit {
                        nova_hw::PlanFit::Comfortable => Fit::Comfortable,
                        nova_hw::PlanFit::Tight => Fit::Tight,
                        nova_hw::PlanFit::Risky => Fit::Risky,
                        nova_hw::PlanFit::Impossible => Fit::TooLarge,
                    }),
                    need_bytes: need,
                    thinking: template.contains("enable_thinking") || template.contains("<think>"),
                    tools: template.contains("tools"),
                    engine_ready,
                    measured_tps,
                    row,
                }
            })
            .collect())
    }

    /// Remove from the registry only. NOVA never deletes the user's GGUF file from this call.
    pub fn model_unregister(&self, id: i64) -> NovaResult<()> {
        if self
            .loaded
            .lock()
            .unwrap()
            .as_ref()
            .is_some_and(|l| l.info.model_id == id)
        {
            return Err(NovaError::new(ErrorCode::E_CONFLICT, "model.loaded"));
        }
        self.db.lock().unwrap().model_delete(id)
    }

    // ---------------- load / unload ----------------

    pub fn model_load(&self, id: i64, profile: Profile) -> NovaResult<LoadedInfo> {
        self.unload();
        self.cancel.store(false, Ordering::Relaxed);
        let row = self.db.lock().unwrap().model_get(id)?;
        let info: nova_models::ModelInfo = serde_json::from_str(&row.meta_json)
            .map_err(|_| NovaError::new(ErrorCode::E_VALIDATION, "model.metadata_invalid"))?;
        // The file may have changed since import; re-inspect before trusting metadata.
        let fresh = nova_models::inspect(Path::new(&row.path))?;
        if fresh.file_size != info.file_size {
            return Err(NovaError::new(
                ErrorCode::E_CONFLICT,
                "model.changed_on_disk",
            ));
        }
        let mem = self.mem();
        let plan = nova_hw::plan_load(
            mem,
            fresh.dims().as_ref(),
            fresh.file_size,
            matches!(profile, Profile::MaxQuality),
        );
        let report = plan.describe();
        self.log_load(json!({"event": "plan", "model_id": id, "plan": plan, "text": report}));
        if plan.fit == nova_hw::PlanFit::Impossible {
            return Err(
                NovaError::new(ErrorCode::E_OOM_RISK, "model.weights_exceed_ram")
                    .with_details(report),
            );
        }
        let engine = self.pick_engine()?;
        let threads = match self.setting_i64("engine.threads") {
            n if n >= 1 => (n as u32).min(self.hw.logical_threads.max(1)),
            _ => nova_hw::default_threads(&self.hw),
        };
        let mut plan = plan;
        let cap = self.setting_i64("engine.ctx_max") as u32;
        if plan.ctx > cap {
            plan.ctx = cap.max(512);
        }
        let cfg = EngineConfig {
            exe: PathBuf::from(&engine.path),
            model: PathBuf::from(&row.path),
            ctx: plan.ctx,
            threads,
            batch: plan.batch,
            ubatch: plan.ubatch,
            ready_timeout: Duration::from_secs(300),
        };
        let ctx = plan.ctx;
        self.audit(
            "model_load",
            "intent",
            json!({"model_id": id, "ctx": ctx, "threads": threads, "tier": engine.tier}),
            "pending",
        );
        let t0 = std::time::Instant::now();
        let started = Engine::start(&cfg, &self.cancel);
        let eng = match started {
            Ok(e) => e,
            Err(e) => {
                let e = classify_engine_failure(e, &report);
                self.log_load(json!({"event": "failed", "code": format!("{:?}", e.code),
                    "key": e.message_key, "engine_output": e.details}));
                self.audit(
                    "model_load",
                    "outcome",
                    json!({"model_id": id, "key": e.message_key}),
                    &format!("failed:{:?}", e.code),
                );
                return Err(e);
            }
        };
        let li = LoadedInfo {
            model_id: id,
            ctx,
            threads,
            engine_tag: engine.tag,
            engine_tier: engine.tier,
            load_ms: t0.elapsed().as_millis() as u64,
            plan: Some(plan),
        };
        self.log_load(json!({"event": "loaded", "load_ms": li.load_ms}));
        *self.crashed.lock().unwrap() = None;
        *self.loaded.lock().unwrap() = Some(Loaded {
            engine: eng,
            info: li.clone(),
        });
        self.audit(
            "model_load",
            "outcome",
            json!({"model_id": id, "load_ms": li.load_ms}),
            "ok",
        );
        Ok(li)
    }

    /// Stop any generation, then stop the engine process (frees model RAM). Safe to call repeatedly.
    pub fn unload(&self) {
        self.cancel.store(true, Ordering::Relaxed);
        let taken = self.loaded.lock().unwrap().take();
        if let Some(mut l) = taken {
            l.engine.stop();
            self.audit(
                "model_unload",
                "outcome",
                json!({"model_id": l.info.model_id}),
                "ok",
            );
        }
    }

    pub fn engine_status(&self) -> EngineStatus {
        let mut g = self.loaded.lock().unwrap();
        if let Some(l) = g.as_mut() {
            if let EngineState::Exited { code, stderr_tail } = l.engine.state() {
                let msg = format!("exit {code:?}: {stderr_tail}");
                *self.crashed.lock().unwrap() = Some(msg);
                *g = None;
            }
        }
        EngineStatus {
            loaded: g.as_ref().map(|l| l.info.clone()),
            crashed: self.crashed.lock().unwrap().clone(),
        }
    }

    // ---------------- chat ----------------

    pub fn chat_stop(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    /// Persist the user message, stream the reply (checkpointing to the DB), and finalize. Blocking;
    /// the shell runs it on a worker thread. Partial output is kept when stopped (CHT-004).
    pub fn chat_send(
        &self,
        conv_id: i64,
        text: &str,
        mode: ThinkMode,
        emit: impl FnMut(UiChatEvent),
    ) -> NovaResult<i64> {
        self.chat_send_with(conv_id, text, mode, None, emit)
    }

    /// Like `chat_send`, plus optional UNTRUSTED web content (already wrapped by nova-web; appended to the
    /// request only, never persisted as the user's words) and automatic injection of relevant saved memory notes.
    pub fn chat_send_with(
        &self,
        conv_id: i64,
        text: &str,
        mode: ThinkMode,
        web_block: Option<String>,
        mut emit: impl FnMut(UiChatEvent),
    ) -> NovaResult<i64> {
        if text.trim().is_empty() || text.len() > 200_000 {
            return Err(NovaError::new(ErrorCode::E_VALIDATION, "chat.bad_input"));
        }
        let (model_id, ctx) = {
            let g = self.loaded.lock().unwrap();
            let l = g.as_ref().ok_or_else(|| {
                NovaError::new(ErrorCode::E_ENGINE_UNAVAILABLE, "chat.no_model_loaded")
            })?;
            (l.info.model_id, l.info.ctx)
        };
        let mode_s = match mode {
            ThinkMode::Normal => "normal",
            ThinkMode::Thinking => "thinking",
            ThinkMode::Automatic => "automatic",
        };
        let (history, aid) = {
            let db = self.db.lock().unwrap();
            db.msg_append(conv_id, "user", text, Some(mode_s), Some(model_id), false)?;
            let msgs: Vec<ChatMessage> = db
                .msg_list(conv_id)?
                .into_iter()
                .filter(|m| {
                    matches!(m.role.as_str(), "user" | "assistant" | "system")
                        && !(m.role == "assistant" && m.content.is_empty())
                })
                .map(|m| ChatMessage::new(&m.role, m.content))
                .collect();
            let aid =
                db.msg_append(conv_id, "assistant", "", Some(mode_s), Some(model_id), true)?;
            (msgs, aid)
        };
        self.cancel.store(false, Ordering::Relaxed);
        emit(UiChatEvent::Started { message_id: aid });
        let max_out = (ctx / 4).max(256);
        let mut messages = trim_history(history, (ctx as usize).saturating_sub(max_out as usize));
        if let Some(w) = web_block.filter(|w| !w.is_empty()) {
            if let Some(last) = messages.iter_mut().rev().find(|m| m.role == "user") {
                last.content = format!("{}\n\n{}", last.content, w);
            }
        }
        if let Some(note) = self.memory_context(text) {
            messages.insert(0, ChatMessage::new("system", note));
        }
        let tools = if self
            .db
            .lock()
            .unwrap()
            .setting_get("tools.enabled")
            .ok()
            .flatten()
            .and_then(|v| v.as_bool())
            .unwrap_or(true)
        {
            Some(self.tools_json()).filter(|t| t.as_array().is_some_and(|a| !a.is_empty()))
        } else {
            None
        };
        if tools.is_some() {
            messages.insert(0, ChatMessage::new("system", self.tool_system_prompt()));
        }
        let enable_thinking = match mode {
            ThinkMode::Normal => Some(false),
            ThinkMode::Thinking => Some(true),
            ThinkMode::Automatic => None,
        };
        const MAX_TOOL_ROUNDS: usize = 5;
        let mut aid = aid;
        let mut round = 0usize;
        loop {
            let req = ChatRequest {
                messages: messages.clone(),
                temperature: None,
                max_tokens: Some(max_out),
                enable_thinking,
                tools: if round < MAX_TOOL_ROUNDS {
                    tools.clone()
                } else {
                    None
                },
            };
            let (mut content, mut reasoning) = (String::new(), String::new());
            let mut calls: Vec<nova_engine::ToolCall> = Vec::new();
            let mut cancelled = false;
            let mut since_ckpt = 0usize;
            let result = {
                let guard = self.loaded.lock().unwrap();
                let l = guard.as_ref().ok_or_else(|| {
                    NovaError::new(ErrorCode::E_ENGINE_UNAVAILABLE, "chat.no_model_loaded")
                });
                match l {
                    Err(e) => Err(e),
                    Ok(l) => l.engine.chat_stream(&req, &self.cancel, |ev| match ev {
                        ChatEvent::Token(t) => {
                            content.push_str(&t);
                            since_ckpt += 1;
                            if since_ckpt >= 32 {
                                since_ckpt = 0;
                                let _ = self.db.lock().unwrap().msg_update(
                                    aid,
                                    &content,
                                    Some(&reasoning)
                                        .filter(|r| !r.is_empty())
                                        .map(|s| s.as_str()),
                                    true,
                                    MsgStats::default(),
                                );
                            }
                            emit(UiChatEvent::Token { text: t });
                        }
                        ChatEvent::Reasoning(t) => {
                            reasoning.push_str(&t);
                            emit(UiChatEvent::Reasoning { text: t });
                        }
                        ChatEvent::ToolCalls(c) => calls = c,
                        ChatEvent::Cancelled => cancelled = true,
                        ChatEvent::Done(_) => {}
                    }),
                }
            };
            let rs = Some(reasoning.as_str()).filter(|r| !r.is_empty());
            match result {
                Ok(st) => {
                    let partial = cancelled;
                    self.db.lock().unwrap().msg_update(
                        aid,
                        &content,
                        rs,
                        partial,
                        MsgStats {
                            tokens_in: st.prompt_tokens.map(|v| v as i64),
                            tokens_out: st.completion_tokens.map(|v| v as i64),
                            tps: st.tokens_per_second,
                        },
                    )?;
                    if !calls.is_empty() && !cancelled && round < MAX_TOOL_ROUNDS {
                        // Real tool round: execute, persist visible tool cards, feed results back, ask the model again.
                        emit(UiChatEvent::Finished {
                            message_id: aid,
                            partial: false,
                            tokens_out: st.completion_tokens,
                            tps: st.tokens_per_second,
                        });
                        let mut am = ChatMessage::new("assistant", content.clone());
                        am.tool_calls = Some(serde_json::Value::Array(
                            calls
                                .iter()
                                .map(|c| json!({"id": c.id, "type": "function", "function": {"name": c.name, "arguments": c.arguments}}))
                                .collect(),
                        ));
                        messages.push(am);
                        for c in &calls {
                            let out = match tools::parse_args(&c.arguments) {
                                Ok(args) => self.tool_execute(&c.name, &args),
                                Err(m) => tools::ToolOutcome::error_result(m),
                            };
                            let card = json!({"name": c.name, "arguments": c.arguments, "ok": out.ok, "result": out.result,
                                              "approval": out.approval});
                            let _ = self.db.lock().unwrap().msg_append(
                                conv_id,
                                "tool",
                                &card.to_string(),
                                Some(mode_s),
                                Some(model_id),
                                false,
                            );
                            emit(UiChatEvent::Tool {
                                name: c.name.clone(),
                                ok: out.ok,
                                result: out.result.clone(),
                                approval: out.approval.clone(),
                            });
                            let mut tm = ChatMessage::new("tool", out.for_model());
                            tm.tool_call_id = Some(c.id.clone());
                            messages.push(tm);
                        }
                        round += 1;
                        if self.cancel.load(Ordering::Relaxed) {
                            return Ok(aid);
                        }
                        aid = self.db.lock().unwrap().msg_append(
                            conv_id,
                            "assistant",
                            "",
                            Some(mode_s),
                            Some(model_id),
                            true,
                        )?;
                        emit(UiChatEvent::Started { message_id: aid });
                        continue;
                    }
                    if let Some(tps) = st.tokens_per_second.filter(|t| t.is_finite() && !partial) {
                        let _ = self
                            .db
                            .lock()
                            .unwrap()
                            .setting_set(&format!("measured_tps.{model_id}"), &json!(tps));
                    }
                    emit(UiChatEvent::Finished {
                        message_id: aid,
                        partial,
                        tokens_out: st.completion_tokens,
                        tps: st.tokens_per_second,
                    });
                    return Ok(aid);
                }
                Err(e) => {
                    let _ = self.db.lock().unwrap().msg_update(
                        aid,
                        &content,
                        rs,
                        true,
                        MsgStats::default(),
                    );
                    emit(UiChatEvent::Failed {
                        message_id: aid,
                        code: e.code,
                        message_key: e.message_key.clone(),
                    });
                    return Err(e);
                }
            }
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        self.unload();
    }
}

#[cfg(test)]
mod features_tests;
#[cfg(test)]
mod tests;
