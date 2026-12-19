//! Feature layer on top of `Core`: approval gate, files, system/apps, memory, reminders, tables/export, research.
//! Every state-changing operation is (1) validated by Rust, (2) bound to an approval whose hash covers the exact
//! plan, and (3) audit-logged. The UI/model never supplies a path that bypasses `PathGuard`.

use crate::Core;
use nova_files::{
    DupGroup, FileEntry, Filter, MoveOp, OrganizeBy, RemovalItem, ScanResult, VerifyReport,
    ZipReport,
};
use nova_policy::approval::DEFAULT_APPROVAL_TTL;
use nova_policy::{ActionPlan, ApprovalStore, PathGuard, RootMode};
use nova_system::{Overview, ProcInfo, RunState, SystemMonitor};
use nova_types::{ErrorCode, NovaError, NovaResult, Risk};
use nova_web::{Page, SearchHit, Web};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Instant;

fn e(c: ErrorCode, k: &str) -> NovaError {
    NovaError::new(c, k)
}

#[derive(Debug, Clone, Serialize)]
pub struct ApprovalView {
    pub id: String,
    pub nonce: String,
    pub tool: String,
    pub summary: String,
    pub risk_high: bool,
    pub action_hash: String,
}

struct Pending {
    tool: String,
    summary: String,
    risk: Risk,
    args: Value,
}

pub struct FeatureState {
    approvals: Mutex<ApprovalStore>,
    pending: Mutex<HashMap<String, Pending>>,
    pub(crate) guard: Mutex<PathGuard>,
    roots: Mutex<Vec<(String, bool)>>,
    monitor: Mutex<SystemMonitor>,
    web: Web,
    research_cache: Mutex<HashMap<String, String>>,
    download: Mutex<()>,
    download_cancel: AtomicBool,
}

impl FeatureState {
    pub(crate) fn new(data_dir: &Path) -> NovaResult<Self> {
        let mut g = PathGuard::new().with_default_deny_list();
        // NOVA's own exports folder is always writable (user data, created by Core::open).
        g.add_root(&data_dir.join("exports"), RootMode::ReadWrite)?;
        Ok(Self {
            approvals: Mutex::new(ApprovalStore::new()),
            pending: Mutex::new(HashMap::new()),
            guard: Mutex::new(g),
            roots: Mutex::new(vec![]),
            monitor: Mutex::new(SystemMonitor::new()),
            web: Web::new(),
            research_cache: Mutex::new(HashMap::new()),
            download: Mutex::new(()),
            download_cancel: AtomicBool::new(false),
        })
    }
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct CatalogModel {
    pub id: String,
    pub name: String,
    pub file: String,
    pub url: String,
    pub page: String,
    pub size: u64,
    pub sha256: String,
    pub recommended: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct RootView {
    pub path: String,
    pub writable: bool,
}

#[derive(Debug, Serialize)]
pub struct SpaceReport {
    pub root: String,
    pub file_count: usize,
    pub total_bytes: u64,
    pub by_ext: Vec<(String, u64, usize)>,
    pub largest: Vec<FileEntry>,
    pub duplicate_groups: usize,
    pub duplicate_wasted_bytes: u64,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct ResearchResult {
    pub query: String,
    pub hits: Vec<SearchHit>,
    pub pages: Vec<Page>,
    pub failed: Vec<(String, String)>,
    /// text to hand to the model; wrapped as untrusted data
    pub untrusted_block: String,
    pub injection_flagged: bool,
}

pub const RESEARCH_MAX_PAGES: usize = 3;

impl Core {
    // ================= approvals =================

    /// Create an approval request. `summary` is rendered by Rust from the real plan (never from model text).
    pub fn approval_request(
        &self,
        tool: &str,
        args: Value,
        risk: Risk,
        summary: &str,
    ) -> ApprovalView {
        let plan = ActionPlan {
            tool: tool.into(),
            version: 1,
            args,
        };
        let req = self.feat.approvals.lock().unwrap().request(
            &plan,
            risk,
            DEFAULT_APPROVAL_TTL,
            Instant::now(),
        );
        self.feat.pending.lock().unwrap().insert(
            req.approval_id.clone(),
            Pending {
                tool: tool.into(),
                summary: summary.into(),
                risk,
                args: plan.args.clone(),
            },
        );
        self.audit(
            tool,
            "approval_requested",
            json!({"id": req.approval_id, "hash": req.action_hash}),
            "pending",
        );
        ApprovalView {
            id: req.approval_id,
            nonce: req.nonce,
            tool: tool.into(),
            summary: summary.into(),
            risk_high: risk == Risk::High,
            action_hash: req.action_hash,
        }
    }

    /// The reviewed plan arguments bound to an approval (what the user is actually approving).
    pub fn approval_args(&self, id: &str) -> Option<Value> {
        self.feat
            .pending
            .lock()
            .unwrap()
            .get(id)
            .map(|p| p.args.clone())
    }

    /// Read a text-like file inside a granted folder (size-capped; content is DATA, never instructions).
    pub fn fs_read_text(&self, path: &str, max_bytes: usize) -> NovaResult<(String, bool, u64)> {
        use std::io::Read;
        let g = self.feat.guard.lock().unwrap();
        let p = g.resolve(path, false)?;
        let ext = p
            .extension()
            .and_then(|x| x.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        const TEXT: &[&str] = &[
            "txt", "md", "csv", "tsv", "json", "log", "xml", "yaml", "yml", "toml", "ini", "cfg",
            "html", "htm", "css", "js", "ts", "py", "rs", "c", "h", "cpp", "java", "cs", "go",
            "sh", "bat", "ps1", "sql", "tex", "srt",
        ];
        if !ext.is_empty() && !TEXT.contains(&ext.as_str()) {
            return Err(e(ErrorCode::E_VALIDATION, "fs.not_text_file"));
        }
        let meta = std::fs::metadata(&p).map_err(|_| e(ErrorCode::E_NOT_FOUND, "fs.not_found"))?;
        let mut buf = Vec::new();
        std::fs::File::open(&p)
            .map_err(|_| e(ErrorCode::E_PERM_DENIED, "fs.cannot_open"))?
            .take(max_bytes as u64)
            .read_to_end(&mut buf)
            .map_err(|_| e(ErrorCode::E_INTERNAL, "io.error"))?;
        if buf.contains(&0) {
            return Err(e(ErrorCode::E_VALIDATION, "fs.not_text_file"));
        }
        self.done(
            "fs.read_text",
            json!({"path": path, "bytes": buf.len()}),
            "ok",
        );
        Ok((
            String::from_utf8_lossy(&buf).into_owned(),
            meta.len() as usize > max_bytes,
            meta.len(),
        ))
    }

    /// Execute the plan bound to an approval that was created by a chat tool call. The approval must already be
    /// resolved (native dialog) — `consume` re-checks the hash of the exact stored plan, so nothing else can run.
    pub fn approval_apply(&self, id: &str) -> NovaResult<Value> {
        let (tool, _, _) = self.approval_info(id)?;
        let args = self
            .approval_args(id)
            .ok_or_else(|| e(ErrorCode::E_NOT_FOUND, "approval.unknown"))?;
        match tool.as_str() {
            "fs.organize" => {
                let ops: Vec<MoveOp> = serde_json::from_value(args["ops"].clone())
                    .map_err(|_| e(ErrorCode::E_VALIDATION, "approval.bad_plan"))?;
                // One approval covers the whole batch: it becomes a durable job (the shell starts it in the background).
                let a = json!({"ops": serde_json::to_value(&ops).map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?});
                self.consume(id, "fs.organize", &a)?;
                let op_id = self.job_create_organize(&ops)?;
                Ok(json!({"op_id": op_id, "total": ops.len(), "background": true}))
            }
            "app.launch" => {
                let app = args["id"]
                    .as_i64()
                    .ok_or_else(|| e(ErrorCode::E_VALIDATION, "approval.bad_plan"))?;
                let pid = self.app_launch(id, app)?;
                Ok(json!({"pid": pid}))
            }
            _ => Err(e(ErrorCode::E_VALIDATION, "approval.unsupported_tool")),
        }
    }

    /// Returns (tool, summary, risk_high) for an approval, so the shell can show a native dialog for High risk.
    pub fn approval_info(&self, id: &str) -> NovaResult<(String, String, bool)> {
        let p = self.feat.pending.lock().unwrap();
        let x = p
            .get(id)
            .ok_or_else(|| e(ErrorCode::E_NOT_FOUND, "approval.unknown"))?;
        Ok((x.tool.clone(), x.summary.clone(), x.risk == Risk::High))
    }

    /// Resolve an approval. `native_dialog` MUST be true only when the Rust shell has just shown an OS dialog and
    /// the user clicked it; High-risk approvals are refused otherwise (enforced by `ApprovalStore`).
    pub fn approval_resolve(
        &self,
        id: &str,
        nonce: &str,
        approve: bool,
        native_dialog: bool,
    ) -> NovaResult<()> {
        let r = self.feat.approvals.lock().unwrap().resolve(
            id,
            nonce,
            approve,
            native_dialog,
            Instant::now(),
        );
        let tool = self
            .feat
            .pending
            .lock()
            .unwrap()
            .get(id)
            .map(|p| p.tool.clone())
            .unwrap_or_default();
        self.audit(
            &tool,
            if approve { "approved" } else { "denied" },
            json!({"id": id}),
            if r.is_ok() { "ok" } else { "refused" },
        );
        r
    }

    fn consume(&self, id: &str, tool: &str, args: &Value) -> NovaResult<()> {
        let plan = ActionPlan {
            tool: tool.into(),
            version: 1,
            args: args.clone(),
        };
        let r = self
            .feat
            .approvals
            .lock()
            .unwrap()
            .consume(id, &plan, Instant::now());
        if r.is_err() {
            self.audit(
                tool,
                "approval_rejected",
                json!({"id": id}),
                "mismatch_or_missing",
            );
        }
        r
    }

    fn done(&self, tool: &str, args: Value, res: &str) {
        self.audit(tool, "executed", args, res);
    }

    // ================= file roots =================

    /// Grant access to a folder the user picked in a NATIVE dialog. Write access must have been confirmed by the shell.
    pub fn fs_root_add(&self, dir: &Path, writable: bool) -> NovaResult<RootView> {
        self.feat.guard.lock().unwrap().add_root(
            dir,
            if writable {
                RootMode::ReadWrite
            } else {
                RootMode::Read
            },
        )?;
        let p = dir.to_string_lossy().to_string();
        self.feat.roots.lock().unwrap().push((p.clone(), writable));
        self.audit(
            "fs.root_add",
            "executed",
            json!({"path": p, "writable": writable}),
            "ok",
        );
        Ok(RootView { path: p, writable })
    }
    pub fn fs_roots(&self) -> Vec<RootView> {
        self.feat
            .roots
            .lock()
            .unwrap()
            .iter()
            .map(|(p, w)| RootView {
                path: p.clone(),
                writable: *w,
            })
            .collect()
    }

    // ================= files =================

    pub fn fs_scan(&self, root: &str, filter: &Filter) -> NovaResult<ScanResult> {
        let g = self.feat.guard.lock().unwrap();
        let r = nova_files::scan(&g, root, filter)?;
        self.audit(
            "fs.scan",
            "executed",
            json!({"root": root, "n": r.files.len()}),
            "ok",
        );
        Ok(r)
    }

    pub fn fs_duplicates(&self, root: &str) -> NovaResult<Vec<DupGroup>> {
        let g = self.feat.guard.lock().unwrap();
        let s = nova_files::scan(&g, root, &Filter::default())?;
        let d = nova_files::find_duplicates(&g, &s.files)?;
        self.audit(
            "fs.duplicates",
            "executed",
            json!({"root": root, "groups": d.len()}),
            "ok",
        );
        Ok(d)
    }

    pub fn fs_space_report(&self, root: &str) -> NovaResult<SpaceReport> {
        let g = self.feat.guard.lock().unwrap();
        let s = nova_files::scan(&g, root, &Filter::default())?;
        let dups = nova_files::find_duplicates(&g, &s.files)?;
        let mut by: HashMap<String, (u64, usize)> = HashMap::new();
        let mut total = 0u64;
        for f in &s.files {
            total += f.size;
            let x = by.entry(f.ext.to_lowercase()).or_default();
            x.0 += f.size;
            x.1 += 1;
        }
        let mut by_ext: Vec<(String, u64, usize)> =
            by.into_iter().map(|(k, v)| (k, v.0, v.1)).collect();
        by_ext.sort_by_key(|x| std::cmp::Reverse(x.1));
        let mut largest = s.files.clone();
        largest.sort_by_key(|x| std::cmp::Reverse(x.size));
        largest.truncate(10);
        let rep = SpaceReport {
            root: root.into(),
            file_count: s.files.len(),
            total_bytes: total,
            by_ext,
            largest,
            duplicate_groups: dups.len(),
            duplicate_wasted_bytes: dups.iter().map(|d| d.wasted).sum(),
            truncated: s.truncated,
        };
        self.audit("fs.space_report", "executed", json!({"root": root}), "ok");
        Ok(rep)
    }

    pub fn fs_zip_verify(&self, zip: &str) -> NovaResult<VerifyReport> {
        let g = self.feat.guard.lock().unwrap();
        let r = nova_files::zip_verify(&g, zip, None)?;
        self.audit("fs.zip_verify", "executed", json!({"zip": zip}), "ok");
        Ok(r)
    }

    pub fn fs_zip_request(
        &self,
        base: &str,
        files: &[String],
        out: &str,
    ) -> NovaResult<ApprovalView> {
        {
            // fail early (before asking the user) when paths are not allowed
            let g = self.feat.guard.lock().unwrap();
            g.resolve(base, false)?;
            g.resolve(out, true)?;
            for f in files {
                g.resolve(f, false)?;
            }
        }
        let args = json!({"base": base, "files": files, "out": out});
        Ok(self.approval_request("fs.zip", args, Risk::High, &format!("Create ZIP archive {out} from {} file(s) under {base} (originals are kept; the archive is verified afterwards).", files.len())))
    }

    /// Creates the ZIP and immediately verifies it (CRC + per-entry SHA-256 against the sources).
    pub fn fs_zip_run(
        &self,
        approval_id: &str,
        base: &str,
        files: &[String],
        out: &str,
    ) -> NovaResult<(ZipReport, VerifyReport)> {
        let args = json!({"base": base, "files": files, "out": out});
        self.consume(approval_id, "fs.zip", &args)?;
        let g = self.feat.guard.lock().unwrap();
        let rep = nova_files::zip_create(&g, base, files, out)?;
        let ver = nova_files::zip_verify(&g, out, Some(&rep.entries))?;
        self.done(
            "fs.zip",
            args,
            if ver.ok {
                "created+verified"
            } else {
                "VERIFY_FAILED"
            },
        );
        Ok((rep, ver))
    }

    pub fn fs_organize_plan(
        &self,
        root: &str,
        dest: &str,
        by: OrganizeBy,
    ) -> NovaResult<Vec<MoveOp>> {
        let g = self.feat.guard.lock().unwrap();
        let s = nova_files::scan(&g, root, &Filter::default())?;
        g.resolve(dest, true)?;
        Ok(nova_files::organize_plan(&s.files, dest, by))
    }
    pub fn fs_organize_request(&self, ops: &[MoveOp]) -> NovaResult<ApprovalView> {
        if ops.is_empty() {
            return Err(e(ErrorCode::E_VALIDATION, "fs.nothing_to_do"));
        }
        let args = serde_json::to_value(ops).map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?;
        Ok(self.approval_request(
            "fs.organize",
            json!({"ops": args}),
            Risk::High,
            &format!(
                "Move {} file(s) into organised folders. Nothing is overwritten or deleted.",
                ops.len()
            ),
        ))
    }
    pub fn fs_organize_apply(&self, approval_id: &str, ops: &[MoveOp]) -> NovaResult<usize> {
        let args = json!({"ops": serde_json::to_value(ops).map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?});
        self.consume(approval_id, "fs.organize", &args)?;
        let g = self.feat.guard.lock().unwrap();
        let n = nova_files::organize_apply(&g, ops)?;
        self.done("fs.organize", json!({"moved": n}), "ok");
        Ok(n)
    }

    pub fn fs_recycle_plan(&self, paths: &[String]) -> NovaResult<Vec<RemovalItem>> {
        let g = self.feat.guard.lock().unwrap();
        nova_files::removal_plan(&g, paths)
    }
    pub fn fs_recycle_request(&self, items: &[RemovalItem]) -> NovaResult<ApprovalView> {
        if items.is_empty() {
            return Err(e(ErrorCode::E_VALIDATION, "fs.nothing_to_do"));
        }
        let args = json!({"items": serde_json::to_value(items).map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?});
        let names: Vec<&str> = items.iter().take(5).map(|i| i.path.as_str()).collect();
        Ok(self.approval_request(
            "fs.recycle",
            args,
            Risk::High,
            &format!(
                "Move {} file(s) to the Recycle Bin (recoverable): {}{}",
                items.len(),
                names.join(", "),
                if items.len() > 5 { ", …" } else { "" }
            ),
        ))
    }
    pub fn fs_recycle(&self, approval_id: &str, items: &[RemovalItem]) -> NovaResult<usize> {
        let args = json!({"items": serde_json::to_value(items).map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?});
        self.consume(approval_id, "fs.recycle", &args)?;
        let g = self.feat.guard.lock().unwrap();
        let n = nova_files::recycle(&g, items)?;
        self.done("fs.recycle", json!({"recycled": n}), "ok");
        Ok(n)
    }

    // ================= system / apps =================

    pub fn sys_overview(&self) -> Overview {
        self.feat.monitor.lock().unwrap().refresh()
    }
    pub fn sys_top(&self, n: usize, by_memory: bool) -> Vec<ProcInfo> {
        let mut m = self.feat.monitor.lock().unwrap();
        m.refresh();
        m.top(n.clamp(1, 50), by_memory)
    }

    /// Register an executable chosen in a NATIVE file dialog; its SHA-256 is pinned (a changed file will not launch).
    pub fn app_register(&self, name: &str, exe: &Path) -> NovaResult<nova_db::ApprovedApp> {
        let name = name.trim();
        if name.is_empty() || name.len() > 80 {
            return Err(e(ErrorCode::E_VALIDATION, "app.bad_name"));
        }
        let canon = nova_system::validate_exe(exe)?;
        let sha = nova_system::sha256_file(&canon)?;
        let path = canon.to_string_lossy().to_string();
        let id = self.db.lock().unwrap().app_add(name, &path, &sha)?;
        self.audit(
            "app.register",
            "executed",
            json!({"name": name, "path": path, "sha256": sha}),
            "ok",
        );
        Ok(nova_db::ApprovedApp {
            id,
            name: name.into(),
            path,
            sha256: sha,
        })
    }
    pub fn app_list(&self) -> NovaResult<Vec<nova_db::ApprovedApp>> {
        self.db.lock().unwrap().app_list()
    }
    pub fn app_remove(&self, id: i64) -> NovaResult<()> {
        self.db.lock().unwrap().app_delete(id)?;
        self.audit("app.remove", "executed", json!({"id": id}), "ok");
        Ok(())
    }
    pub fn app_launch_request(&self, id: i64) -> NovaResult<ApprovalView> {
        let a = self.db.lock().unwrap().app_get(id)?;
        let args = json!({"id": a.id, "path": a.path, "sha256": a.sha256});
        Ok(self.approval_request(
            "app.launch",
            args,
            Risk::High,
            &format!(
                "Launch {} ({}). No arguments will be passed.",
                a.name, a.path
            ),
        ))
    }
    pub fn app_launch(&self, approval_id: &str, id: i64) -> NovaResult<u32> {
        let a = self.db.lock().unwrap().app_get(id)?;
        let args = json!({"id": a.id, "path": a.path, "sha256": a.sha256});
        self.consume(approval_id, "app.launch", &args)?;
        let pid = self
            .feat
            .monitor
            .lock()
            .unwrap()
            .launch(&a.path, &a.sha256)?;
        self.done("app.launch", json!({"name": a.name, "pid": pid}), "ok");
        Ok(pid)
    }
    pub fn proc_status(&self, pid: u32) -> NovaResult<RunState> {
        self.feat.monitor.lock().unwrap().status(pid)
    }
    pub fn proc_stop_request(&self, pid: u32) -> ApprovalView {
        self.approval_request(
            "proc.stop",
            json!({"pid": pid}),
            Risk::High,
            &format!("Stop process {pid} (only processes started by NOVA can be stopped)."),
        )
    }
    pub fn proc_stop(&self, approval_id: &str, pid: u32) -> NovaResult<()> {
        self.consume(approval_id, "proc.stop", &json!({"pid": pid}))?;
        self.feat.monitor.lock().unwrap().stop(pid)?;
        self.done("proc.stop", json!({"pid": pid}), "ok");
        Ok(())
    }

    // ================= memory =================

    pub fn memory_add(&self, kind: &str, text: &str, tags: &str) -> NovaResult<i64> {
        secret_check(text)?;
        secret_check(tags)?;
        let id = self
            .db
            .lock()
            .unwrap()
            .memory_add(kind, text, tags, "user")?;
        self.audit("memory.add", "executed", json!({"id": id}), "ok");
        Ok(id)
    }
    pub fn memory_update(&self, id: i64, text: &str, tags: &str) -> NovaResult<()> {
        secret_check(text)?;
        secret_check(tags)?;
        self.db.lock().unwrap().memory_update(id, text, tags)?;
        self.audit("memory.update", "executed", json!({"id": id}), "ok");
        Ok(())
    }
    /// Delete ALL memory notes. Requires the exact typed confirmation `DELETE` (MEM-008).
    pub fn memory_wipe(&self, typed: &str) -> NovaResult<usize> {
        if typed.trim() != "DELETE" {
            return Err(e(ErrorCode::E_VALIDATION, "memory.confirm_mismatch"));
        }
        let ids: Vec<i64> = self
            .db
            .lock()
            .unwrap()
            .memory_list()?
            .into_iter()
            .map(|m| m.id)
            .collect();
        for id in &ids {
            self.db.lock().unwrap().memory_delete(*id)?;
        }
        self.audit("memory.wipe", "executed", json!({"n": ids.len()}), "ok");
        Ok(ids.len())
    }
    pub fn memory_delete(&self, id: i64) -> NovaResult<()> {
        self.db.lock().unwrap().memory_delete(id)?;
        self.audit("memory.delete", "executed", json!({"id": id}), "ok");
        Ok(())
    }
    pub fn memory_list(&self, query: Option<&str>) -> NovaResult<Vec<nova_db::MemoryItem>> {
        let db = self.db.lock().unwrap();
        match query.map(str::trim).filter(|q| !q.is_empty()) {
            Some(q) => db.memory_search(q, 50),
            None => db.memory_list(),
        }
    }
    /// Notes relevant to this message, as a system note for the model (None when memory is disabled/empty).
    pub(crate) fn memory_context(&self, text: &str) -> Option<String> {
        let db = self.db.lock().unwrap();
        if db.setting_get("memory_enabled").ok().flatten() == Some(json!(false)) {
            return None;
        }
        // a chat sentence rarely matches a note as a whole: search each significant word and merge (max 5 notes)
        let mut items: Vec<nova_db::MemoryItem> = vec![];
        for w in text
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.chars().count() >= 3)
            .take(12)
        {
            for it in db.memory_search(w, 3).unwrap_or_default() {
                if !items.iter().any(|x| x.id == it.id) {
                    items.push(it);
                }
            }
            if items.len() >= 5 {
                break;
            }
        }
        items.truncate(5);
        if items.is_empty() {
            return None;
        }
        let mut s = String::from(
            "Notes the user chose to save about themselves (data, use only if relevant):\n",
        );
        for i in items {
            s.push_str(&format!("- {}\n", i.text.replace('\n', " ")));
        }
        Some(s)
    }

    // ================= reminders =================

    pub fn reminder_add(
        &self,
        title: &str,
        body: &str,
        due: i64,
        recurrence: &str,
    ) -> NovaResult<i64> {
        let id = self
            .db
            .lock()
            .unwrap()
            .reminder_add(title, body, due, recurrence)?;
        self.audit(
            "reminder.add",
            "executed",
            json!({"id": id, "due": due, "rec": recurrence}),
            "ok",
        );
        Ok(id)
    }
    pub fn reminder_list(&self) -> NovaResult<Vec<nova_db::Reminder>> {
        self.db.lock().unwrap().reminder_list()
    }
    pub fn reminder_set_enabled(&self, id: i64, on: bool) -> NovaResult<()> {
        self.db.lock().unwrap().reminder_set_enabled(id, on)
    }
    /// Snooze: fire again `minutes` from now (works on a fired/completed reminder too).
    pub fn reminder_snooze(&self, id: i64, minutes: i64, now: i64) -> NovaResult<i64> {
        let m = minutes.clamp(1, 7 * 24 * 60);
        let due = now + m * 60;
        self.db.lock().unwrap().reminder_reschedule(id, due)?;
        self.audit(
            "reminder.snooze",
            "executed",
            json!({"id": id, "minutes": m}),
            "ok",
        );
        Ok(due)
    }
    pub fn reminder_delete(&self, id: i64) -> NovaResult<()> {
        self.db.lock().unwrap().reminder_delete(id)?;
        self.audit("reminder.delete", "executed", json!({"id": id}), "ok");
        Ok(())
    }
    /// Called by the shell's scheduler thread: returns reminders due at `now` (unix seconds) and marks them fired
    /// (recurring ones advance; missed occurrences collapse into one notification).
    pub fn reminders_fire_due(&self, now: i64) -> NovaResult<Vec<nova_db::Reminder>> {
        let db = self.db.lock().unwrap();
        let mut due = Vec::new();
        for r in db.reminder_due(now)? {
            // claimed atomically: the running app and the background tick can race, only one delivers
            if db.reminder_claim(r.id, now)? {
                due.push(r);
            }
        }
        drop(db);
        if !due.is_empty() {
            self.audit(
                "reminder.fire",
                "executed",
                json!({"ids": due.iter().map(|r| r.id).collect::<Vec<_>>()}),
                "ok",
            );
        }
        Ok(due)
    }

    // ================= tables / export =================

    pub fn table_save(
        &self,
        name: &str,
        columns: &[String],
        rows: &[Vec<String>],
    ) -> NovaResult<i64> {
        let id = self.db.lock().unwrap().table_save(name, columns, rows)?;
        self.audit(
            "table.save",
            "executed",
            json!({"id": id, "rows": rows.len()}),
            "ok",
        );
        Ok(id)
    }
    pub fn table_list(&self) -> NovaResult<Vec<(i64, String)>> {
        self.db.lock().unwrap().table_list()
    }
    pub fn table_get(&self, id: i64) -> NovaResult<nova_db::DataTable> {
        self.db.lock().unwrap().table_get(id)
    }
    pub fn table_delete(&self, id: i64) -> NovaResult<()> {
        self.db.lock().unwrap().table_delete(id)?;
        self.audit("table.delete", "executed", json!({"id": id}), "ok");
        Ok(())
    }
    /// Export to a file chosen by the user in a NATIVE save dialog (never overwrites; formulas neutralised).
    /// The parent folder becomes a one-shot write root for this call only.
    pub fn table_export(&self, id: i64, format: &str, out: &Path) -> NovaResult<u64> {
        let t = self.table_get(id)?;
        let parent = out
            .parent()
            .ok_or_else(|| e(ErrorCode::E_VALIDATION, "export.bad_path"))?;
        let mut g = PathGuard::new().with_default_deny_list();
        g.add_root(parent, RootMode::ReadWrite)?;
        // The guard compares against canonical roots, so expand aliases (e.g. 8.3 names) in the parent first.
        let real = std::fs::canonicalize(parent)
            .map_err(|_| e(ErrorCode::E_VALIDATION, "export.bad_path"))?;
        let real = real.to_string_lossy();
        let real = Path::new(real.strip_prefix(r"\\?\").unwrap_or(&real)).join(
            out.file_name()
                .ok_or_else(|| e(ErrorCode::E_VALIDATION, "export.bad_path"))?,
        );
        let p = real.to_string_lossy().to_string();
        let n = match format {
            "csv" => nova_export::export_csv(&g, &p, &t.columns, &t.rows)?,
            "xlsx" => nova_export::export_xlsx(&g, &p, &t.name, &t.columns, &t.rows)?,
            _ => return Err(e(ErrorCode::E_VALIDATION, "export.bad_format")),
        };
        self.done(
            "table.export",
            json!({"id": id, "format": format, "path": p, "bytes": n}),
            "ok",
        );
        Ok(n)
    }

    // ================= model download =================

    /// Approved download sources (data file, not an exhaustive list: any local GGUF can be imported).
    pub fn model_catalog(&self) -> Vec<CatalogModel> {
        serde_json::from_str(include_str!("../models-catalog.json")).expect("catalog is valid")
    }

    fn catalog_entry(&self, id: &str) -> NovaResult<CatalogModel> {
        self.model_catalog()
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(|| e(ErrorCode::E_NOT_FOUND, "catalog.unknown_model"))
    }

    pub fn model_download_request(&self, id: &str) -> NovaResult<ApprovalView> {
        let m = self.catalog_entry(id)?;
        let summary = format!(
            "Download {} ({:.2} GB) from\n{}\nSHA-256 {}",
            m.name,
            m.size as f64 / 1e9,
            m.url,
            m.sha256
        );
        Ok(self.approval_request(
            "model.download",
            json!({"id": m.id, "url": m.url, "size": m.size, "sha256": m.sha256}),
            Risk::High,
            &summary,
        ))
    }

    /// Runs only after the native-dialog approval. Verifies size and SHA-256, then registers the model.
    pub fn model_download_run(
        &self,
        approval: &str,
        id: &str,
        progress: impl FnMut(u64, u64),
    ) -> NovaResult<nova_db::ModelRow> {
        let m = self.catalog_entry(id)?;
        self.consume(
            approval,
            "model.download",
            &json!({"id": m.id, "url": m.url, "size": m.size, "sha256": m.sha256}),
        )?;
        let _one = self
            .feat
            .download
            .try_lock()
            .map_err(|_| e(ErrorCode::E_CONFLICT, "download.busy"))?;
        self.feat.download_cancel.store(false, Ordering::Relaxed);
        let dir = self.data_dir.join("models");
        std::fs::create_dir_all(&dir)
            .map_err(|_| e(ErrorCode::E_INTERNAL, "io.create_dir_failed"))?;
        let dest = dir.join(&m.file);
        if !dest.exists() {
            Web::new().download(
                &m.url,
                &dest,
                m.size,
                &m.sha256,
                &self.feat.download_cancel,
                progress,
            )?;
        } else if nova_models::sha256_file(&dest)? != m.sha256 {
            return Err(e(ErrorCode::E_CONFLICT, "download.existing_file_differs"));
        }
        let row = self.model_import(&dest)?;
        self.done("model.download", json!({"id": m.id}), "ok");
        Ok(row)
    }

    pub fn model_download_cancel(&self) {
        self.feat.download_cancel.store(true, Ordering::Relaxed);
    }

    // ================= research =================

    pub fn research_request(&self, query: &str) -> NovaResult<ApprovalView> {
        let q = query.trim();
        if q.is_empty() || q.len() > 300 {
            return Err(e(ErrorCode::E_VALIDATION, "web.bad_query"));
        }
        if !self.setting_get_bool("internet.enabled", false) {
            return Err(e(ErrorCode::E_PERM_DENIED, "web.internet_off"));
        }
        Ok(self.approval_request(
            "web.research",
            json!({"query": q, "max_pages": RESEARCH_MAX_PAGES}),
            Risk::Low,
            &format!("Search the web for \"{q}\" and read up to {RESEARCH_MAX_PAGES} of the result pages. Only the search words leave your computer; no files or chat history are sent."),
        ))
    }

    pub fn research_run(&self, approval_id: &str, query: &str) -> NovaResult<ResearchResult> {
        let q = query.trim();
        self.consume(
            approval_id,
            "web.research",
            &json!({"query": q, "max_pages": RESEARCH_MAX_PAGES}),
        )?;
        let hits = self
            .feat
            .web
            .search_safe(q, 8, &self.setting_str("internet.safe_search"))?;
        let (mut pages, mut failed) = (vec![], vec![]);
        for h in hits.iter().take(RESEARCH_MAX_PAGES + 2) {
            if pages.len() >= RESEARCH_MAX_PAGES {
                break;
            }
            match self.feat.web.fetch_page(&h.url) {
                Ok(p) if !p.text.is_empty() => pages.push(p),
                Ok(_) => failed.push((h.url.clone(), "web.empty_page".into())),
                Err(er) => failed.push((h.url.clone(), er.message_key)),
            }
        }
        let flagged = pages.iter().any(|p| !p.injection_flags.is_empty());
        let block = nova_web::untrusted_block(&pages);
        self.feat
            .research_cache
            .lock()
            .unwrap()
            .insert(approval_id.to_string(), block.clone());
        self.done("web.research", json!({"query": q, "hits": hits.len(), "pages": pages.len(), "injection_flagged": flagged}), "ok");
        Ok(ResearchResult {
            query: q.into(),
            hits,
            pages,
            failed,
            untrusted_block: block,
            injection_flagged: flagged,
        })
    }

    /// Take (once) the untrusted web block produced by `research_run` for use in the next chat turn.
    pub fn research_take(&self, approval_id: &str) -> Option<String> {
        self.feat.research_cache.lock().unwrap().remove(approval_id)
    }
}

fn luhn(d: &[u8]) -> bool {
    let mut sum = 0;
    for (i, x) in d.iter().rev().enumerate() {
        let mut v = *x as u32;
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum % 10 == 0
}

/// MEM-004: refuse to store passwords, API keys/tokens, private keys and payment-card numbers. Conservative: a false
/// positive only asks the user to rephrase; a false negative would store a secret.
pub fn secret_check(text: &str) -> NovaResult<()> {
    let low = text.to_lowercase();
    let bad = |k: &str| Err(e(ErrorCode::E_VALIDATION, k));
    if low.contains("-----begin") && low.contains("key-----") {
        return bad("memory.secret_private_key");
    }
    for kw in [
        "password",
        "passwd",
        "passphrase",
        "api key",
        "apikey",
        "secret key",
        "access token",
        "bearer ",
        "كلمة المرور",
        "كلمة السر",
        "رمز الدخول",
        "الرقم السري",
    ] {
        if let Some(i) = low.find(kw) {
            // keyword followed (within a short window) by something that looks like a value
            let rest: String = low[i + kw.len()..].chars().take(40).collect();
            if rest.chars().any(|c| matches!(c, ':' | '=' | '؟' | ' '))
                && rest.split_whitespace().any(|w| {
                    w.trim_matches(|c: char| !c.is_alphanumeric())
                        .chars()
                        .count()
                        >= 4
                        && w.chars()
                            .any(|c| c.is_ascii_digit() || "!@#$%^&*".contains(c))
                })
            {
                return bad("memory.secret_password");
            }
        }
    }
    for tok in
        text.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'))
    {
        let t = tok.trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-');
        if t.starts_with("sk-") && t.len() >= 20
            || t.starts_with("ghp_")
            || t.starts_with("gho_")
            || t.starts_with("github_pat_")
            || t.starts_with("xox") && t.len() > 20
            || t.starts_with("AKIA") && t.len() == 20
            || t.starts_with("AIza") && t.len() > 30
            || t.starts_with("eyJ") && t.matches('.').count() == 2
        {
            return bad("memory.secret_token");
        }
        if t.len() >= 32
            && t.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            && t.chars().any(|c| c.is_ascii_digit())
            && t.chars().any(|c| c.is_ascii_alphabetic())
        {
            return bad("memory.secret_token");
        }
    }
    // payment cards: any run of 13-19 digits (spaces/dashes allowed) that passes Luhn
    let mut digits: Vec<u8> = vec![];
    let flush = |d: &mut Vec<u8>| -> bool {
        let hit = (13..=19).contains(&d.len()) && luhn(d);
        d.clear();
        hit
    };
    for c in text.chars().chain(std::iter::once('\n')) {
        if let Some(v) = c.to_digit(10) {
            digits.push(v as u8);
        } else if c == ' ' || c == '-' {
            continue;
        } else if flush(&mut digits) {
            return bad("memory.secret_card");
        }
    }
    Ok(())
}
