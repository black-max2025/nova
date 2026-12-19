//! Durable operations. One user approval covers a whole batch: the approved plan becomes an immutable manifest
//! (SHA-256 recorded) with a persistent operation id. Items are checkpointed in SQLite one by one, so the batch
//! survives an app restart or reboot and resumes from the first unfinished item. Nothing here has a timeout; UI/RPC
//! calls return immediately and poll. Locked or unreadable files are skipped with a precise reason, never fatal.
//! A larger scope needs a NEW approval (a new job): the stored manifest is never extended.

use crate::Core;
use nova_files::{MoveOp, MoveOutcome};
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;

fn e(c: ErrorCode, k: &'static str) -> NovaError {
    NovaError::new(c, k)
}

impl Core {
    /// Create the durable job for an approved organize plan. Returns the operation id.
    pub fn job_create_organize(&self, ops: &[MoveOp]) -> NovaResult<String> {
        if ops.is_empty() {
            return Err(e(ErrorCode::E_VALIDATION, "fs.nothing_to_do"));
        }
        let manifest = serde_json::to_string(&json!({"kind": "fs.organize", "ops": ops}))
            .map_err(|_| e(ErrorCode::E_INTERNAL, "json"))?;
        let sha = hex::encode(Sha256::digest(manifest.as_bytes()));
        let op_id = format!("op-{}-{}", Core::now_unix(), &sha[..12]);
        let items: Vec<(String, String)> =
            ops.iter().map(|o| (o.from.clone(), o.to.clone())).collect();
        self.db
            .lock()
            .unwrap()
            .job_create(&op_id, "fs.organize", &manifest, &sha, &items)?;
        self.audit(
            "job.create",
            "executed",
            json!({"op_id": op_id, "items": ops.len(), "manifest_sha256": sha}),
            "ok",
        );
        Ok(op_id)
    }

    /// Run (or resume) a job to completion on the calling thread. Idempotent: finished items are never repeated.
    pub fn job_run(&self, op_id: &str) -> NovaResult<Value> {
        let row = self.db.lock().unwrap().job_get(op_id)?;
        let actual = hex::encode(Sha256::digest(row.manifest_json.as_bytes()));
        if actual != row.manifest_sha256 {
            self.db.lock().unwrap().job_set_state(op_id, "failed")?;
            return Err(e(ErrorCode::E_CONFLICT, "job.manifest_tampered"));
        }
        if row.state != "running" {
            return self.job_status(op_id);
        }
        let items = self
            .db
            .lock()
            .unwrap()
            .job_items(op_id, Some("pending"), i64::MAX)?;
        for it in items {
            if self.db.lock().unwrap().job_get(op_id)?.state != "running" {
                break; // cancelled between items
            }
            let op = MoveOp {
                from: it.src.clone(),
                to: it.dst.clone(),
            };
            let outcome = {
                let g = self.feat.guard.lock().unwrap();
                nova_files::organize_apply_one(&g, &op)
            };
            let (st, why) = match outcome {
                MoveOutcome::Moved => ("done", String::new()),
                MoveOutcome::AlreadyDone => ("done", "already_in_place".to_string()),
                MoveOutcome::Skipped(r) => ("skipped", r),
            };
            self.db
                .lock()
                .unwrap()
                .job_item_set(op_id, it.idx, st, &why)?;
        }
        let db = self.db.lock().unwrap();
        if db.job_get(op_id)?.state == "running" {
            db.job_set_state(op_id, "done")?;
        }
        drop(db);
        let s = self.job_status(op_id)?;
        self.audit(
            "job.finish",
            "executed",
            json!({"op_id": op_id, "counts": s["counts"]}),
            "ok",
        );
        Ok(s)
    }

    pub fn job_status(&self, op_id: &str) -> NovaResult<Value> {
        let db = self.db.lock().unwrap();
        let r = db.job_get(op_id)?;
        let c = db.job_counts(op_id)?;
        let problems = db.job_items(op_id, Some("skipped"), 20)?;
        Ok(json!({
            "op_id": r.op_id, "kind": r.kind, "state": r.state, "total": r.total,
            "manifest_sha256": r.manifest_sha256,
            "counts": {"pending": c.pending, "done": c.done, "skipped": c.skipped, "failed": c.failed, "undone": c.undone},
            "skipped_sample": problems.iter().map(|i| json!({"path": i.src, "reason": i.reason})).collect::<Vec<_>>(),
        }))
    }

    pub fn job_list(&self) -> NovaResult<Vec<Value>> {
        let rows = self.db.lock().unwrap().job_list(30)?;
        rows.iter()
            .filter_map(|r| self.job_status(&r.op_id).ok())
            .map(Ok)
            .collect()
    }

    pub fn job_cancel(&self, op_id: &str) -> NovaResult<()> {
        let db = self.db.lock().unwrap();
        if db.job_get(op_id)?.state == "running" {
            db.job_set_state(op_id, "cancelled")?;
        }
        Ok(())
    }

    /// Undo journal: move every completed item back (never overwrites; items whose original place is taken are reported).
    pub fn job_undo(&self, op_id: &str) -> NovaResult<Value> {
        let items = self
            .db
            .lock()
            .unwrap()
            .job_items(op_id, Some("done"), i64::MAX)?;
        let (mut back, mut blocked) = (0, vec![]);
        for it in items.into_iter().rev() {
            let op = MoveOp {
                from: it.dst.clone(),
                to: it.src.clone(),
            };
            let out = {
                let g = self.feat.guard.lock().unwrap();
                nova_files::organize_apply_one(&g, &op)
            };
            match out {
                MoveOutcome::Moved | MoveOutcome::AlreadyDone => {
                    self.db
                        .lock()
                        .unwrap()
                        .job_item_set(op_id, it.idx, "undone", "")?;
                    back += 1;
                }
                MoveOutcome::Skipped(r) => blocked.push(json!({"path": it.dst, "reason": r})),
            }
        }
        self.audit(
            "job.undo",
            "executed",
            json!({"op_id": op_id, "restored": back, "blocked": blocked.len()}),
            "ok",
        );
        Ok(json!({"restored": back, "blocked": blocked}))
    }

    /// Start a job on a background thread and return at once (no RPC timeout can cancel it).
    pub fn job_spawn(self: &Arc<Self>, op_id: String) {
        let c = self.clone();
        std::thread::spawn(move || {
            let _ = c.job_run(&op_id);
        });
    }

    /// Called at app start: continue every job that was interrupted by a restart or reboot.
    pub fn jobs_resume_all(self: &Arc<Self>) -> usize {
        let ids = self
            .db
            .lock()
            .unwrap()
            .job_running_ids()
            .unwrap_or_default();
        for id in &ids {
            self.job_spawn(id.clone());
        }
        ids.len()
    }
}
