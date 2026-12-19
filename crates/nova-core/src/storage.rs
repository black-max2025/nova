//! Storage agent back end: read-only disk inventory, evidence-based usage classes, pins, and context-aware
//! organization proposals. Everything returns real file-system data; nothing here changes files (changes only go
//! through an approved durable job).

use crate::Core;
use nova_files::storage::{self, UsageFacts};
use nova_files::{Filter, MoveOp};
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde_json::{json, Value};
use std::path::Path;

const INVENTORY_MAX_ENTRIES: u64 = 400_000;

fn e(c: ErrorCode, k: &'static str) -> NovaError {
    NovaError::new(c, k)
}

fn age_days(unix: u64, now: u64) -> u64 {
    now.saturating_sub(unix) / 86400
}

impl Core {
    /// Whether Windows maintains last-access times (None = cannot be determined, treated as NOT reliable).
    pub fn last_access_reliable(&self) -> Option<bool> {
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let o = std::process::Command::new("reg")
                .args([
                    "query",
                    r"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem",
                    "/v",
                    "NtfsDisableLastAccessUpdate",
                ])
                .creation_flags(0x0800_0000)
                .output()
                .ok()?;
            let v = storage::parse_reg_dword(&String::from_utf8_lossy(&o.stdout))?;
            Some(storage::last_access_reliable(v))
        }
        #[cfg(not(windows))]
        {
            None
        }
    }

    /// Every storage location NOVA can discover right now: all mounted volumes (any drive letter: internal, external,
    /// USB, optical, mapped network) and the user's well-known folders. Nothing is hard-coded.
    pub fn storage_locations(&self) -> Value {
        let vols: Vec<Value> = storage::volumes().iter().map(|v| json!(v)).collect();
        let folders: Vec<Value> = storage::user_folders()
            .iter()
            .map(|(k, p)| json!({"name": k, "path": p}))
            .collect();
        json!({"volumes": vols, "user_folders": folders,
            "note": "Network drives are scanned only when requested (include_network). Cloud-synced folders appear as normal folders; online-only placeholders are detected and never downloaded."})
    }

    /// Full accessible-storage scan (no `paths`: every readable local volume, plus network drives only if
    /// `include_network`) or a selective scan of the given drives/folders. Unreadable volumes and paths are reported
    /// with the precise reason; the scan always continues with the rest.
    pub fn storage_report(&self, paths: &[String], include_network: bool) -> NovaResult<Value> {
        self.storage_report_capped(paths, include_network, INVENTORY_MAX_ENTRIES)
    }

    pub fn storage_report_capped(
        &self,
        paths: &[String],
        include_network: bool,
        cap: u64,
    ) -> NovaResult<Value> {
        let mut unreadable: Vec<Value> = vec![];
        let mode;
        let targets: Vec<String> = if paths.is_empty() {
            mode = "full_accessible_storage";
            let mut t = vec![];
            for v in storage::volumes() {
                if v.kind == "network" && !include_network {
                    unreadable.push(
                        json!({"root": v.root, "reason": "network_drive_skipped_unless_requested"}),
                    );
                } else if v.kind == "optical" && !v.readable {
                    unreadable.push(json!({"root": v.root, "reason": "no_media"}));
                } else if !v.readable {
                    unreadable.push(json!({"root": v.root, "reason": "volume_not_readable"}));
                } else {
                    t.push(v.root);
                }
            }
            t
        } else {
            mode = "selective";
            paths.to_vec()
        };
        if targets.is_empty() && unreadable.is_empty() {
            return Err(e(ErrorCode::E_NOT_FOUND, "storage.no_drives"));
        }
        let mut out = vec![];
        for t in &targets {
            if !Path::new(t).is_dir() {
                out.push(json!({"root": t, "error": "not_a_folder_or_not_found"}));
                continue;
            }
            let inv = storage::inventory(t, cap, 15);
            let folders: Vec<Value> = inv
                .folders
                .iter()
                .take(20)
                .map(|f| json!({"path": f.path, "bytes": f.bytes, "files": f.files, "access_denied": f.access_denied,
                    "protected": f.protected.as_ref().map(|p| json!({"class": p.class, "reason": p.reason, "use_instead": p.supported_way}))}))
                .collect();
            out.push(json!({"root": inv.root, "total_bytes": inv.total_bytes, "total_files": inv.total_files,
                "entries_visited": inv.entries_visited, "truncated": inv.truncated, "access_denied": inv.access_denied,
                "inaccessible": inv.inaccessible.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
                "cloud_placeholders_not_counted": inv.cloud_placeholders, "folders": folders,
                "largest_files": inv.top_files.iter().map(|(p, s)| json!({"path": p, "bytes": s, "protected": storage::protection(p).map(|x| x.class)})).collect::<Vec<_>>()}));
        }
        self.audit(
            "storage.report",
            "executed",
            json!({"roots": targets}),
            "ok",
        );
        Ok(
            json!({"reports": out, "mode": mode, "unreadable_volumes": unreadable, "read_only": true,
            "note": "Protected Windows/app/database/VM/cloud locations are reported but never moved or deleted by NOVA; use Storage Sense (Settings → System → Storage) for system cleanup."}),
        )
    }

    /// Classify files under a granted folder by usage evidence. Never "unused" from age alone.
    pub fn usage_classify(&self, root: &str, limit: usize) -> NovaResult<Value> {
        let (files, dups) = {
            let g = self.feat.guard.lock().unwrap();
            let s = nova_files::scan(&g, root, &Filter::default())?;
            let d = nova_files::find_duplicates(&g, &s.files)?;
            (s, d)
        };
        let mut extra_dups = std::collections::HashSet::new();
        for grp in &dups {
            for p in grp.files.iter().skip(1) {
                extra_dups.insert(p.clone());
            }
        }
        let pins = self.db.lock().unwrap().pins()?;
        let atime_ok = self.last_access_reliable().unwrap_or(false);
        let now = Self::now_unix() as u64;
        // project roots: folders holding a project marker whose newest marker file changed in the last 90 days
        let active_projects = active_project_dirs(&files.files, now);
        let mut counts = std::collections::BTreeMap::<&str, u64>::new();
        let mut sample: Vec<Value> = vec![];
        for f in &files.files {
            let (r30, total, last) = self.db.lock().unwrap().usage_summary(&f.path)?;
            let atime = if atime_ok {
                std::fs::metadata(&f.path)
                    .and_then(|m| m.accessed())
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| age_days(d.as_secs(), now))
            } else {
                None
            };
            let facts = UsageFacts {
                pinned: pins.iter().any(|p| p == &f.path),
                protected: storage::protection(&f.path).is_some(),
                nova_uses_30d: r30,
                nova_uses_total: total,
                last_nova_use_age_days: last,
                reliable_atime_age_days: atime,
                mtime_age_days: age_days(f.modified, now),
                in_active_project: active_projects
                    .iter()
                    .any(|d| f.path.starts_with(d.as_str())),
                recent_shortcut_match: false,
                duplicate_extra_copy: extra_dups.contains(&f.path),
            };
            let c = storage::classify(&facts);
            *counts.entry(c.class).or_default() += 1;
            if sample.len() < limit.clamp(1, 100) && c.class != "unknown" {
                sample.push(json!({"path": f.path, "class": c.class, "confidence": c.confidence, "evidence": c.evidence}));
            }
        }
        self.audit(
            "storage.usage_classify",
            "executed",
            json!({"root": root, "files": files.files.len()}),
            "ok",
        );
        Ok(
            json!({"root": root, "files": files.files.len(), "classes": counts, "last_access_reliable": atime_ok,
            "skipped_paths": files.skipped_paths.iter().map(|(p, r)| json!({"path": p, "reason": r})).collect::<Vec<_>>(),
            "skipped_count": files.skipped_reparse_or_denied,
            "sample": sample,
            "note": "Classes come from recorded evidence only. 'unknown' means there is not enough evidence; it never means unused. Windows 'Recent' history is not read unless the user enables it."}),
        )
    }

    pub fn pin_path(&self, path: &str, on: bool) -> NovaResult<()> {
        {
            let g = self.feat.guard.lock().unwrap();
            g.resolve(path, false)?;
        }
        self.db.lock().unwrap().pin_set(path, on)?;
        self.audit(
            "storage.pin",
            "executed",
            json!({"path": path, "on": on}),
            "ok",
        );
        Ok(())
    }

    /// Context-aware plan for a flat folder (Desktop): returns the plan and a pending approval for the moves.
    pub fn propose_context_organization(
        &self,
        root: &str,
    ) -> NovaResult<(Value, Option<crate::features::ApprovalView>)> {
        let entries: Vec<(String, bool)> = {
            let g = self.feat.guard.lock().unwrap();
            let r = g.resolve(root, false)?;
            std::fs::read_dir(&r)
                .map_err(|_| e(ErrorCode::E_NOT_FOUND, "fs.cannot_read"))?
                .flatten()
                .filter_map(|d| {
                    let md = std::fs::symlink_metadata(d.path()).ok()?;
                    (!md.file_type().is_symlink())
                        .then(|| (d.path().to_string_lossy().to_string(), md.is_dir()))
                })
                .collect()
        };
        let pins = self.db.lock().unwrap().pins()?;
        let plan = storage::plan_by_context(root, &entries, &pins);
        let kept: Vec<Value> = plan
            .kept
            .iter()
            .take(40)
            .map(|(p, w)| json!({"path": p, "reason": w}))
            .collect();
        if plan.moves.is_empty() {
            return Ok((
                json!({"moves": 0, "kept": kept, "note": "nothing to organize"}),
                None,
            ));
        }
        let ops: Vec<MoveOp> = plan
            .moves
            .iter()
            .map(|m| MoveOp {
                from: m.from.clone(),
                to: m.to.clone(),
            })
            .collect();
        let ap = self.fs_organize_request(&ops)?;
        let mut contexts = std::collections::BTreeMap::<String, u32>::new();
        for m in &plan.moves {
            *contexts.entry(m.context.clone()).or_default() += 1;
        }
        Ok((
            json!({"status": "PENDING_USER_APPROVAL", "moves": ops.len(), "by_context": contexts,
                "preview": plan.moves.iter().take(15).map(|m| json!({"from": m.from, "to": m.to, "context": m.context})).collect::<Vec<_>>(),
                "kept_in_place": kept, "shortcuts_preserved": plan.kept.iter().filter(|k| k.1 == "shortcut_preserved").count(),
                "note": "Nothing has been moved. Shortcuts, pinned and protected items stay where they are. The user must approve once for the whole plan."}),
            Some(ap),
        ))
    }
}

/// Directories that contain a project marker file modified within the last 90 days.
fn active_project_dirs(files: &[nova_files::FileEntry], now: u64) -> Vec<String> {
    const MARKERS: &[&str] = &[
        "package.json",
        "cargo.toml",
        "pyproject.toml",
        "pom.xml",
        "makefile",
        "cmakelists.txt",
        ".git",
    ];
    let mut out = vec![];
    for f in files {
        let name = f
            .path
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_lowercase();
        let is_sln = name.ends_with(".sln") || name.ends_with(".csproj");
        if (MARKERS.contains(&name.as_str()) || is_sln) && age_days(f.modified, now) <= 90 {
            if let Some(i) = f.path.rfind(['/', '\\']) {
                out.push(f.path[..i + 1].to_string());
            }
        }
    }
    out
}
