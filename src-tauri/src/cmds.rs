//! Commands for files, system/apps, memory, reminders, tables/export and research. Thin wrappers: policy lives in
//! nova-core. High-risk actions are confirmed here with a NATIVE OS dialog (the UI cannot resolve them), and
//! filesystem locations only ever come from native pickers or from paths the PathGuard re-validates.

use crate::{App, R};
use nova_core::features::{ApprovalView, ResearchResult, RootView, SpaceReport};
use nova_files::{DupGroup, Filter, MoveOp, OrganizeBy, RemovalItem, ScanResult, VerifyReport, ZipReport};
use nova_types::{ErrorCode, NovaError};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_dialog::{DialogExt, MessageDialogButtons, MessageDialogKind};

fn ne(c: ErrorCode, k: &str) -> NovaError {
    NovaError::new(c, k)
}
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> R<T> + Send + 'static) -> R<T> {
    tauri::async_runtime::spawn_blocking(f).await.map_err(|_| ne(ErrorCode::E_INTERNAL, "task.join"))?
}

/// Show the real plan summary in an OS dialog opened by Rust. Only a click here can resolve a high-risk approval.
fn native_decide(app: &AppHandle, core: &nova_core::Core, v: &ApprovalView) -> R<()> {
    let ok = app
        .dialog()
        .message(format!("{}\n\nAction: {}", v.summary, v.tool))
        .title("NOVA LOCAL AI - approval required")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom("Allow".into(), "Deny".into()))
        .blocking_show();
    core.approval_resolve(&v.id, &v.nonce, ok, true)?;
    if ok {
        Ok(())
    } else {
        Err(ne(ErrorCode::E_PERM_DENIED, "approval.denied"))
    }
}

/// Approve (native dialog, text rendered by Rust from the stored plan) and execute a plan created by a chat tool call.
#[tauri::command]
pub async fn tool_approval_apply(app: AppHandle, state: State<'_, App>, id: String, nonce: String) -> R<serde_json::Value> {
    let c = state.core.clone();
    let (tool, summary, _) = c.approval_info(&id)?;
    let (c2, id2) = (c.clone(), id.clone());
    blocking(move || {
        let ok = app
            .dialog()
            .message(format!("{summary}\n\nAction: {tool}"))
            .title("NOVA LOCAL AI - approval required")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom("Allow".into(), "Deny".into()))
            .blocking_show();
        c2.approval_resolve(&id2, &nonce, ok, true)?;
        if ok { Ok(()) } else { Err(ne(ErrorCode::E_PERM_DENIED, "approval.denied")) }
    })
    .await?;
    blocking(move || {
        let r = c.approval_apply(&id)?;
        if let Some(op) = r["op_id"].as_str() {
            c.job_spawn(op.to_string()); // runs in the background; survives UI/RPC timeouts, resumes after restart
        }
        Ok(r)
    })
    .await
}

fn safe_name(n: &str) -> R<&str> {
    let n = n.trim();
    if n.is_empty() || n.len() > 100 || n.contains(['/', '\\', ':', '\0']) || n.starts_with('.') || n.ends_with('.') || n.ends_with(' ') {
        return Err(ne(ErrorCode::E_VALIDATION, "name.invalid"));
    }
    Ok(n)
}
fn join(base: &str, name: &str) -> String {
    format!("{}/{}", base.trim_end_matches(['/', '\\']), name)
}

// ---------------- file access ----------------

#[tauri::command]
pub async fn fs_root_add(app: AppHandle, state: State<'_, App>, writable: bool) -> R<Option<RootView>> {
    let Some(f) = app.dialog().file().blocking_pick_folder() else { return Ok(None) };
    let p = f.into_path().map_err(|_| ne(ErrorCode::E_VALIDATION, "dialog.bad_path"))?;
    if writable {
        let ok = app
            .dialog()
            .message(format!("Allow NOVA to create and move files inside this folder?\n\n{}\n\nNOVA will still ask before every change, never overwrites, and never deletes without the Recycle Bin.", p.display()))
            .title("NOVA LOCAL AI - folder write access")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::OkCancelCustom("Allow".into(), "Deny".into()))
            .blocking_show();
        if !ok {
            return Ok(None);
        }
    }
    state.core.fs_root_add(&p, writable).map(Some)
}
#[tauri::command]
pub fn fs_roots(state: State<App>) -> Vec<RootView> {
    state.core.fs_roots()
}
#[tauri::command]
pub async fn fs_scan(state: State<'_, App>, root: String, filter: Filter) -> R<ScanResult> {
    let c = state.core.clone();
    blocking(move || c.fs_scan(&root, &filter)).await
}
#[tauri::command]
pub async fn fs_duplicates(state: State<'_, App>, root: String) -> R<Vec<DupGroup>> {
    let c = state.core.clone();
    blocking(move || c.fs_duplicates(&root)).await
}
#[tauri::command]
pub async fn fs_space_report(state: State<'_, App>, root: String) -> R<SpaceReport> {
    let c = state.core.clone();
    blocking(move || c.fs_space_report(&root)).await
}
#[tauri::command]
pub async fn fs_zip(app: AppHandle, state: State<'_, App>, base: String, files: Vec<String>, out_name: String) -> R<(ZipReport, VerifyReport)> {
    let name = safe_name(&out_name)?.to_string();
    let name = if name.to_lowercase().ends_with(".zip") { name } else { format!("{name}.zip") };
    let out = join(&base, &name);
    let c = state.core.clone();
    let v = {
        let (c, b, f, o) = (c.clone(), base.clone(), files.clone(), out.clone());
        blocking(move || c.fs_zip_request(&b, &f, &o)).await?
    };
    let c2 = c.clone();
    let a2 = app.clone();
    let v2 = v.clone();
    blocking(move || native_decide(&a2, &c2, &v2)).await?;
    blocking(move || c.fs_zip_run(&v.id, &base, &files, &out)).await
}
#[tauri::command]
pub async fn fs_zip_verify(state: State<'_, App>, zip: String) -> R<VerifyReport> {
    let c = state.core.clone();
    blocking(move || c.fs_zip_verify(&zip)).await
}
#[tauri::command]
pub async fn fs_organize_plan(state: State<'_, App>, root: String, dest_name: String, by: String) -> R<Vec<MoveOp>> {
    let dest = join(&root, safe_name(&dest_name)?);
    let by = if by == "month" { OrganizeBy::ModifiedMonth } else { OrganizeBy::Extension };
    let c = state.core.clone();
    blocking(move || c.fs_organize_plan(&root, &dest, by)).await
}
#[tauri::command]
pub async fn fs_organize_apply(app: AppHandle, state: State<'_, App>, ops: Vec<MoveOp>) -> R<usize> {
    let c = state.core.clone();
    let v = c.fs_organize_request(&ops)?;
    let (c2, v2) = (c.clone(), v.clone());
    blocking(move || native_decide(&app, &c2, &v2)).await?;
    blocking(move || c.fs_organize_apply(&v.id, &ops)).await
}
#[tauri::command]
pub async fn fs_recycle_plan(state: State<'_, App>, paths: Vec<String>) -> R<Vec<RemovalItem>> {
    let c = state.core.clone();
    blocking(move || c.fs_recycle_plan(&paths)).await
}
#[tauri::command]
pub async fn fs_recycle(app: AppHandle, state: State<'_, App>, items: Vec<RemovalItem>) -> R<usize> {
    let c = state.core.clone();
    let v = c.fs_recycle_request(&items)?;
    let (c2, v2) = (c.clone(), v.clone());
    blocking(move || native_decide(&app, &c2, &v2)).await?;
    blocking(move || c.fs_recycle(&v.id, &items)).await
}

// ---------------- system / apps ----------------

#[tauri::command]
pub fn sys_overview(state: State<App>) -> nova_system::Overview {
    state.core.sys_overview()
}
#[tauri::command]
pub fn sys_top(state: State<App>, n: usize, by_memory: bool) -> Vec<nova_system::ProcInfo> {
    state.core.sys_top(n, by_memory)
}
#[tauri::command]
pub async fn app_register(app: AppHandle, state: State<'_, App>, name: String) -> R<Option<nova_db::ApprovedApp>> {
    let Some(f) = app.dialog().file().add_filter("Programs", &["exe"]).blocking_pick_file() else { return Ok(None) };
    let p = f.into_path().map_err(|_| ne(ErrorCode::E_VALIDATION, "dialog.bad_path"))?;
    let c = state.core.clone();
    blocking(move || c.app_register(&name, &p).map(Some)).await
}
#[tauri::command]
pub fn app_list(state: State<App>) -> R<Vec<nova_db::ApprovedApp>> {
    state.core.app_list()
}
#[tauri::command]
pub fn app_remove(state: State<App>, id: i64) -> R<()> {
    state.core.app_remove(id)
}
#[tauri::command]
pub async fn app_launch(app: AppHandle, state: State<'_, App>, id: i64) -> R<u32> {
    let c = state.core.clone();
    let v = c.app_launch_request(id)?;
    let (c2, v2) = (c.clone(), v.clone());
    blocking(move || native_decide(&app, &c2, &v2)).await?;
    blocking(move || c.app_launch(&v.id, id)).await
}
#[tauri::command]
pub fn proc_status(state: State<App>, pid: u32) -> R<nova_system::RunState> {
    state.core.proc_status(pid)
}
#[tauri::command]
pub async fn proc_stop(app: AppHandle, state: State<'_, App>, pid: u32) -> R<()> {
    let c = state.core.clone();
    let v = c.proc_stop_request(pid);
    let (c2, v2) = (c.clone(), v.clone());
    blocking(move || native_decide(&app, &c2, &v2)).await?;
    blocking(move || c.proc_stop(&v.id, pid)).await
}

// ---------------- memory / reminders / tables ----------------

#[tauri::command]
pub fn memory_add(state: State<App>, kind: String, text: String, tags: String) -> R<i64> {
    state.core.memory_add(&kind, &text, &tags)
}
#[tauri::command]
pub fn memory_update(state: State<App>, id: i64, text: String, tags: String) -> R<()> {
    state.core.memory_update(id, &text, &tags)
}
#[tauri::command]
pub fn memory_delete(state: State<App>, id: i64) -> R<()> {
    state.core.memory_delete(id)
}
#[tauri::command]
pub fn memory_wipe(state: State<App>, typed: String) -> R<usize> {
    state.core.memory_wipe(&typed)
}
#[tauri::command]
pub fn memory_list(state: State<App>, query: Option<String>) -> R<Vec<nova_db::MemoryItem>> {
    state.core.memory_list(query.as_deref())
}
#[tauri::command]
pub fn reminder_add(state: State<App>, title: String, body: String, due: i64, recurrence: String) -> R<i64> {
    state.core.reminder_add(&title, &body, due, &recurrence)
}
#[tauri::command]
pub fn reminder_list(state: State<App>) -> R<Vec<nova_db::Reminder>> {
    state.core.reminder_list()
}
#[tauri::command]
pub fn reminder_enable(state: State<App>, id: i64, on: bool) -> R<()> {
    state.core.reminder_set_enabled(id, on)
}
#[tauri::command]
pub fn reminder_delete(state: State<App>, id: i64) -> R<()> {
    state.core.reminder_delete(id)
}
#[tauri::command]
pub fn table_save(state: State<App>, name: String, columns: Vec<String>, rows: Vec<Vec<String>>) -> R<i64> {
    state.core.table_save(&name, &columns, &rows)
}
#[tauri::command]
pub fn table_list(state: State<App>) -> R<Vec<(i64, String)>> {
    state.core.table_list()
}
#[tauri::command]
pub fn table_get(state: State<App>, id: i64) -> R<nova_db::DataTable> {
    state.core.table_get(id)
}
#[tauri::command]
pub fn table_delete(state: State<App>, id: i64) -> R<()> {
    state.core.table_delete(id)
}
/// Returns the saved path, or None when the user cancelled the native save dialog.
#[tauri::command]
pub async fn table_export(app: AppHandle, state: State<'_, App>, id: i64, format: String) -> R<Option<String>> {
    let (ext, label) = if format == "xlsx" { ("xlsx", "Excel workbook") } else { ("csv", "CSV") };
    let Some(f) = app.dialog().file().add_filter(label, &[ext]).set_file_name(format!("table.{ext}")).blocking_save_file() else { return Ok(None) };
    let mut p = f.into_path().map_err(|_| ne(ErrorCode::E_VALIDATION, "dialog.bad_path"))?;
    if p.extension().and_then(|e| e.to_str()).map(|e| e.to_lowercase()) != Some(ext.to_string()) {
        p.set_extension(ext);
    }
    let c = state.core.clone();
    let out = p.clone();
    blocking(move || c.table_export(id, ext, &out)).await?;
    Ok(Some(p.to_string_lossy().to_string()))
}

// ---------------- research ----------------

/// Step 1: the UI shows the returned summary and asks the user. Nothing touches the network yet.
#[tauri::command]
pub fn research_request(state: State<App>, query: String) -> R<ApprovalView> {
    state.core.research_request(&query)
}
/// Step 2: only after the user clicked Allow in the UI card (low-risk approval; UI may resolve it).
#[tauri::command]
pub async fn research_run(state: State<'_, App>, id: String, nonce: String, query: String, approve: bool) -> R<Option<ResearchResult>> {
    let c = state.core.clone();
    blocking(move || {
        c.approval_resolve(&id, &nonce, approve, false)?;
        if !approve {
            return Ok(None);
        }
        c.research_run(&id, &query).map(Some)
    })
    .await
}
/// Open a result link in the user's default browser. Only http(s) URLs that passed nova-web validation are opened.
#[tauri::command]
pub fn open_link(app: AppHandle, url: String) -> R<()> {
    let u = nova_web::validate_url(&url)?;
    app.opener_open(u.as_str())
}

trait OpenerExt {
    fn opener_open(&self, url: &str) -> R<()>;
}
impl OpenerExt for AppHandle {
    fn opener_open(&self, url: &str) -> R<()> {
        #[cfg(windows)]
        {
            // `explorer <url>` opens the default browser without going through a shell (no argument injection).
            std::process::Command::new("explorer.exe").arg(url).spawn().map(|_| ()).map_err(|_| ne(ErrorCode::E_INTERNAL, "browser.open_failed"))
        }
        #[cfg(not(windows))]
        {
            let _ = url;
            Err(ne(ErrorCode::E_INTERNAL, "browser.unsupported_platform"))
        }
    }
}

// ---------------- model download ----------------

#[tauri::command]
pub fn model_catalog(state: State<App>) -> Vec<nova_core::features::CatalogModel> {
    state.core.model_catalog()
}

/// Shows the native approval dialog, then downloads, verifies and registers the model.
#[tauri::command]
pub async fn model_download(app: AppHandle, state: State<'_, App>, id: String, on_progress: tauri::ipc::Channel<(u64, u64)>) -> R<nova_db::ModelRow> {
    let c = state.core.clone();
    let v = c.model_download_request(&id)?;
    let (c2, v2) = (c.clone(), v.clone());
    blocking(move || native_decide(&app, &c2, &v2)).await?;
    blocking(move || {
        let mut last = 0u64;
        c.model_download_run(&v.id, &id, |done, total| {
            if done - last >= 4 << 20 || done == total {
                last = done;
                let _ = on_progress.send((done, total));
            }
        })
    })
    .await
}

#[tauri::command]
pub fn model_download_cancel(state: State<App>) {
    state.core.model_download_cancel()
}

// ---------------- background reminders / notification diagnostics ----------------

#[tauri::command]
pub fn bg_status() -> crate::bg::BgStatus {
    crate::bg::status()
}
/// Turn the background reminder task on/off (a per-user scheduled task; never needs administrator rights).
#[tauri::command]
pub async fn bg_set(app: AppHandle, state: State<'_, App>, on: bool) -> R<crate::bg::BgStatus> {
    let c = state.core.clone();
    let dir = app.path().app_data_dir().map_err(|_| ne(ErrorCode::E_INTERNAL, "path.error"))?;
    blocking(move || {
        c.setting_set_json("reminders.background", &serde_json::json!(on))?;
        let exe = std::env::current_exe().map_err(|_| ne(ErrorCode::E_INTERNAL, "path.error"))?;
        let r = if on { crate::bg::register(&exe, &dir) } else { crate::bg::unregister() };
        let mut st = crate::bg::status();
        if let Err(m) = r {
            st.detail = m;
        }
        Ok(st)
    })
    .await
}
/// Show a real Windows toast now and report the real outcome (for diagnosing disabled notifications).
#[tauri::command]
pub async fn notify_test() -> R<crate::bg::BgStatus> {
    blocking(|| {
        let mut st = crate::bg::status();
        if let Err(m) = crate::bg::toast("NOVA", "Notification test") {
            st.detail = m;
        }
        Ok(st)
    })
    .await
}

#[tauri::command]
pub fn reminder_snooze(state: State<App>, id: i64, minutes: i64) -> R<i64> {
    state.core.reminder_snooze(id, minutes, nova_core::Core::now_unix())
}

#[tauri::command]
pub fn job_status(state: State<App>, op_id: String) -> R<serde_json::Value> {
    state.core.job_status(&op_id)
}
#[tauri::command]
pub fn job_list(state: State<App>) -> R<Vec<serde_json::Value>> {
    state.core.job_list()
}
#[tauri::command]
pub fn job_cancel(state: State<App>, op_id: String) -> R<()> {
    state.core.job_cancel(&op_id)
}
#[tauri::command]
pub async fn job_undo(state: State<'_, App>, op_id: String) -> R<serde_json::Value> {
    let c = state.core.clone();
    blocking(move || c.job_undo(&op_id)).await
}
