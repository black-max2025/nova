#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
//! Thin command layer. All policy, validation and persistence live in nova-core; the UI never supplies
//! filesystem paths (engine/model locations come only from native dialogs opened here).

mod bg;
mod cmds;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use nova_core::{Core, ThinkMode, UiChatEvent};
use nova_hw::Profile;
use nova_types::{ErrorCode, NovaError};
use serde::Serialize;
use sysinfo::System;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tauri::Emitter;
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_notification::NotificationExt;

pub struct App {
    pub core: Arc<Core>,
    sys: Mutex<System>,
}

pub type R<T> = Result<T, NovaError>;

#[derive(Serialize)]
struct AppInfo {
    version: &'static str,
    channel: &'static str,
    mock_backend_available: bool,
    cpu_brand: String,
    cpu_tier: String,
    physical_cores: u32,
    logical_threads: u32,
    ram_total: u64,
    os: String,
    free_disk: u64,
    gpus: Vec<String>,
    features: nova_hw::CpuFeatures,
}

#[derive(Serialize)]
struct Monitor {
    cpu_percent: f32,
    ram_used: u64,
    ram_total: u64,
}

fn tier_s(t: nova_hw::Tier) -> String {
    format!("{:?}", t).to_lowercase()
}

#[tauri::command]
fn app_info(app: State<App>) -> AppInfo {
    let hw = &app.core.hw;
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        channel: "alpha",
        mock_backend_available: cfg!(feature = "mock-backend"),
        cpu_brand: hw.cpu_brand.clone(),
        cpu_tier: tier_s(app.core.cpu_tier()),
        physical_cores: hw.physical_cores,
        logical_threads: hw.logical_threads,
        ram_total: hw.ram_total,
        os: hw.os.clone(),
        free_disk: hw.free_disk,
        gpus: hw.gpus.clone(),
        features: hw.features.clone(),
    }
}

#[tauri::command]
fn monitor(app: State<App>) -> Monitor {
    let mut s = app.sys.lock().unwrap();
    s.refresh_cpu_usage();
    s.refresh_memory();
    Monitor { cpu_percent: s.global_cpu_usage(), ram_used: s.used_memory(), ram_total: s.total_memory() }
}

#[tauri::command]
fn setting_get(app: State<App>, key: String) -> R<Option<serde_json::Value>> {
    if !nova_core::settings::schema().iter().any(|d| d.key == key) {
        return Err(NovaError::new(ErrorCode::E_VALIDATION, "settings.unknown_key"));
    }
    app.core.db.lock().unwrap().setting_get(&key)
}

/// Every write goes through the validated schema (unknown keys / invalid values are refused).
#[tauri::command]
fn setting_set(app: State<App>, key: String, value: serde_json::Value) -> R<serde_json::Value> {
    app.core.settings_set(&key, value)
}

#[tauri::command]
fn settings_all(app: State<App>) -> R<serde_json::Value> {
    app.core.settings_all()
}

/// Last audit entries (newest first) for the Settings → Audit section, plus chain verification.
#[tauri::command]
fn audit_tail(app: State<App>, n: usize) -> R<serde_json::Value> {
    app.core.audit_tail(n.clamp(1, 500))
}

// ---- engines ----

#[tauri::command]
async fn engine_import(app: AppHandle, state: State<'_, App>, tag: String, tier: String) -> R<Option<nova_db::EngineRow>> {
    if tag.trim().is_empty() || tag.len() > 64 || !tag.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)) {
        return Err(NovaError::new(ErrorCode::E_VALIDATION, "engine.bad_tag"));
    }
    let Some(dir) = app.dialog().file().blocking_pick_folder() else { return Ok(None) };
    let dir: PathBuf = dir.into_path().map_err(|_| NovaError::new(ErrorCode::E_VALIDATION, "dialog.bad_path"))?;
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || core.engine_import(&dir, &tag, &tier).map(Some))
        .await
        .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "task.join"))?
}

#[tauri::command]
fn engine_list(app: State<App>) -> R<Vec<nova_db::EngineRow>> {
    app.core.engine_list()
}

/// Development-only MOCK backend (see Cargo feature). Imported under a tag that starts with "MOCK".
#[tauri::command]
async fn engine_import_mock(app: AppHandle, state: State<'_, App>) -> R<nova_db::EngineRow> {
    #[cfg(not(feature = "mock-backend"))]
    {
        let _ = (&app, &state);
        return Err(NovaError::new(ErrorCode::E_NOT_FOUND, "mock.disabled"));
    }
    #[cfg(feature = "mock-backend")]
    {
        let exe_name = if cfg!(windows) { "mock-llama-server.exe" } else { "mock-llama-server" };
        let mut src = app.path().resource_dir().ok().map(|d| d.join(exe_name)).filter(|p| p.is_file());
        if src.is_none() {
            src = std::env::current_exe().ok().and_then(|e| e.parent().map(|d| d.join(exe_name))).filter(|p| p.is_file());
        }
        let src = src.ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "mock.missing"))?;
        let stage = state.core.data_dir.join("tmp").join("mock-engine");
        let core = state.core.clone();
        tauri::async_runtime::spawn_blocking(move || {
            let _ = std::fs::remove_dir_all(&stage);
            std::fs::create_dir_all(&stage).map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "io.mkdir"))?;
            let dst = stage.join(if cfg!(windows) { "llama-server.exe" } else { "llama-server" });
            std::fs::copy(&src, &dst).map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "io.copy"))?;
            core.engine_import(&stage, "MOCK-NOT-A-REAL-ENGINE", "x0")
        })
        .await
        .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "task.join"))?
    }
}

// ---- models ----

#[tauri::command]
async fn model_import(app: AppHandle, state: State<'_, App>) -> R<Option<nova_db::ModelRow>> {
    let Some(f) = app.dialog().file().add_filter("GGUF", &["gguf"]).blocking_pick_file() else { return Ok(None) };
    let p: PathBuf = f.into_path().map_err(|_| NovaError::new(ErrorCode::E_VALIDATION, "dialog.bad_path"))?;
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || core.model_import(&p).map(Some))
        .await
        .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "task.join"))?
}

#[tauri::command]
fn model_list(app: State<App>) -> R<Vec<nova_core::ModelView>> {
    app.core.model_list()
}

#[tauri::command]
fn model_unregister(app: State<App>, id: i64) -> R<()> {
    app.core.model_unregister(id)
}

#[tauri::command]
async fn model_load(state: State<'_, App>, id: i64, profile: String) -> R<nova_core::LoadedInfo> {
    let p = match profile.as_str() {
        "speed" => Profile::MaxSpeed,
        "quality" => Profile::MaxQuality,
        _ => Profile::Automatic,
    };
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || core.model_load(id, p))
        .await
        .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "task.join"))?
}

#[tauri::command]
fn model_unload(app: State<App>) {
    app.core.unload()
}

#[tauri::command]
fn engine_status(app: State<App>) -> nova_core::EngineStatus {
    app.core.engine_status()
}

// ---- conversations / chat ----

#[tauri::command]
fn conv_create(app: State<App>, title: String) -> R<i64> {
    app.core.db.lock().unwrap().conv_create(title.chars().take(120).collect::<String>().as_str(), false)
}

#[tauri::command]
fn conv_list(app: State<App>) -> R<Vec<nova_db::Conversation>> {
    app.core.db.lock().unwrap().conv_list(false)
}

#[tauri::command]
fn conv_rename(app: State<App>, id: i64, title: String) -> R<()> {
    app.core.db.lock().unwrap().conv_rename(id, title.chars().take(120).collect::<String>().as_str())
}

#[tauri::command]
fn conv_delete(app: State<App>, id: i64) -> R<()> {
    app.core.db.lock().unwrap().conv_delete(id)
}

#[tauri::command]
fn msg_list(app: State<App>, conv_id: i64) -> R<Vec<nova_db::Message>> {
    app.core.db.lock().unwrap().msg_list(conv_id)
}

#[tauri::command]
async fn chat_send(state: State<'_, App>, conv_id: i64, text: String, mode: String, research_id: Option<String>, on_event: Channel<UiChatEvent>) -> R<i64> {
    let m = match mode.as_str() {
        "thinking" => ThinkMode::Thinking,
        "automatic" => ThinkMode::Automatic,
        _ => ThinkMode::Normal,
    };
    let core = state.core.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let web = research_id.and_then(|id| core.research_take(&id));
        core.chat_send_with(conv_id, &text, m, web, |e| {
            let _ = on_event.send(e);
        })
    })
    .await
    .map_err(|_| NovaError::new(ErrorCode::E_INTERNAL, "task.join"))?
}

#[tauri::command]
fn chat_stop(app: State<App>) {
    app.core.chat_stop()
}

fn main() {
    // Headless mode used by the Windows Scheduled Task: deliver due reminders and exit (no window, no engine).
    let argv: Vec<String> = std::env::args().collect();
    if argv.iter().any(|a| a == "--reminder-tick") {
        if let Some(i) = argv.iter().position(|a| a == "--data-dir") {
            if let Some(d) = argv.get(i + 1) {
                bg::tick(std::path::Path::new(d));
            }
        }
        return;
    }
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let dir = app.path().app_data_dir().map_err(|e| e.to_string())?;
            std::fs::create_dir_all(&dir)?;
            let core = Core::open(&dir).map_err(|e| format!("{:?}: {}", e.code, e.message_key))?;
            let core = Arc::new(core);
            core.jobs_resume_all();
            if let Ok(exe) = std::env::current_exe() {
                let (c, d) = (core.clone(), dir.clone());
                std::thread::spawn(move || bg::sync_task(&c, &exe, &d));
            }
            app.manage(App { core: core.clone(), sys: Mutex::new(System::new()) });
            // Engine/model shipped with the installer, if any. Off the UI thread (hashing takes a moment).
            if let Ok(res) = app.path().resource_dir() {
                let c = core.clone();
                std::thread::spawn(move || {
                    if let Err(e) = c.register_bundled(&res) {
                        eprintln!("bundled registration failed: {:?} {}", e.code, e.message_key);
                    }
                });
            }
            // Reminder scheduler: fires due reminders (overdue ones from while NOVA was closed collapse into one each),
            // shows a native notification and tells the UI so the list refreshes.
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
                if let Ok(due) = core.reminders_fire_due(now) {
                    for r in due {
                        let shown = handle.notification().builder().title(&r.title).body(if r.body.is_empty() { "NOVA reminder" } else { &r.body }).show();
                        let _ = handle.emit("reminder-fired", serde_json::json!({"id": r.id, "title": r.title, "notified": shown.is_ok()}));
                    }
                }
                std::thread::sleep(std::time::Duration::from_secs(15));
            });
            Ok(())
        })
        .on_window_event(|w, ev| {
            if let tauri::WindowEvent::CloseRequested { .. } = ev {
                if let Some(a) = w.try_state::<App>() {
                    a.core.unload();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            app_info, monitor, setting_get, setting_set, settings_all, audit_tail, engine_import, engine_list, engine_import_mock, model_import,
            model_list, model_unregister, model_load, model_unload, engine_status, conv_create, conv_list, conv_rename,
            conv_delete, msg_list, chat_send, chat_stop,
            cmds::model_catalog, cmds::model_download, cmds::model_download_cancel,
            cmds::fs_root_add, cmds::fs_roots, cmds::fs_scan, cmds::fs_duplicates, cmds::fs_space_report, cmds::fs_zip,
            cmds::fs_zip_verify, cmds::fs_organize_plan, cmds::fs_organize_apply, cmds::fs_recycle_plan, cmds::fs_recycle,
            cmds::sys_overview, cmds::sys_top, cmds::app_register, cmds::app_list, cmds::app_remove, cmds::app_launch,
            cmds::proc_status, cmds::proc_stop, cmds::memory_add, cmds::memory_update, cmds::memory_delete, cmds::memory_list, cmds::memory_wipe,
            cmds::tool_approval_apply, cmds::bg_status, cmds::job_status, cmds::job_list, cmds::job_cancel, cmds::job_undo, cmds::reminder_snooze, cmds::bg_set, cmds::notify_test, cmds::reminder_add, cmds::reminder_list, cmds::reminder_enable, cmds::reminder_delete, cmds::table_save,
            cmds::table_list, cmds::table_get, cmds::table_delete, cmds::table_export, cmds::research_request,
            cmds::research_run, cmds::open_link
        ])
        .run(tauri::generate_context!())
        .expect("error while running NOVA");
}
