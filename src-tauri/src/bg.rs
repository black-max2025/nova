//! Reminders that survive closing NOVA and rebooting Windows: a per-user Scheduled Task runs
//! `nova-desktop.exe --reminder-tick --data-dir <dir>` every minute (no administrator rights). The tick fires due
//! reminders (atomic claim, so the running app and the tick never double-notify) and shows a Windows toast.

use nova_core::Core;
use serde::Serialize;
use std::path::Path;

#[cfg_attr(not(windows), allow(dead_code))]
pub const TASK_NAME: &str = "NOVA Reminder Tick";

#[derive(Debug, Serialize, Default, Clone)]
pub struct BgStatus {
    pub supported: bool,
    pub task_registered: bool,
    /// Windows notification master switch for the current user (None = could not be determined).
    pub toasts_enabled: Option<bool>,
    pub detail: String,
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const NO_WINDOW: u32 = 0x0800_0000;

    fn run(prog: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
        Command::new(prog).args(args).creation_flags(NO_WINDOW).output()
    }

    pub fn status() -> BgStatus {
        let reg = run("reg", &["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\PushNotifications", "/v", "ToastEnabled"]);
        let toasts = match reg {
            Ok(o) if o.status.success() => Some(!String::from_utf8_lossy(&o.stdout).contains("0x0")),
            _ => None, // value absent = default enabled, but we do not claim it
        };
        let q = run("schtasks", &["/Query", "/TN", TASK_NAME]);
        BgStatus {
            supported: true,
            task_registered: q.map(|o| o.status.success()).unwrap_or(false),
            toasts_enabled: toasts,
            detail: String::new(),
        }
    }

    pub fn register(exe: &Path, data_dir: &Path) -> Result<(), String> {
        let tr = format!("\"{}\" --reminder-tick --data-dir \"{}\"", exe.display(), data_dir.display());
        let o = run("schtasks", &["/Create", "/F", "/SC", "MINUTE", "/MO", "1", "/TN", TASK_NAME, "/TR", &tr]).map_err(|e| e.to_string())?;
        if o.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
        }
    }

    pub fn unregister() -> Result<(), String> {
        let o = run("schtasks", &["/Delete", "/F", "/TN", TASK_NAME]).map_err(|e| e.to_string())?;
        if o.status.success() || String::from_utf8_lossy(&o.stderr).to_lowercase().contains("cannot find") {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
        }
    }

    /// Native Windows toast through WinRT (title/body travel in environment variables, never in the script text).
    pub fn toast(title: &str, body: &str) -> Result<(), String> {
        const PS: &str = r#"
$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
$t=[Security.SecurityElement]::Escape($env:NOVA_TOAST_TITLE); $b=[Security.SecurityElement]::Escape($env:NOVA_TOAST_BODY)
$x=New-Object Windows.Data.Xml.Dom.XmlDocument
$x.LoadXml("<toast scenario='reminder'><visual><binding template='ToastGeneric'><text>$t</text><text>$b</text></binding></visual><audio src='ms-winsoundevent:Notification.Reminder'/></toast>")
$n=New-Object Windows.UI.Notifications.ToastNotification $x
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($n)
"#;
        let o = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", PS])
            .env("NOVA_TOAST_TITLE", title)
            .env("NOVA_TOAST_BODY", body)
            .creation_flags(NO_WINDOW)
            .output()
            .map_err(|e| e.to_string())?;
        if o.status.success() {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
        }
    }
}

#[cfg(not(windows))]
mod win {
    use super::*;
    pub fn status() -> BgStatus {
        BgStatus { detail: "background reminders are implemented for Windows only".into(), ..Default::default() }
    }
    pub fn register(_: &Path, _: &Path) -> Result<(), String> {
        Err("unsupported platform".into())
    }
    pub fn unregister() -> Result<(), String> {
        Ok(())
    }
    pub fn toast(_: &str, _: &str) -> Result<(), String> {
        Err("unsupported platform".into())
    }
}

pub use win::{register, status, toast, unregister};

/// `--reminder-tick`: fire what is due, then exit. Returns the number delivered.
pub fn tick(data_dir: &Path) -> usize {
    let Ok(core) = Core::open(data_dir) else { return 0 };
    let now = Core::now_unix();
    let due = core.reminders_fire_due(now).unwrap_or_default();
    for r in &due {
        let _ = toast(&r.title, if r.body.is_empty() { "NOVA reminder" } else { &r.body });
    }
    due.len()
}

/// Keep the scheduled task in line with the user's setting and whether any reminder is pending.
pub fn sync_task(core: &Core, exe: &Path, data_dir: &Path) {
    let on = core.setting_get_bool("reminders.background", true);
    let pending = core.reminder_list().map(|l| l.iter().any(|r| r.enabled)).unwrap_or(false);
    if on && pending {
        let _ = register(exe, data_dir);
    } else if !on {
        let _ = unregister();
    }
}
