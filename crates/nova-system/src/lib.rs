//! Computer management: real CPU/RAM/process statistics and launching of *approved* applications only.
//! No shell, no arguments from callers, no arbitrary command execution. NOVA can only stop processes it started.
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::Serialize;
use sha2::{Digest, Sha256};
use sysinfo::{Pid, ProcessesToUpdate, System};

fn err(c: ErrorCode, k: &str) -> NovaError {
    NovaError::new(c, k)
}

#[derive(Debug, Clone, Serialize)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f32,
    pub memory: u64,
    pub started_by_nova: bool,
}
#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub cpu_percent: f32,
    pub ram_used: u64,
    pub ram_total: u64,
    pub process_count: usize,
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub enum RunState {
    Running { memory: u64, cpu_percent: f32 },
    Exited { code: Option<i32> },
}

pub struct SystemMonitor {
    sys: System,
    children: HashMap<u32, Child>,
}

impl Default for SystemMonitor {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemMonitor {
    pub fn new() -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        sys.refresh_processes(ProcessesToUpdate::All, true);
        Self {
            sys,
            children: HashMap::new(),
        }
    }

    /// Call at intervals >= ~200 ms apart for meaningful CPU percentages.
    pub fn refresh(&mut self) -> Overview {
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        self.sys.refresh_processes(ProcessesToUpdate::All, true);
        Overview {
            cpu_percent: self.sys.global_cpu_usage(),
            ram_used: self.sys.used_memory(),
            ram_total: self.sys.total_memory(),
            process_count: self.sys.processes().len(),
        }
    }

    /// Resource-heavy processes. `by_memory` selects the sort key.
    pub fn top(&self, n: usize, by_memory: bool) -> Vec<ProcInfo> {
        let mut v: Vec<ProcInfo> = self
            .sys
            .processes()
            .iter()
            .map(|(pid, p)| ProcInfo {
                pid: pid.as_u32(),
                name: p.name().to_string_lossy().to_string(),
                cpu_percent: p.cpu_usage(),
                memory: p.memory(),
                started_by_nova: self.children.contains_key(&pid.as_u32()),
            })
            .collect();
        if by_memory {
            v.sort_by_key(|p| std::cmp::Reverse(p.memory));
        } else {
            v.sort_by(|a, b| {
                b.cpu_percent
                    .partial_cmp(&a.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        }
        v.truncate(n.min(200));
        v
    }

    /// Launch an approved application. `expected_sha256` is the hash recorded when the user approved it; if the file
    /// changed since, launching is refused. No arguments are ever passed.
    pub fn launch(&mut self, path: &str, expected_sha256: &str) -> NovaResult<u32> {
        let p = validate_exe(Path::new(path))?;
        let h = sha256_file(&p)?;
        if !h.eq_ignore_ascii_case(expected_sha256) {
            return Err(err(ErrorCode::E_CONFLICT, "app.changed_since_approval"));
        }
        let dir = p
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        let child = Command::new(&p)
            .current_dir(dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| err(ErrorCode::E_INTERNAL, "app.spawn_failed"))?;
        let pid = child.id();
        self.children.insert(pid, child);
        Ok(pid)
    }

    pub fn status(&mut self, pid: u32) -> NovaResult<RunState> {
        let c = self
            .children
            .get_mut(&pid)
            .ok_or_else(|| err(ErrorCode::E_NOT_FOUND, "app.not_started_by_nova"))?;
        match c.try_wait() {
            Ok(Some(st)) => Ok(RunState::Exited { code: st.code() }),
            Ok(None) => {
                self.sys
                    .refresh_processes(ProcessesToUpdate::Some(&[Pid::from_u32(pid)]), true);
                let (memory, cpu_percent) = self
                    .sys
                    .process(Pid::from_u32(pid))
                    .map(|p| (p.memory(), p.cpu_usage()))
                    .unwrap_or((0, 0.0));
                Ok(RunState::Running {
                    memory,
                    cpu_percent,
                })
            }
            Err(_) => Err(err(ErrorCode::E_INTERNAL, "app.status_failed")),
        }
    }

    /// Terminate a process that NOVA itself launched. Other PIDs are refused.
    pub fn stop(&mut self, pid: u32) -> NovaResult<()> {
        let mut c = self
            .children
            .remove(&pid)
            .ok_or_else(|| err(ErrorCode::E_PERM_DENIED, "app.not_started_by_nova"))?;
        let _ = c.kill();
        let _ = c.wait();
        Ok(())
    }
}

pub fn sha256_file(p: &Path) -> NovaResult<String> {
    use std::io::Read;
    let mut f =
        std::fs::File::open(p).map_err(|_| err(ErrorCode::E_NOT_FOUND, "app.unreadable"))?;
    let mut h = Sha256::new();
    let mut b = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut b)
            .map_err(|_| err(ErrorCode::E_INTERNAL, "app.read_failed"))?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// Absolute, existing, regular executable file; not a UNC/device path; canonicalised. Windows: must end in `.exe`.
pub fn validate_exe(p: &Path) -> NovaResult<PathBuf> {
    let s = p.to_string_lossy();
    if !p.is_absolute() || s.starts_with(r"\\") || s.contains('\0') {
        return Err(err(ErrorCode::E_PATH_REJECTED, "app.bad_path"));
    }
    let c = std::fs::canonicalize(p).map_err(|_| err(ErrorCode::E_NOT_FOUND, "app.not_found"))?;
    let c = PathBuf::from(c.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let md = std::fs::metadata(&c).map_err(|_| err(ErrorCode::E_NOT_FOUND, "app.not_found"))?;
    if !md.is_file() {
        return Err(err(ErrorCode::E_VALIDATION, "app.not_a_file"));
    }
    #[cfg(windows)]
    if !c.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        return Err(err(ErrorCode::E_VALIDATION, "app.not_exe"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if md.permissions().mode() & 0o111 == 0 {
            return Err(err(ErrorCode::E_VALIDATION, "app.not_exe"));
        }
    }
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overview_and_top_are_real() {
        let mut m = SystemMonitor::new();
        std::thread::sleep(std::time::Duration::from_millis(300));
        let o = m.refresh();
        assert!(o.ram_total > 0 && o.ram_used > 0 && o.ram_used <= o.ram_total);
        assert!(o.process_count > 0);
        let t = m.top(5, true);
        assert!(!t.is_empty() && t.len() <= 5);
        assert!(t.windows(2).all(|w| w[0].memory >= w[1].memory));
        let me = std::process::id();
        assert!(
            m.top(10_000, true).iter().any(|p| p.pid == me),
            "own process must be listed"
        );
    }

    #[test]
    fn validate_rejects_bad_paths() {
        assert!(validate_exe(Path::new("relative.exe")).is_err());
        assert!(validate_exe(Path::new(r"\\server\share\x.exe")).is_err());
        let d = tempfile::tempdir().unwrap();
        assert!(validate_exe(d.path()).is_err());
        let f = d.path().join("data.txt");
        std::fs::write(&f, b"x").unwrap();
        assert!(
            validate_exe(&f).is_err(),
            "non-executable file must be rejected"
        );
        assert!(validate_exe(&d.path().join("missing.exe")).is_err());
    }

    #[cfg(unix)]
    fn script(dir: &Path, body: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("app.sh");
        std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::canonicalize(p).unwrap()
    }

    #[cfg(unix)]
    #[test]
    fn launch_monitor_stop_and_tamper_detection() {
        let d = tempfile::tempdir().unwrap();
        let p = script(d.path(), "sleep 30");
        let h = sha256_file(&p).unwrap();
        let mut m = SystemMonitor::new();
        let pid = m.launch(p.to_str().unwrap(), &h).unwrap();
        assert!(matches!(m.status(pid).unwrap(), RunState::Running { .. }));
        assert!(m
            .top(100_000, true)
            .iter()
            .any(|x| x.pid == pid && x.started_by_nova));
        // foreign PIDs cannot be stopped
        assert_eq!(
            m.stop(std::process::id()).unwrap_err().code,
            ErrorCode::E_PERM_DENIED
        );
        m.stop(pid).unwrap();
        assert_eq!(m.status(pid).unwrap_err().code, ErrorCode::E_NOT_FOUND);
        // altered after approval -> refused
        std::fs::write(&p, "#!/bin/sh\necho changed\n").unwrap();
        assert_eq!(
            m.launch(p.to_str().unwrap(), &h).unwrap_err().code,
            ErrorCode::E_CONFLICT
        );
    }

    #[cfg(unix)]
    #[test]
    fn exit_is_reported() {
        let d = tempfile::tempdir().unwrap();
        let p = script(d.path(), "exit 3");
        let h = sha256_file(&p).unwrap();
        let mut m = SystemMonitor::new();
        let pid = m.launch(p.to_str().unwrap(), &h).unwrap();
        let mut st = m.status(pid).unwrap();
        for _ in 0..50 {
            if matches!(st, RunState::Exited { .. }) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            st = m.status(pid).unwrap();
        }
        assert_eq!(st, RunState::Exited { code: Some(3) });
    }

    #[cfg(windows)]
    #[test]
    fn windows_launch_real_exe_and_tamper_detection() {
        let d = tempfile::tempdir().unwrap();
        let sys32 = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let p = d.path().join("copy-of-cmd.exe");
        std::fs::copy(Path::new(&sys32).join("System32").join("cmd.exe"), &p).unwrap();
        let p = validate_exe(&p).unwrap();
        let h = sha256_file(&p).unwrap();
        let mut m = SystemMonitor::new();
        let pid = m.launch(p.to_str().unwrap(), &h).unwrap(); // cmd.exe with null stdin exits promptly
        let mut st = m.status(pid).unwrap();
        for _ in 0..100 {
            if matches!(st, RunState::Exited { .. }) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
            st = m.status(pid).unwrap();
        }
        assert!(matches!(st, RunState::Exited { .. }), "{st:?}");
        assert_eq!(
            m.launch(p.to_str().unwrap(), &"0".repeat(64))
                .unwrap_err()
                .code,
            ErrorCode::E_CONFLICT
        );
    }
}
