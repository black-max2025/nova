//! Read-only storage inventory, protection policy and evidence-based usage classification.
//! Nothing here modifies the file system or reads file contents.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

// ---------------- protection policy ----------------

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Protection {
    pub class: &'static str,
    pub reason: &'static str,
    /// What to use instead of moving/deleting by hand.
    pub supported_way: &'static str,
}

const VM_EXT: &[&str] = &["vhd", "vhdx", "vmdk", "vdi", "qcow2", "ova", "vmx", "avhdx"];
const DB_EXT: &[&str] = &[
    "sqlite", "sqlite3", "db", "mdb", "accdb", "mdf", "ndf", "ldf", "edb", "ost", "pst", "wal",
    "shm",
];
const CLOUD_DIRS: &[&str] = &[
    "onedrive",
    "dropbox",
    "google drive",
    "icloud drive",
    "box sync",
    "mega",
];

/// Classify a path as protected. Protected paths may be scanned and reported but are never moved, renamed,
/// compressed or deleted by NOVA's file agent.
pub fn protection(path: &str) -> Option<Protection> {
    let p = path.replace('/', "\\").to_lowercase();
    let comps: Vec<&str> = p.split('\\').filter(|c| !c.is_empty()).collect();
    let has = |c: &str| comps.contains(&c);
    let after_drive = |name: &str| comps.get(1).is_some_and(|x| *x == name);
    if after_drive("windows") || has("system32") || has("syswow64") || has("winsxs") {
        return Some(Protection {
            class: "windows_system",
            reason: "Windows system folder",
            supported_way: "Storage Sense / Disk Cleanup / DISM",
        });
    }
    if has("$recycle.bin")
        || has("system volume information")
        || has("$windows.~bt")
        || has("$windows.~ws")
    {
        return Some(Protection {
            class: "windows_system",
            reason: "Windows-managed folder",
            supported_way: "Storage Sense / Disk Cleanup",
        });
    }
    if let Some(f) = comps.last() {
        if matches!(*f, "pagefile.sys" | "hiberfil.sys" | "swapfile.sys") {
            return Some(Protection {
                class: "windows_system",
                reason: "Windows paging/hibernation file",
                supported_way: "System settings (virtual memory / powercfg)",
            });
        }
    }
    if after_drive("program files")
        || after_drive("program files (x86)")
        || after_drive("programdata")
    {
        return Some(Protection {
            class: "installed_apps",
            reason: "Installed applications / shared app data",
            supported_way: "Settings → Apps → Uninstall",
        });
    }
    if has("appdata")
        || has("node_modules")
        || has(".git")
        || has(".cargo")
        || has(".rustup")
        || has(".nuget")
    {
        return Some(Protection {
            class: "app_managed",
            reason: "Application-managed data",
            supported_way: "the owning application's own cleanup",
        });
    }
    if comps
        .iter()
        .any(|c| CLOUD_DIRS.iter().any(|d| c.starts_with(d)))
    {
        return Some(Protection {
            class: "cloud_placeholder",
            reason: "Cloud-synced folder (files may be online-only placeholders)",
            supported_way: "the sync client (e.g. OneDrive 'Free up space')",
        });
    }
    let ext = Path::new(&p)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    if VM_EXT.contains(&ext) {
        return Some(Protection {
            class: "virtual_machine",
            reason: "Virtual machine disk",
            supported_way: "the hypervisor's own tools (shut down the VM first)",
        });
    }
    if DB_EXT.contains(&ext) {
        return Some(Protection {
            class: "active_database",
            reason: "Database file that may be in use",
            supported_way: "the owning application",
        });
    }
    None
}

/// True for Windows cloud placeholders / offline files (reading them would trigger a download).
pub fn is_cloud_placeholder_attr(attrs: u32) -> bool {
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x40000;
    const RECALL_ON_DATA: u32 = 0x400000;
    attrs & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA) != 0
}

// ---------------- inventory ----------------

#[derive(Debug, Clone, Serialize)]
pub struct FolderUsage {
    pub path: String,
    pub bytes: u64,
    pub files: u64,
    pub protected: Option<Protection>,
    pub access_denied: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Inventory {
    pub root: String,
    pub total_bytes: u64,
    pub total_files: u64,
    pub entries_visited: u64,
    /// The walk stopped at the entry cap: the numbers are a lower bound.
    pub truncated: bool,
    pub folders: Vec<FolderUsage>,
    pub top_files: Vec<(String, u64)>,
    pub access_denied: u64,
    /// Precise reason per inaccessible path (first 200); `access_denied` is the full count. Nothing is silently omitted.
    pub inaccessible: Vec<(String, String)>,
    pub cloud_placeholders: u64,
}

impl Inventory {
    fn deny(&mut self, path: &str, e: &std::io::Error) {
        self.access_denied += 1;
        if self.inaccessible.len() < 200 {
            self.inaccessible
                .push((path.to_string(), crate::classify_io(e)));
        }
    }
}

#[cfg(windows)]
fn attrs(m: &std::fs::Metadata) -> u32 {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes()
}
#[cfg(not(windows))]
fn attrs(_: &std::fs::Metadata) -> u32 {
    0
}

/// Metadata-only walk. Symbolic links / junctions are not followed. Locked or denied entries are counted, not fatal.
pub fn inventory(root: &str, max_entries: u64, top_n: usize) -> Inventory {
    let mut inv = Inventory {
        root: root.into(),
        total_bytes: 0,
        total_files: 0,
        entries_visited: 0,
        truncated: false,
        folders: vec![],
        top_files: vec![],
        access_denied: 0,
        inaccessible: vec![],
        cloud_placeholders: 0,
    };
    let mut tops: Vec<(String, u64)> = vec![];
    let mut loose = FolderUsage {
        path: format!("{root} (files directly here)"),
        bytes: 0,
        files: 0,
        protected: None,
        access_denied: 0,
    };
    let rd = match std::fs::read_dir(root) {
        Ok(r) => r,
        Err(e) => {
            inv.deny(root, &e);
            return inv;
        }
    };
    for ent in rd.flatten() {
        let path = ent.path();
        let md = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) => {
                inv.deny(&path.to_string_lossy(), &e);
                continue;
            }
        };
        if md.is_file() {
            loose.bytes += md.len();
            loose.files += 1;
            inv.entries_visited += 1;
            tops.push((path.to_string_lossy().into(), md.len()));
        } else if md.is_dir() && !md.file_type().is_symlink() {
            let mut fu = FolderUsage {
                path: path.to_string_lossy().into(),
                bytes: 0,
                files: 0,
                protected: protection(&path.to_string_lossy()),
                access_denied: 0,
            };
            walk(&path, &mut fu, &mut inv, &mut tops, max_entries);
            inv.folders.push(fu);
        }
        if inv.truncated {
            break;
        }
    }
    inv.total_bytes = loose.bytes + inv.folders.iter().map(|f| f.bytes).sum::<u64>();
    inv.total_files = loose.files + inv.folders.iter().map(|f| f.files).sum::<u64>();
    inv.folders.push(loose);
    inv.folders.sort_by_key(|f| std::cmp::Reverse(f.bytes));
    tops.sort_by_key(|x| std::cmp::Reverse(x.1));
    tops.truncate(top_n);
    inv.top_files = tops;
    inv
}

fn walk(
    dir: &Path,
    fu: &mut FolderUsage,
    inv: &mut Inventory,
    tops: &mut Vec<(String, u64)>,
    max: u64,
) {
    let mut stack: Vec<PathBuf> = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let rd = match std::fs::read_dir(&d) {
            Ok(r) => r,
            Err(e) => {
                fu.access_denied += 1;
                inv.deny(&d.to_string_lossy(), &e);
                continue;
            }
        };
        for ent in rd.flatten() {
            if inv.entries_visited >= max {
                inv.truncated = true;
                return;
            }
            inv.entries_visited += 1;
            let md = match std::fs::symlink_metadata(ent.path()) {
                Ok(m) => m,
                Err(e) => {
                    fu.access_denied += 1;
                    inv.deny(&ent.path().to_string_lossy(), &e);
                    continue;
                }
            };
            let ft = md.file_type();
            if ft.is_symlink() {
                continue;
            }
            if md.is_dir() {
                stack.push(ent.path());
            } else if md.is_file() {
                if is_cloud_placeholder_attr(attrs(&md)) {
                    inv.cloud_placeholders += 1; // size on disk is ~0; never counted as local usage
                    continue;
                }
                fu.bytes += md.len();
                fu.files += 1;
                if md.len() >= 50 * 1024 * 1024 {
                    tops.push((ent.path().to_string_lossy().into(), md.len()));
                    if tops.len() > 2000 {
                        tops.sort_by_key(|x| std::cmp::Reverse(x.1));
                        tops.truncate(200);
                    }
                }
            }
        }
    }
}

// ---------------- evidence-based usage classification ----------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsageFacts {
    pub pinned: bool,
    pub protected: bool,
    /// Times NOVA itself observed the user working with this file (reads/opens through NOVA) in the last 30 days / ever.
    pub nova_uses_30d: u32,
    pub nova_uses_total: u32,
    pub last_nova_use_age_days: Option<u64>,
    /// Only Some(..) when Windows last-access updates are enabled on the volume (see `last_access_reliable`).
    pub reliable_atime_age_days: Option<u64>,
    pub mtime_age_days: u64,
    pub in_active_project: bool,
    pub recent_shortcut_match: bool,
    pub duplicate_extra_copy: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Classification {
    pub class: &'static str, // frequent | occasional | rare | duplicate | unknown
    pub confidence: &'static str, // high | medium | low
    pub evidence: Vec<String>,
}

/// Age or last-access alone NEVER yields "rare": rare needs reliable last-access AND no NOVA use AND no active
/// project AND no recent-shortcut evidence AND an old modification time. Everything else without positive evidence
/// is "unknown" (with the reason), not "unused".
pub fn classify(f: &UsageFacts) -> Classification {
    let mut ev: Vec<String> = vec![];
    if f.protected {
        return Classification {
            class: "unknown",
            confidence: "high",
            evidence: vec!["protected_location_not_assessed".into()],
        };
    }
    if f.pinned {
        return Classification {
            class: "frequent",
            confidence: "high",
            evidence: vec!["pinned_by_user".into()],
        };
    }
    if f.nova_uses_30d >= 3 {
        ev.push(format!("opened_through_nova_{}x_in_30d", f.nova_uses_30d));
        return Classification {
            class: "frequent",
            confidence: "high",
            evidence: ev,
        };
    }
    if f.nova_uses_30d >= 1 {
        ev.push(format!("opened_through_nova_{}x_in_30d", f.nova_uses_30d));
        return Classification {
            class: "occasional",
            confidence: "high",
            evidence: ev,
        };
    }
    if f.in_active_project {
        return Classification {
            class: "frequent",
            confidence: "medium",
            evidence: vec!["inside_recently_modified_project".into()],
        };
    }
    if let Some(a) = f.reliable_atime_age_days {
        if a <= 7 {
            return Classification {
                class: "frequent",
                confidence: "medium",
                evidence: vec![format!("last_access_{a}d_ago_(access_updates_enabled)")],
            };
        }
        if a <= 90 {
            return Classification {
                class: "occasional",
                confidence: "medium",
                evidence: vec![format!("last_access_{a}d_ago_(access_updates_enabled)")],
            };
        }
    }
    if f.recent_shortcut_match {
        return Classification {
            class: "occasional",
            confidence: "low",
            evidence: vec!["name_matches_windows_recent_item".into()],
        };
    }
    if f.duplicate_extra_copy {
        return Classification {
            class: "duplicate",
            confidence: "high",
            evidence: vec!["identical_sha256_to_another_file".into()],
        };
    }
    if let Some(a) = f.reliable_atime_age_days {
        if a > 365 && f.mtime_age_days > 365 && f.nova_uses_total == 0 {
            return Classification {
                class: "rare",
                confidence: "medium",
                evidence: vec![
                    format!("last_access_{a}d_ago"),
                    format!("modified_{}d_ago", f.mtime_age_days),
                    "never_opened_through_nova".into(),
                    "not_in_active_project".into(),
                    "not_in_windows_recent".into(),
                ],
            };
        }
    }
    let why = if f.reliable_atime_age_days.is_none() {
        "last_access_not_reliable_on_this_volume"
    } else {
        "evidence_inconclusive"
    };
    ev.push(why.into());
    if f.mtime_age_days > 365 {
        ev.push("old_modification_date_alone_is_not_proof_of_disuse".into());
    }
    Classification {
        class: "unknown",
        confidence: "low",
        evidence: ev,
    }
}

/// Windows records last-access times only when `NtfsDisableLastAccessUpdate` bit 0 is clear.
pub fn last_access_reliable(reg_value: u32) -> bool {
    reg_value & 1 == 0
}

/// Parse the DWORD out of `reg query ... /v NtfsDisableLastAccessUpdate` output (e.g. `REG_DWORD    0x80000002`).
pub fn parse_reg_dword(out: &str) -> Option<u32> {
    let tok = out
        .split_whitespace()
        .skip_while(|t| *t != "REG_DWORD")
        .nth(1)?;
    u32::from_str_radix(tok.trim_start_matches("0x"), 16).ok()
}

// ---------------- Desktop / folder organization by context ----------------

fn base_name(p: &str) -> String {
    p.rsplit(['/', '\\']).next().unwrap_or("").to_string()
}
fn split_ext(name: &str) -> (String, String) {
    match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_lowercase(), e.to_lowercase()),
        _ => (name.to_lowercase(), String::new()),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextMove {
    pub from: String,
    pub to: String,
    pub context: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContextPlan {
    pub moves: Vec<ContextMove>,
    /// Left in place on purpose, with the reason.
    pub kept: Vec<(String, String)>,
}

fn category(ext: &str) -> &'static str {
    match ext {
        "pdf" | "doc" | "docx" | "txt" | "rtf" | "odt" | "md" | "ppt" | "pptx" => "Documents",
        "xls" | "xlsx" | "csv" | "ods" => "Spreadsheets",
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "svg" | "heic" => "Images",
        "mp4" | "mkv" | "avi" | "mov" | "mp3" | "wav" | "flac" | "m4a" => "Media",
        "zip" | "rar" | "7z" | "gz" | "tar" | "zst" => "Archives",
        "msi" | "exe" => "Installers",
        "py" | "rs" | "js" | "ts" | "c" | "cpp" | "h" | "java" | "cs" | "json" | "html" | "css" => {
            "Code"
        }
        _ => "Other",
    }
}

fn prefix_token(stem: &str) -> Option<String> {
    let t: String = stem.split(['-', '_', ' ', '.']).next()?.to_string();
    if t.chars().count() >= 3 && t.chars().any(|c| c.is_alphabetic()) {
        Some(t)
    } else {
        None
    }
}

/// Context plan for a flat folder such as the Desktop. `entries` are (path, is_dir). Shortcuts (.lnk/.url), desktop.ini,
/// folders, pinned and protected items are never moved; files that share a name stem with a shortcut are kept
/// (they are probably what the shortcut points to). Files sharing a name prefix (>= 3) form a project folder; the rest
/// go by category. Nothing is renamed and nothing is overwritten.
pub fn plan_by_context(root: &str, entries: &[(String, bool)], pinned: &[String]) -> ContextPlan {
    let mut plan = ContextPlan::default();
    let stems_of_shortcuts: Vec<String> = entries
        .iter()
        .filter_map(|(p, d)| {
            let (stem, e) = split_ext(&base_name(p));
            (!*d && (e == "lnk" || e == "url")).then_some(stem)
        })
        .collect();
    let mut cand: Vec<(&String, String, String)> = vec![];
    for (p, is_dir) in entries {
        let name = base_name(p);
        let (stem, ext) = split_ext(&name);
        let why = if *is_dir {
            Some("existing_folder")
        } else if ext == "lnk" || ext == "url" {
            Some("shortcut_preserved")
        } else if name.eq_ignore_ascii_case("desktop.ini") {
            Some("system_file")
        } else if pinned.iter().any(|x| x == p) {
            Some("pinned_by_user")
        } else if protection(p).is_some() {
            Some("protected")
        } else if stems_of_shortcuts.contains(&stem) {
            Some("has_shortcut_with_same_name")
        } else {
            None
        };
        match why {
            Some(w) => plan.kept.push((p.clone(), w.into())),
            None => cand.push((p, stem, ext)),
        }
    }
    let mut by_prefix: HashMap<String, usize> = HashMap::new();
    for (_, stem, _) in &cand {
        if let Some(t) = prefix_token(stem) {
            *by_prefix.entry(t).or_default() += 1;
        }
    }
    for (p, stem, ext) in cand {
        let (folder, ctx) =
            match prefix_token(&stem).filter(|t| by_prefix.get(t).copied().unwrap_or(0) >= 3) {
                Some(t) => (format!("Projects/{t}"), format!("project:{t}")),
                None => {
                    let c = category(&ext);
                    (c.to_string(), format!("category:{c}"))
                }
            };
        let name = Path::new(p)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let to = Path::new(root).join(&folder).join(&name);
        plan.moves.push(ContextMove {
            from: p.clone(),
            to: to.to_string_lossy().into(),
            context: ctx,
        });
    }
    plan
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_locations() {
        for p in [
            r"C:\Windows\System32\kernel32.dll",
            r"C:\Program Files\App\a.exe",
            r"C:\Users\me\AppData\Local\x.dat",
            r"C:\Users\me\OneDrive\Docs\a.docx",
            r"D:\VMs\win.vhdx",
            r"D:\data\store.sqlite",
            r"C:\pagefile.sys",
            r"C:\Users\me\proj\node_modules\x\i.js",
        ] {
            assert!(protection(p).is_some(), "{p}");
        }
        assert!(protection(r"C:\Users\me\Desktop\report.docx").is_none());
        assert!(protection(r"D:\Photos\a.jpg").is_none());
    }

    #[test]
    fn age_or_last_access_alone_is_never_rare() {
        let old = UsageFacts {
            mtime_age_days: 900,
            ..Default::default()
        };
        let c = classify(&old);
        assert_eq!(c.class, "unknown");
        assert!(c.evidence.iter().any(|e| e.contains("not_proof")));
        // last-access not reliable -> still unknown even if atime would look old
        let c = classify(&UsageFacts {
            mtime_age_days: 900,
            reliable_atime_age_days: None,
            ..Default::default()
        });
        assert_eq!(c.class, "unknown");
        // reliable old access but NOVA saw it used -> not rare
        let c = classify(&UsageFacts {
            mtime_age_days: 900,
            reliable_atime_age_days: Some(800),
            nova_uses_total: 2,
            ..Default::default()
        });
        assert_eq!(c.class, "unknown");
        // all independent evidence agrees -> rare, medium confidence, with the evidence recorded
        let c = classify(&UsageFacts {
            mtime_age_days: 900,
            reliable_atime_age_days: Some(800),
            ..Default::default()
        });
        assert_eq!((c.class, c.confidence), ("rare", "medium"));
        assert!(c.evidence.len() >= 4);
    }

    #[test]
    fn frequent_occasional_duplicate_and_pins() {
        assert_eq!(
            classify(&UsageFacts {
                pinned: true,
                mtime_age_days: 999,
                ..Default::default()
            })
            .class,
            "frequent"
        );
        assert_eq!(
            classify(&UsageFacts {
                nova_uses_30d: 4,
                ..Default::default()
            })
            .class,
            "frequent"
        );
        assert_eq!(
            classify(&UsageFacts {
                nova_uses_30d: 1,
                ..Default::default()
            })
            .class,
            "occasional"
        );
        assert_eq!(
            classify(&UsageFacts {
                reliable_atime_age_days: Some(3),
                ..Default::default()
            })
            .class,
            "frequent"
        );
        assert_eq!(
            classify(&UsageFacts {
                duplicate_extra_copy: true,
                mtime_age_days: 10,
                ..Default::default()
            })
            .class,
            "duplicate"
        );
        let p = classify(&UsageFacts {
            protected: true,
            pinned: true,
            ..Default::default()
        });
        assert_eq!(p.class, "unknown");
    }

    #[test]
    fn reg_value_parsing() {
        let out = "HKEY_LOCAL_MACHINE\\SYSTEM\\...\\FileSystem\n    NtfsDisableLastAccessUpdate    REG_DWORD    0x80000003\n";
        let v = parse_reg_dword(out).unwrap();
        assert!(!last_access_reliable(v));
        assert!(last_access_reliable(
            parse_reg_dword("X REG_DWORD 0x80000002").unwrap()
        ));
    }

    #[test]
    fn desktop_plan_keeps_shortcuts_pins_folders_and_groups_projects() {
        let r = r"C:\Users\me\Desktop";
        let e = |n: &str, d: bool| (format!(r"{r}\{n}"), d);
        let entries = vec![
            e("Chrome.lnk", false),
            e("Chrome.exe", false),
            e("Folder", true),
            e("desktop.ini", false),
            e("alpha-spec.docx", false),
            e("alpha-budget.xlsx", false),
            e("alpha-notes.txt", false),
            e("holiday.jpg", false),
            e("pinned.pdf", false),
        ];
        let plan = plan_by_context(r, &entries, &[format!(r"{r}\pinned.pdf")]);
        let to = |n: &str| {
            plan.moves
                .iter()
                .find(|m| m.from.ends_with(n))
                .map(|m| m.to.replace('\\', "/"))
        };
        assert!(to("alpha-spec.docx").unwrap().contains("Projects/alpha"));
        assert!(to("holiday.jpg").unwrap().contains("/Images/"));
        for kept in [
            "Chrome.lnk",
            "Chrome.exe",
            "Folder",
            "desktop.ini",
            "pinned.pdf",
        ] {
            assert!(plan.kept.iter().any(|k| k.0.ends_with(kept)), "{kept}");
            assert!(to(kept).is_none());
        }
    }

    #[test]
    fn inventory_counts_without_modifying() {
        let d = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(d.path().join("a/b")).unwrap();
        std::fs::write(d.path().join("a/b/x.bin"), vec![0u8; 1000]).unwrap();
        std::fs::write(d.path().join("top.txt"), "hello").unwrap();
        let inv = inventory(&d.path().to_string_lossy(), 1000, 5);
        assert_eq!(inv.total_files, 2);
        assert_eq!(inv.total_bytes, 1005);
        assert!(!inv.truncated);
        let small = inventory(&d.path().to_string_lossy(), 1, 5);
        assert!(small.truncated);
    }
}

// ---------------- dynamic storage discovery ----------------

#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    pub root: String,
    /// fixed | removable | network | optical | ramdisk | unknown
    pub kind: &'static str,
    pub total_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub readable: bool,
}

#[cfg(windows)]
pub fn volumes() -> Vec<Volume> {
    use windows_sys::Win32::Storage::FileSystem::{
        GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives,
    };
    let mask = unsafe { GetLogicalDrives() };
    let mut out = vec![];
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let w: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
        let kind = match unsafe { GetDriveTypeW(w.as_ptr()) } {
            2 => "removable",
            3 => "fixed",
            4 => "network",
            5 => "optical",
            6 => "ramdisk",
            _ => "unknown",
        };
        let (mut free, mut total, mut tf) = (0u64, 0u64, 0u64);
        let ok = unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut free, &mut total, &mut tf) } != 0;
        out.push(Volume {
            readable: ok && std::fs::read_dir(&root).is_ok(),
            root,
            kind,
            total_bytes: ok.then_some(total),
            free_bytes: ok.then_some(free),
        });
    }
    out
}

/// Non-Windows (tests/dev): mounted file systems from /proc/mounts, skipping pseudo file systems.
#[cfg(not(windows))]
pub fn volumes() -> Vec<Volume> {
    let m = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut out: Vec<Volume> = vec![];
    for l in m.lines() {
        let mut it = l.split_whitespace();
        let (dev, mnt, fs) = (
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
            it.next().unwrap_or(""),
        );
        if !dev.starts_with('/') && !matches!(fs, "nfs" | "cifs" | "smbfs") {
            continue;
        }
        let kind = if matches!(fs, "nfs" | "cifs" | "smbfs") {
            "network"
        } else {
            "fixed"
        };
        let mnt = mnt.replace("\\040", " ");
        if out.iter().any(|v| v.root == mnt) {
            continue;
        }
        out.push(Volume {
            readable: std::fs::read_dir(&mnt).is_ok(),
            root: mnt,
            kind,
            total_bytes: None,
            free_bytes: None,
        });
    }
    out
}

/// Well-known user folders that exist on this PC (profile, Desktop, Downloads, Documents, Pictures, Videos, Music).
/// Redirected folders (e.g. OneDrive-backed Desktop) are found as long as they live under the profile or OneDrive.
pub fn user_folders() -> Vec<(String, String)> {
    let home = std::env::var("USERPROFILE")
        .or_else(|_| std::env::var("HOME"))
        .unwrap_or_default();
    if home.is_empty() {
        return vec![];
    }
    let mut out = vec![("profile".to_string(), home.clone())];
    let bases = [home.clone(), std::env::var("OneDrive").unwrap_or_default()];
    for name in [
        "Desktop",
        "Downloads",
        "Documents",
        "Pictures",
        "Videos",
        "Music",
    ] {
        for b in bases.iter().filter(|b| !b.is_empty()) {
            let p = Path::new(b).join(name);
            if p.is_dir() && !out.iter().any(|(_, x)| *x == p.to_string_lossy()) {
                out.push((name.to_lowercase(), p.to_string_lossy().to_string()));
            }
        }
    }
    out
}
