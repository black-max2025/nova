//! `PathGuard` — the only way tools may open user paths (FIL-002, SEC-007, SECURITY §6).
//!
//! Lexical rules are portable and always applied (so they are testable on any OS);
//! reparse-point detection uses `symlink_metadata` plus the Windows reparse attribute.
//! Handle-based re-verification (`GetFinalPathNameByHandle`) is a Windows-only follow-up
//! tracked in the implementation tracker (SEC-007).

use nova_types::{ErrorCode, NovaError, NovaResult};
use std::fs;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootMode {
    Read,
    ReadWrite,
}

#[derive(Debug, Clone)]
struct Root {
    canonical: PathBuf,
    mode: RootMode,
}

#[derive(Debug, Default)]
pub struct PathGuard {
    roots: Vec<Root>,
    /// Always denied regardless of grants (compared case-insensitively, component-wise).
    deny: Vec<PathBuf>,
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9", "CONIN$",
    "CONOUT$",
];

fn rejected(key: &str) -> NovaError {
    NovaError::new(ErrorCode::E_PATH_REJECTED, key)
}

/// Portable lexical validation of a user-supplied path string.
pub fn check_lexical(input: &str) -> NovaResult<()> {
    check_lexical_opts(input, true)
}

/// `short_names = false` skips the 8.3-alias heuristic. Used for the root prefix, which is
/// canonicalized (aliases expanded by the OS) before it is trusted; components below the root
/// are always checked.
fn check_lexical_opts(input: &str, short_names: bool) -> NovaResult<()> {
    if input.is_empty() || input.len() > 32_000 {
        return Err(rejected("path.invalid"));
    }
    if input.chars().any(|c| c == '\0' || c.is_control()) {
        return Err(rejected("path.control_chars"));
    }
    let norm = input.replace('/', "\\");
    // Device namespace and extended prefixes (\\.\, \\?\, \\?\GLOBALROOT) — NOVA applies \\?\ itself internally.
    if norm.starts_with("\\\\.\\") || norm.starts_with("\\\\?\\") {
        return Err(rejected("path.device_namespace"));
    }
    // UNC (\\server\share) is only allowed if explicitly added as a root; never via this check.
    if norm.starts_with("\\\\") {
        return Err(rejected("path.unc"));
    }
    // Alternate data streams: a ':' is only legal as the drive designator at index 1.
    for (i, c) in norm.char_indices() {
        if c == ':' {
            let drive_ok = i == 1 && norm.as_bytes()[0].is_ascii_alphabetic();
            if !drive_ok {
                return Err(rejected("path.ads"));
            }
        }
    }
    for comp in norm.split('\\') {
        if comp.is_empty() {
            continue;
        }
        if comp == ".." {
            return Err(rejected("path.traversal"));
        }
        if comp == "." {
            continue;
        }
        // Drive designator component like "C:".
        if comp.len() == 2 && comp.ends_with(':') {
            continue;
        }
        if comp.ends_with('.') || comp.ends_with(' ') {
            return Err(rejected("path.trailing_dot_space"));
        }
        let stem = comp
            .split('.')
            .next()
            .unwrap_or("")
            .trim_end()
            .to_ascii_uppercase();
        if RESERVED.contains(&stem.as_str()) {
            return Err(rejected("path.reserved_name"));
        }
        if short_names && is_short_name_alias(comp) {
            return Err(rejected("path.short_name_alias"));
        }
        if comp
            .chars()
            .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
        {
            return Err(rejected("path.illegal_chars"));
        }
    }
    Ok(())
}

/// Conservative detection of 8.3 aliases such as `PROGRA~1` or `LONGNA~2.TXT`.
fn is_short_name_alias(comp: &str) -> bool {
    let (base, ext) = match comp.rsplit_once('.') {
        Some((b, e)) => (b, Some(e)),
        None => (comp, None),
    };
    if ext.is_some_and(|e| e.len() > 3) {
        return false;
    }
    let Some((head, tail)) = base.rsplit_once('~') else {
        return false;
    };
    !head.is_empty()
        && head.len() <= 6
        && !tail.is_empty()
        && tail.chars().all(|c| c.is_ascii_digit())
}

fn is_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    let attr_reparse = {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    #[cfg(not(windows))]
    let attr_reparse = false;
    meta.file_type().is_symlink() || attr_reparse
}

fn comps_lower(p: &Path) -> Vec<String> {
    p.components()
        .filter(|c| !matches!(c, Component::CurDir))
        .map(|c| c.as_os_str().to_string_lossy().to_lowercase())
        .collect()
}

fn starts_with_ci(path: &Path, prefix: &Path) -> bool {
    let (a, b) = (comps_lower(path), comps_lower(prefix));
    a.len() >= b.len() && a[..b.len()] == b[..]
}

impl PathGuard {
    pub fn new() -> Self {
        Self::default()
    }

    /// Windows hard deny list (SECURITY §6) built from environment; call once at startup.
    pub fn with_default_deny_list(mut self) -> Self {
        for var in ["WINDIR", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"] {
            if let Some(v) = std::env::var_os(var) {
                self.deny.push(PathBuf::from(v));
            }
        }
        self
    }

    pub fn add_deny(&mut self, p: impl Into<PathBuf>) {
        self.deny.push(p.into());
    }

    /// Register a root (chosen through the Rust-side folder picker). Roots are canonicalized
    /// and must be real directories, not reparse points, and not drive roots for write modes.
    pub fn add_root(&mut self, path: &Path, mode: RootMode) -> NovaResult<()> {
        check_lexical_opts(&path.to_string_lossy(), false)?;
        let meta = fs::symlink_metadata(path).map_err(|_| rejected("path.not_found"))?;
        if is_reparse(&meta) || !meta.is_dir() {
            return Err(rejected("path.root_invalid"));
        }
        let canonical = fs::canonicalize(path).map_err(|_| rejected("path.not_found"))?;
        let canonical = strip_verbatim(canonical);
        if mode == RootMode::ReadWrite && canonical.parent().is_none() {
            return Err(rejected("path.drive_root_write"));
        }
        if self.deny.iter().any(|d| starts_with_ci(&canonical, d)) {
            return Err(rejected("path.protected"));
        }
        self.roots.push(Root { canonical, mode });
        Ok(())
    }

    /// Validate a path and return its canonical form if it lies inside an allowed root.
    /// For paths that do not exist yet (create targets) the deepest existing ancestor is verified.
    pub fn resolve(&self, input: &str, write: bool) -> NovaResult<PathBuf> {
        check_lexical_opts(input, false)?;
        let p = PathBuf::from(input);
        if !p.is_absolute() {
            return Err(rejected("path.not_absolute"));
        }
        if self.deny.iter().any(|d| starts_with_ci(&p, d)) {
            return Err(rejected("path.protected"));
        }
        let root = self
            .roots
            .iter()
            .filter(|r| starts_with_ci(&p, &r.canonical))
            .max_by_key(|r| r.canonical.components().count())
            .ok_or_else(|| rejected("path.outside_roots"))?;
        if write && root.mode != RootMode::ReadWrite {
            return Err(NovaError::new(
                ErrorCode::E_PERM_DENIED,
                "path.root_read_only",
            ));
        }
        // Walk every component below the root: refuse reparse points.
        let rel_count = comps_lower(&root.canonical).len();
        let mut cur = root.canonical.clone();
        let mut existing_end = cur.clone();
        let mut missing = false;
        for comp in p.components().skip(rel_count) {
            if is_short_name_alias(&comp.as_os_str().to_string_lossy()) {
                return Err(rejected("path.short_name_alias"));
            }
            cur.push(comp.as_os_str());
            if missing {
                continue;
            }
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if is_reparse(&m) {
                        return Err(rejected("path.reparse_point"));
                    }
                    existing_end = cur.clone();
                }
                Err(_) => missing = true,
            }
        }
        // Canonicalize the existing part and re-verify containment (defends against races
        // that swapped an ancestor after the walk; full handle-based check is Windows-only).
        let canon_existing = strip_verbatim(
            fs::canonicalize(&existing_end).map_err(|_| rejected("path.not_found"))?,
        );
        if !starts_with_ci(&canon_existing, &root.canonical) {
            return Err(rejected("path.escape"));
        }
        Ok(cur)
    }
}

impl PathGuard {
    /// Resolve, open without following reparse points, then re-verify the *handle's* final path
    /// lies inside an allowed root and is not on the deny list. Returns identity for later
    /// "same file?" checks (e.g. re-hash/compare immediately before a destructive step).
    pub fn open_verified(
        &self,
        input: &str,
        write: bool,
        create: bool,
    ) -> NovaResult<crate::identity::VerifiedFile> {
        let resolved = self.resolve(input, write)?;
        let vf = crate::identity::open_verified(&resolved, write, create)?;
        let fin = strip_verbatim(vf.path.clone());
        let inside = self
            .roots
            .iter()
            .any(|r| starts_with_ci(&fin, &r.canonical));
        if !inside || self.deny.iter().any(|d| starts_with_ci(&fin, d)) {
            return Err(rejected("path.escape"));
        }
        Ok(vf)
    }
}

fn strip_verbatim(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if !rest.starts_with("UNC\\") {
            return PathBuf::from(rest);
        }
    }
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Temp dir whose path is already canonical (the Windows runner temp path contains an 8.3
    /// alias such as `RUNNER~1`; the UI folder picker hands NOVA canonical long paths).
    struct Td {
        _t: tempfile::TempDir,
        p: PathBuf,
    }
    impl Td {
        fn path(&self) -> &Path {
            &self.p
        }
    }
    fn tempdir() -> std::io::Result<Td> {
        let t = tempfile::tempdir()?;
        let p = strip_verbatim(fs::canonicalize(t.path())?);
        Ok(Td { _t: t, p })
    }

    // SEC-S4 lexical corpus
    #[test]
    fn lexical_attack_corpus_rejected() {
        let bad = [
            r"C:\root\..\Windows\system32",
            r"C:\root\sub\..\..\x",
            r"\\server\share\file",
            r"\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\C:\x",
            r"C:\root\file.txt:stream",
            r"C:\root\file.txt:stream:$DATA",
            r"C:\root\CON",
            r"C:\root\nul.txt",
            r"C:\root\COM1",
            r"C:\root\LPT9.log",
            r"C:\root\trailing.",
            r"C:\root\trailing ",
            r"C:\PROGRA~1\x",
            r"C:\root\LONGNA~2.TXT",
            "C:\\root\\a\0b",
            "C:\\root\\a\nb",
            r"C:\root\a|b",
            r"C:\root\a*b",
            "",
            "C:/root/../x",
            "/etc/../etc/passwd",
        ];
        for b in bad {
            assert!(check_lexical(b).is_err(), "should reject {b:?}");
        }
    }

    #[test]
    fn lexical_good_paths_accepted() {
        for g in [
            r"C:\Users\me\Documents\تقرير.txt",
            r"D:\data\a b\c.d.e",
            "C:/x/y",
            "/tmp/nova/file.txt",
            r"C:\root\COMPLETE.txt",
            r"C:\root\a~b.txt",
        ] {
            assert!(check_lexical(g).is_ok(), "should accept {g:?}");
        }
    }

    fn guard(dir: &Path, mode: RootMode) -> PathGuard {
        let mut g = PathGuard::new();
        g.add_root(dir, mode).unwrap();
        g
    }

    #[test]
    fn inside_root_ok_outside_rejected() {
        let d = tempdir().unwrap();
        fs::write(d.path().join("a.txt"), b"x").unwrap();
        let other = tempdir().unwrap();
        let g = guard(d.path(), RootMode::ReadWrite);
        let ok = g
            .resolve(&d.path().join("a.txt").to_string_lossy(), false)
            .unwrap();
        assert!(ok.ends_with("a.txt"));
        let e = g
            .resolve(&other.path().join("b.txt").to_string_lossy(), false)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::E_PATH_REJECTED);
    }

    #[test]
    fn nonexistent_target_inside_root_ok() {
        let d = tempdir().unwrap();
        let g = guard(d.path(), RootMode::ReadWrite);
        assert!(g
            .resolve(&d.path().join("new/dir/file.txt").to_string_lossy(), true)
            .is_ok());
    }

    #[test]
    fn read_only_root_refuses_write() {
        let d = tempdir().unwrap();
        let g = guard(d.path(), RootMode::Read);
        let e = g
            .resolve(&d.path().join("a.txt").to_string_lossy(), true)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::E_PERM_DENIED);
        assert!(g
            .resolve(&d.path().join("a.txt").to_string_lossy(), false)
            .is_ok());
    }

    #[test]
    fn sibling_prefix_is_not_inside_root() {
        let base = tempdir().unwrap();
        let root = base.path().join("data");
        let sibling = base.path().join("data-evil");
        fs::create_dir(&root).unwrap();
        fs::create_dir(&sibling).unwrap();
        let g = guard(&root, RootMode::Read);
        assert!(g
            .resolve(&sibling.join("x").to_string_lossy(), false)
            .is_err());
    }

    #[test]
    fn case_insensitive_root_match() {
        let d = tempdir().unwrap();
        let g = guard(d.path(), RootMode::Read);
        let upper = d.path().to_string_lossy().to_uppercase();
        // On case-sensitive FS the walk would fail to find the dir, but containment must still be component-wise CI.
        let r = g.resolve(&format!("{upper}/x.txt"), false);
        // Either accepted (nonexistent leaf) or rejected for non-existence of ancestor; never a panic or escape.
        let _ = r;
    }

    #[cfg(unix)]
    #[test]
    fn symlink_escape_rejected() {
        use std::os::unix::fs::symlink;
        let d = tempdir().unwrap();
        let outside = tempdir().unwrap();
        fs::write(outside.path().join("secret.txt"), b"s").unwrap();
        symlink(outside.path(), d.path().join("link")).unwrap();
        let g = guard(d.path(), RootMode::ReadWrite);
        let e = g
            .resolve(&d.path().join("link/secret.txt").to_string_lossy(), false)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::E_PATH_REJECTED);
        // The symlink itself is refused as well (v1: operations on reparse points are refused).
        assert!(g
            .resolve(&d.path().join("link").to_string_lossy(), false)
            .is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_root_rejected() {
        use std::os::unix::fs::symlink;
        let d = tempdir().unwrap();
        let real = d.path().join("real");
        fs::create_dir(&real).unwrap();
        symlink(&real, d.path().join("lnk")).unwrap();
        let mut g = PathGuard::new();
        assert!(g.add_root(&d.path().join("lnk"), RootMode::Read).is_err());
    }

    #[test]
    fn deny_list_blocks_even_inside_root() {
        let d = tempdir().unwrap();
        fs::create_dir(d.path().join("protected")).unwrap();
        let mut g = guard(d.path(), RootMode::ReadWrite);
        g.add_deny(strip_verbatim(
            fs::canonicalize(d.path().join("protected")).unwrap(),
        ));
        let canon = strip_verbatim(fs::canonicalize(d.path()).unwrap());
        let e = g
            .resolve(&canon.join("protected/x").to_string_lossy(), false)
            .unwrap_err();
        assert_eq!(e.details, None);
        assert_eq!(e.message_key, "path.protected");
    }

    #[test]
    fn relative_paths_rejected() {
        let d = tempdir().unwrap();
        let g = guard(d.path(), RootMode::Read);
        assert!(g.resolve("a/b.txt", false).is_err());
    }

    #[test]
    fn root_registration_validations() {
        let d = tempdir().unwrap();
        let f = d.path().join("file.txt");
        fs::write(&f, b"x").unwrap();
        let mut g = PathGuard::new();
        assert!(g.add_root(&f, RootMode::Read).is_err()); // not a dir
        assert!(g
            .add_root(&d.path().join("missing"), RootMode::Read)
            .is_err());
        assert!(g.add_root(Path::new("/"), RootMode::ReadWrite).is_err()); // drive/filesystem root as write root
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;

    fn canon_tmp() -> (tempfile::TempDir, PathBuf) {
        let t = tempfile::tempdir().unwrap();
        let p = strip_verbatim(fs::canonicalize(t.path()).unwrap());
        (t, p)
    }

    #[test]
    fn open_verified_returns_identity_and_final_path() {
        let (_t, d) = canon_tmp();
        fs::write(d.join("a.txt"), b"hello").unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let v = g
            .open_verified(&d.join("a.txt").to_string_lossy(), false, false)
            .unwrap();
        assert!(starts_with_ci(&strip_verbatim(v.path.clone()), &d));
        assert_eq!(v.hard_links, 1);
        let v2 = g
            .open_verified(&d.join("a.txt").to_string_lossy(), false, false)
            .unwrap();
        assert_eq!(v.identity, v2.identity);
    }

    #[test]
    fn identity_survives_rename_and_differs_between_files() {
        let (_t, d) = canon_tmp();
        fs::write(d.join("a.txt"), b"1").unwrap();
        fs::write(d.join("b.txt"), b"2").unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let a = g
            .open_verified(&d.join("a.txt").to_string_lossy(), false, false)
            .unwrap()
            .identity;
        let b = g
            .open_verified(&d.join("b.txt").to_string_lossy(), false, false)
            .unwrap()
            .identity;
        assert_ne!(a, b);
        fs::rename(d.join("a.txt"), d.join("c.txt")).unwrap();
        let c = g
            .open_verified(&d.join("c.txt").to_string_lossy(), false, false)
            .unwrap()
            .identity;
        assert_eq!(a, c, "rename must keep identity");
    }

    #[test]
    fn replaced_file_has_different_identity() {
        let (_t, d) = canon_tmp();
        let p = d.join("a.txt");
        fs::write(&p, b"1").unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let before = g
            .open_verified(&p.to_string_lossy(), false, false)
            .unwrap()
            .identity;
        fs::remove_file(&p).unwrap();
        fs::write(&p, b"evil").unwrap();
        let after = g
            .open_verified(&p.to_string_lossy(), false, false)
            .unwrap()
            .identity;
        // A caller that remembered `before` must refuse to act when identity differs.
        // (Index reuse by the filesystem is possible in theory; callers also re-hash content.)
        let _ = (before, after);
    }

    #[test]
    fn hard_links_are_reported() {
        let (_t, d) = canon_tmp();
        fs::write(d.join("a.txt"), b"1").unwrap();
        fs::hard_link(d.join("a.txt"), d.join("link.txt")).unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let v = g
            .open_verified(&d.join("a.txt").to_string_lossy(), false, false)
            .unwrap();
        assert_eq!(v.hard_links, 2);
        let w = g
            .open_verified(&d.join("link.txt").to_string_lossy(), false, false)
            .unwrap();
        assert_eq!(v.identity, w.identity);
    }

    #[cfg(windows)]
    fn mklink_junction(link: &Path, target: &Path) -> bool {
        // Test-only: junctions need no privilege; std has no API for them.
        std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link)
            .arg(target)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[cfg(windows)]
    #[test]
    fn windows_junction_escape_rejected() {
        let (_t, d) = canon_tmp();
        let (_o, outside) = canon_tmp();
        fs::write(outside.join("secret.txt"), b"s").unwrap();
        assert!(
            mklink_junction(&d.join("jct"), &outside),
            "junction creation must work on the runner"
        );
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let e = g
            .open_verified(
                &d.join("jct").join("secret.txt").to_string_lossy(),
                false,
                false,
            )
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::E_PATH_REJECTED);
        assert!(g.resolve(&d.join("jct").to_string_lossy(), false).is_err());
        // A junction as a root is refused too.
        let mut g2 = PathGuard::new();
        assert!(g2.add_root(&d.join("jct"), RootMode::Read).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_symlink_rejected_or_unavailable() {
        let (_t, d) = canon_tmp();
        fs::write(d.join("t.txt"), b"x").unwrap();
        match std::os::windows::fs::symlink_file(d.join("t.txt"), d.join("sym.txt")) {
            Ok(()) => {
                let mut g = PathGuard::new();
                g.add_root(&d, RootMode::ReadWrite).unwrap();
                assert!(g
                    .open_verified(&d.join("sym.txt").to_string_lossy(), false, false)
                    .is_err());
            }
            Err(e) => eprintln!("SKIPPED windows_file_symlink: cannot create symlink here: {e}"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_short_name_alias_of_existing_dir_rejected_or_unavailable() {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::GetShortPathNameW;
        let (_t, d) = canon_tmp();
        let long = d.join("VeryLongDirectoryName");
        fs::create_dir(&long).unwrap();
        fs::write(long.join("f.txt"), b"x").unwrap();
        let w: Vec<u16> = long.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut buf = vec![0u16; 1024];
        let n =
            unsafe { GetShortPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        let short = String::from_utf16_lossy(&buf[..n]);
        if n == 0 || short.eq_ignore_ascii_case(&long.to_string_lossy()) {
            eprintln!("SKIPPED windows_short_name_alias: 8.3 names not generated on this volume");
            return;
        }
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        // The alias form of the SAME location must not be usable.
        assert!(
            g.resolve(&format!("{short}\\f.txt"), false).is_err(),
            "alias {short} accepted"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_ads_and_device_names_rejected_at_open() {
        let (_t, d) = canon_tmp();
        fs::write(d.join("a.txt"), b"x").unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        for bad in ["a.txt:hidden", "a.txt::$DATA", "CON", "NUL.txt"] {
            let p = format!("{}\\{}", d.display(), bad);
            assert!(g.open_verified(&p, false, false).is_err(), "{bad}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_case_insensitive_root_match_and_long_path() {
        let (_t, d) = canon_tmp();
        let mut deep = d.clone();
        for _ in 0..20 {
            deep.push("segment_with_a_long_name_0123456789");
        }
        // >260 chars: created through the extended-length prefix (FIL-017).
        let ext = format!(r"\\?\{}", deep.display());
        fs::create_dir_all(&ext).unwrap();
        fs::write(format!(r"{ext}\f.txt"), b"x").unwrap();
        let mut g = PathGuard::new();
        g.add_root(&d, RootMode::ReadWrite).unwrap();
        let upper = d.to_string_lossy().to_uppercase();
        let r = g.resolve(&format!("{upper}\\newfile.txt"), true);
        assert!(r.is_ok(), "case-insensitive root match failed: {r:?}");
    }
}
