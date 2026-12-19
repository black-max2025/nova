//! File management: scan, filter, duplicate detection by content hash, ZIP create/verify/safe-extract,
//! organization plans and Recycle Bin removal. Every path goes through `PathGuard`; destructive steps never
//! run here without a verified plan (identity + content hash re-checked immediately before acting).
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use nova_policy::path_guard::PathGuard;
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_FILES: usize = 250_000;
pub const MAX_ZIP_ENTRIES: usize = 100_000;
pub const MAX_UNPACKED_BYTES: u64 = 20 * 1024 * 1024 * 1024; // zip-bomb guard
pub const MAX_RATIO: u64 = 200; // uncompressed/compressed per entry

fn err(code: ErrorCode, key: &str) -> NovaError {
    NovaError::new(code, key)
}
fn io(_: std::io::Error) -> NovaError {
    err(ErrorCode::E_INTERNAL, "io.error")
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub modified: u64, // unix seconds
    pub ext: String,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Filter {
    pub exts: Vec<String>,
    pub name_contains: Option<String>,
    pub min_size: Option<u64>,
    pub max_size: Option<u64>,
    pub modified_after: Option<u64>,
    pub modified_before: Option<u64>,
}

impl Filter {
    pub fn matches(&self, e: &FileEntry) -> bool {
        if !self.exts.is_empty() && !self.exts.iter().any(|x| x.eq_ignore_ascii_case(&e.ext)) {
            return false;
        }
        if let Some(n) = &self.name_contains {
            let name = Path::new(&e.path)
                .file_name()
                .map(|s| s.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if !name.contains(&n.to_lowercase()) {
                return false;
            }
        }
        self.min_size.is_none_or(|m| e.size >= m)
            && self.max_size.is_none_or(|m| e.size <= m)
            && self.modified_after.is_none_or(|m| e.modified >= m)
            && self.modified_before.is_none_or(|m| e.modified <= m)
    }
}

#[cfg(windows)]
fn is_reparse(md: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    md.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn is_reparse(md: &std::fs::Metadata) -> bool {
    md.file_type().is_symlink()
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ScanResult {
    pub root: String,
    pub files: Vec<FileEntry>,
    pub skipped_reparse_or_denied: usize,
    /// Precise reason for (up to 200 of) the skipped paths; `skipped_reparse_or_denied` is the full count.
    pub skipped_paths: Vec<(String, String)>,
    pub truncated: bool,
}

/// Recursively list regular files under `root` (must be inside an allowed root). Reparse points/symlinks are never
/// followed or listed. Every directory is validated by the guard.
pub mod storage;

pub fn scan(guard: &PathGuard, root: &str, filter: &Filter) -> NovaResult<ScanResult> {
    let root_p = guard.resolve(root, false)?;
    let mut out = Vec::new();
    let mut skipped = 0usize;
    let mut skipped_paths: Vec<(String, String)> = Vec::new();
    let mut note = |p: &str, why: String| {
        if skipped_paths.len() < 200 {
            skipped_paths.push((p.to_string(), why));
        }
    };
    let mut stack = vec![root_p.clone()];
    let mut truncated = false;
    while let Some(dir) = stack.pop() {
        let ds = dir.to_string_lossy().to_string();
        if guard.resolve(&ds, false).is_err() {
            skipped += 1;
            note(&ds, "outside_granted_folders".into());
            continue;
        }
        let rd = match std::fs::read_dir(&dir) {
            Ok(r) => r,
            Err(e) => {
                skipped += 1;
                note(&ds, classify_io(&e));
                continue;
            }
        };
        for ent in rd.flatten() {
            let md = match std::fs::symlink_metadata(ent.path()) {
                Ok(m) => m,
                Err(e) => {
                    skipped += 1;
                    note(&ent.path().to_string_lossy(), classify_io(&e));
                    continue;
                }
            };
            if is_reparse(&md) {
                skipped += 1;
                note(
                    &ent.path().to_string_lossy(),
                    "link_or_reparse_point_not_followed".into(),
                );
                continue;
            }
            if md.is_dir() {
                stack.push(ent.path());
            } else if md.is_file() {
                let p = ent.path();
                let fe = FileEntry {
                    path: p.to_string_lossy().to_string(),
                    size: md.len(),
                    modified: md
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0),
                    ext: p
                        .extension()
                        .map(|e| e.to_string_lossy().to_lowercase())
                        .unwrap_or_default(),
                };
                if filter.matches(&fe) {
                    if out.len() >= MAX_FILES {
                        truncated = true;
                        break;
                    }
                    out.push(fe);
                }
            }
        }
        if truncated {
            break;
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    Ok(ScanResult {
        root: root_p.to_string_lossy().to_string(),
        files: out,
        skipped_reparse_or_denied: skipped,
        skipped_paths,
        truncated,
    })
}

fn hash_reader<R: Read>(mut r: R, limit: Option<usize>) -> NovaResult<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut left = limit.unwrap_or(usize::MAX);
    while left > 0 {
        let want = buf.len().min(left);
        let n = r.read(&mut buf[..want]).map_err(io)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        left -= n;
    }
    Ok(hex::encode(h.finalize()))
}

/// SHA-256 of a file opened through the guard (reparse-safe, handle-verified).
pub fn hash_file(
    guard: &PathGuard,
    path: &str,
    limit: Option<usize>,
) -> NovaResult<(String, nova_policy::identity::FileIdentity)> {
    let vf = guard.open_verified(path, false, false)?;
    if vf.is_dir {
        return Err(err(ErrorCode::E_VALIDATION, "files.is_directory"));
    }
    let id = vf.identity;
    Ok((hash_reader(vf.file, limit)?, id))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DupGroup {
    pub sha256: String,
    pub size: u64,
    pub files: Vec<String>,
    /// bytes that could be freed by keeping only one copy
    pub wasted: u64,
}

/// Duplicates by CONTENT: size -> first-64KiB hash -> full SHA-256. Hard links to the same file (same identity)
/// are not duplicates (no space would be saved).
pub fn find_duplicates(guard: &PathGuard, files: &[FileEntry]) -> NovaResult<Vec<DupGroup>> {
    let mut by_size: HashMap<u64, Vec<&FileEntry>> = HashMap::new();
    for f in files.iter().filter(|f| f.size > 0) {
        by_size.entry(f.size).or_default().push(f);
    }
    let mut groups = Vec::new();
    for (size, cands) in by_size.into_iter().filter(|(_, v)| v.len() > 1) {
        let mut by_quick: HashMap<String, Vec<&FileEntry>> = HashMap::new();
        for f in cands {
            if let Ok((h, _)) = hash_file(guard, &f.path, Some(64 * 1024)) {
                by_quick.entry(h).or_default().push(f);
            }
        }
        for (_, q) in by_quick.into_iter().filter(|(_, v)| v.len() > 1) {
            let mut by_full: HashMap<String, Vec<(String, nova_policy::identity::FileIdentity)>> =
                HashMap::new();
            for f in q {
                if let Ok((h, id)) = hash_file(guard, &f.path, None) {
                    by_full.entry(h).or_default().push((f.path.clone(), id));
                }
            }
            for (h, v) in by_full {
                let mut ids = std::collections::HashSet::new();
                let uniq: Vec<String> = v
                    .into_iter()
                    .filter(|(_, id)| ids.insert(*id))
                    .map(|(p, _)| p)
                    .collect();
                if uniq.len() > 1 {
                    let mut files = uniq;
                    files.sort();
                    let wasted = size * (files.len() as u64 - 1);
                    groups.push(DupGroup {
                        sha256: h,
                        size,
                        files,
                        wasted,
                    });
                }
            }
        }
    }
    groups.sort_by(|a, b| b.wasted.cmp(&a.wasted).then(a.sha256.cmp(&b.sha256)));
    Ok(groups)
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ZipEntryInfo {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct ZipReport {
    pub zip_path: String,
    pub entries: Vec<ZipEntryInfo>,
    pub original_bytes: u64,
    pub zip_bytes: u64,
    /// original - zip, can be negative when the archive is larger (stored as i64)
    pub saved_bytes: i64,
}

fn entry_name(base: &Path, p: &Path) -> String {
    let rel = p.strip_prefix(base).unwrap_or(p);
    rel.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_string()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Create a ZIP of `files` (each inside `base`) at `out` (new file in a ReadWrite root, never overwrites).
/// Content hashes are recorded while reading so the archive can be verified against the originals later.
pub fn zip_create(
    guard: &PathGuard,
    base: &str,
    files: &[String],
    out: &str,
) -> NovaResult<ZipReport> {
    if files.is_empty() || files.len() > MAX_ZIP_ENTRIES {
        return Err(err(ErrorCode::E_VALIDATION, "zip.bad_file_count"));
    }
    let base_p = guard.resolve(base, false)?;
    let out_p = guard.resolve(out, true)?;
    if out_p.exists() {
        return Err(err(ErrorCode::E_CONFLICT, "zip.exists"));
    }
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&out_p)
        .map_err(io)?;
    let mut zw = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let mut entries = Vec::new();
    let mut orig = 0u64;
    let mut names = std::collections::HashSet::new();
    let res: NovaResult<()> = (|| {
        for p in files {
            let vf = guard.open_verified(p, false, false)?;
            if vf.is_dir {
                return Err(err(ErrorCode::E_VALIDATION, "zip.directory_entry"));
            }
            let name = entry_name(&base_p, &vf.path);
            if name.is_empty() || !names.insert(name.clone()) {
                return Err(err(ErrorCode::E_VALIDATION, "zip.bad_entry_name"));
            }
            zw.start_file(name.clone(), opts)
                .map_err(|_| err(ErrorCode::E_INTERNAL, "zip.write"))?;
            let mut r = vf.file;
            let mut h = Sha256::new();
            let mut buf = vec![0u8; 1 << 20];
            let mut size = 0u64;
            loop {
                let n = r.read(&mut buf).map_err(io)?;
                if n == 0 {
                    break;
                }
                h.update(&buf[..n]);
                zw.write_all(&buf[..n]).map_err(io)?;
                size += n as u64;
            }
            orig += size;
            entries.push(ZipEntryInfo {
                name,
                size,
                sha256: hex::encode(h.finalize()),
            });
        }
        Ok(())
    })();
    if let Err(e) = res {
        drop(zw);
        let _ = std::fs::remove_file(&out_p); // remove only the partial file we created ourselves
        return Err(e);
    }
    zw.finish()
        .map_err(|_| err(ErrorCode::E_INTERNAL, "zip.finish"))?;
    let zip_bytes = std::fs::metadata(&out_p).map_err(io)?.len();
    Ok(ZipReport {
        zip_path: out_p.to_string_lossy().to_string(),
        entries,
        original_bytes: orig,
        zip_bytes,
        saved_bytes: orig as i64 - zip_bytes as i64,
    })
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VerifyReport {
    pub ok: bool,
    pub checked: usize,
    pub failures: Vec<String>,
}

/// Read every entry fully (the zip reader checks CRC-32) and, when `expected` is given, compare SHA-256 and size.
pub fn zip_verify(
    guard: &PathGuard,
    zip_path: &str,
    expected: Option<&[ZipEntryInfo]>,
) -> NovaResult<VerifyReport> {
    let vf = guard.open_verified(zip_path, false, false)?;
    let mut za =
        zip::ZipArchive::new(vf.file).map_err(|_| err(ErrorCode::E_VALIDATION, "zip.corrupt"))?;
    let mut failures = Vec::new();
    let mut seen: HashMap<String, (u64, String)> = HashMap::new();
    for i in 0..za.len().min(MAX_ZIP_ENTRIES) {
        let mut e = match za.by_index(i) {
            Ok(e) => e,
            Err(_) => {
                failures.push(format!("entry {i}: unreadable"));
                continue;
            }
        };
        let name = e.name().to_string();
        let mut h = Sha256::new();
        let mut size = 0u64;
        let mut buf = vec![0u8; 1 << 20];
        loop {
            match e.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    h.update(&buf[..n]);
                    size += n as u64
                }
                Err(_) => {
                    failures.push(format!("{name}: CRC/decompress error"));
                    break;
                }
            }
        }
        seen.insert(name, (size, hex::encode(h.finalize())));
    }
    if let Some(exp) = expected {
        for x in exp {
            match seen.get(&x.name) {
                None => failures.push(format!("{}: missing", x.name)),
                Some((s, h)) if *s != x.size || *h != x.sha256 => {
                    failures.push(format!("{}: content differs", x.name))
                }
                _ => {}
            }
        }
    }
    Ok(VerifyReport {
        ok: failures.is_empty(),
        checked: seen.len(),
        failures,
    })
}

fn safe_rel(name: &str) -> NovaResult<PathBuf> {
    let n = name.replace('\\', "/");
    if n.is_empty() || n.starts_with('/') || n.contains(':') || n.contains('\0') {
        return Err(err(ErrorCode::E_PATH_REJECTED, "zip.unsafe_name"));
    }
    let mut out = PathBuf::new();
    for c in n.split('/').filter(|c| !c.is_empty()) {
        if c == ".." || c == "." {
            return Err(err(ErrorCode::E_PATH_REJECTED, "zip.unsafe_name"));
        }
        nova_policy::path_guard::check_lexical(c)
            .map_err(|_| err(ErrorCode::E_PATH_REJECTED, "zip.unsafe_name"))?;
        out.push(c);
    }
    Ok(out)
}

/// Extract into a NEW empty-or-missing directory inside a ReadWrite root. Rejects traversal, absolute/drive/ADS names,
/// reserved device names, symlink entries, existing files, excessive entry count, size or compression ratio.
pub fn safe_extract(guard: &PathGuard, zip_path: &str, dest: &str) -> NovaResult<usize> {
    let dest_p = guard.resolve(dest, true)?;
    if dest_p.exists() && std::fs::read_dir(&dest_p).map_err(io)?.next().is_some() {
        return Err(err(ErrorCode::E_CONFLICT, "extract.dest_not_empty"));
    }
    let vf = guard.open_verified(zip_path, false, false)?;
    let mut za =
        zip::ZipArchive::new(vf.file).map_err(|_| err(ErrorCode::E_VALIDATION, "zip.corrupt"))?;
    if za.len() > MAX_ZIP_ENTRIES {
        return Err(err(ErrorCode::E_VALIDATION, "zip.too_many_entries"));
    }
    // pass 1: validate everything before writing anything
    let mut total = 0u64;
    for i in 0..za.len() {
        let e = za
            .by_index(i)
            .map_err(|_| err(ErrorCode::E_VALIDATION, "zip.corrupt"))?;
        safe_rel(e.name())?;
        if e.unix_mode().is_some_and(|m| m & 0o170000 == 0o120000) {
            return Err(err(ErrorCode::E_PATH_REJECTED, "zip.symlink_entry"));
        }
        total = total.saturating_add(e.size());
        if e.compressed_size() > 0
            && e.size() / e.compressed_size().max(1) > MAX_RATIO
            && e.size() > 1 << 20
        {
            return Err(err(ErrorCode::E_VALIDATION, "zip.ratio_too_high"));
        }
    }
    if total > MAX_UNPACKED_BYTES {
        return Err(err(ErrorCode::E_VALIDATION, "zip.too_large"));
    }
    std::fs::create_dir_all(&dest_p).map_err(io)?;
    let mut n = 0;
    for i in 0..za.len() {
        let mut e = za
            .by_index(i)
            .map_err(|_| err(ErrorCode::E_VALIDATION, "zip.corrupt"))?;
        let target = dest_p.join(safe_rel(e.name())?);
        if e.is_dir() {
            std::fs::create_dir_all(&target).map_err(io)?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(io)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&target)
            .map_err(|_| err(ErrorCode::E_CONFLICT, "extract.exists"))?;
        let copied = std::io::copy(&mut (&mut e).take(MAX_UNPACKED_BYTES), &mut f).map_err(io)?;
        if copied != e.size() {
            return Err(err(ErrorCode::E_VALIDATION, "zip.size_mismatch"));
        }
        n += 1;
    }
    Ok(n)
}

// ---------- organization ----------
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum OrganizeBy {
    Extension,
    ModifiedMonth,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MoveOp {
    pub from: String,
    pub to: String,
}

fn civil_from_days(z: i64) -> (i64, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32)
}

/// Pure planning (no filesystem changes): where each file would go under `dest_root`. Name clashes get a numeric suffix.
pub fn organize_plan(files: &[FileEntry], dest_root: &str, by: OrganizeBy) -> Vec<MoveOp> {
    let mut used = std::collections::HashSet::new();
    let mut ops = Vec::new();
    for f in files {
        let sub = match by {
            OrganizeBy::Extension => {
                if f.ext.is_empty() {
                    "no-extension".into()
                } else {
                    f.ext.clone()
                }
            }
            OrganizeBy::ModifiedMonth => {
                let (y, m) = civil_from_days((f.modified / 86400) as i64);
                format!("{y:04}-{m:02}")
            }
        };
        let name = Path::new(&f.path)
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_default();
        let (stem, ext) = match name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
            _ => (name.clone(), String::new()),
        };
        let mut candidate = Path::new(dest_root).join(&sub).join(&name);
        let mut k = 1;
        while used.contains(&candidate.to_string_lossy().to_lowercase()) || candidate.exists() {
            candidate = Path::new(dest_root)
                .join(&sub)
                .join(format!("{stem} ({k}){ext}"));
            k += 1;
        }
        used.insert(candidate.to_string_lossy().to_lowercase());
        ops.push(MoveOp {
            from: f.path.clone(),
            to: candidate.to_string_lossy().to_string(),
        });
    }
    ops
}

/// Apply an (already approved) organization plan: every source and destination goes through the guard, nothing is
/// overwritten, nothing is deleted. Returns the number of files moved.
pub fn organize_apply(guard: &PathGuard, ops: &[MoveOp]) -> NovaResult<usize> {
    for o in ops {
        guard.resolve(&o.from, true)?;
        guard.resolve(&o.to, true)?;
        if Path::new(&o.to).exists() {
            return Err(err(ErrorCode::E_CONFLICT, "organize.target_exists"));
        }
    }
    let mut n = 0;
    for o in ops {
        let vf = guard.open_verified(&o.from, false, false)?; // not a reparse point
        drop(vf);
        if let Some(p) = Path::new(&o.to).parent() {
            std::fs::create_dir_all(p).map_err(io)?;
        }
        std::fs::rename(&o.from, &o.to).map_err(io)?;
        n += 1;
    }
    Ok(n)
}

// ---------- recycle ----------
/// What the user approved: exact file, its identity and its content hash. Re-verified immediately before removal.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RemovalItem {
    pub path: String,
    pub sha256: String,
    pub volume: u64,
    pub index: u64,
}

pub fn removal_plan(guard: &PathGuard, paths: &[String]) -> NovaResult<Vec<RemovalItem>> {
    paths
        .iter()
        .map(|p| {
            let (h, id) = hash_file(guard, p, None)?;
            Ok(RemovalItem {
                path: p.clone(),
                sha256: h,
                volume: id.volume,
                index: id.index,
            })
        })
        .collect()
}

/// Move the approved files to the Recycle Bin (Windows). Each file is re-hashed and its identity compared with the
/// approved plan right before removal; any mismatch aborts that file. Never permanently deletes.
pub fn recycle(guard: &PathGuard, plan: &[RemovalItem]) -> NovaResult<usize> {
    for it in plan {
        guard.resolve(&it.path, true)?;
        let (h, id) = hash_file(guard, &it.path, None)?;
        if h != it.sha256 || id.volume != it.volume || id.index != it.index {
            return Err(err(
                ErrorCode::E_CONFLICT,
                "recycle.file_changed_since_approval",
            ));
        }
    }
    let mut n = 0;
    for it in plan {
        recycle_one(&it.path)?;
        n += 1;
    }
    Ok(n)
}

#[cfg(windows)]
fn recycle_one(path: &str) -> NovaResult<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell::{
        SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FO_DELETE,
        SHFILEOPSTRUCTW,
    };
    let mut w: Vec<u16> = std::ffi::OsStr::new(path).encode_wide().collect();
    w.push(0);
    w.push(0); // double-NUL terminated list
    let mut op: SHFILEOPSTRUCTW = unsafe { std::mem::zeroed() };
    op.wFunc = FO_DELETE;
    op.pFrom = w.as_ptr();
    op.fFlags = (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16;
    // SAFETY: op is fully initialised; pFrom points to a double-NUL-terminated buffer that outlives the call.
    let r = unsafe { SHFileOperationW(&mut op) };
    if r != 0 || op.fAnyOperationsAborted != 0 {
        return Err(err(ErrorCode::E_INTERNAL, "recycle.failed"));
    }
    Ok(())
}
#[cfg(not(windows))]
fn recycle_one(_path: &str) -> NovaResult<()> {
    Err(err(ErrorCode::E_INTERNAL, "recycle.windows_only"))
}

#[cfg(test)]
mod tests;

/// Result of moving ONE item of an approved batch. Never aborts the batch: the caller records the outcome.
#[derive(Debug, Clone, PartialEq)]
pub enum MoveOutcome {
    Moved,
    /// Already in place (a previous run finished this item before a crash): idempotent success.
    AlreadyDone,
    Skipped(String),
}

pub(crate) fn classify_io(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(32) | Some(33) => "locked_by_another_process".into(),
        Some(5) => "access_denied".into(),
        _ if e.kind() == std::io::ErrorKind::PermissionDenied => "access_denied".into(),
        _ if e.kind() == std::io::ErrorKind::NotFound => "source_missing".into(),
        _ => "io_error".into(),
    }
}

/// Idempotent single move used by durable jobs. Guard checks still apply to both paths; nothing is overwritten.
pub fn organize_apply_one(guard: &PathGuard, op: &MoveOp) -> MoveOutcome {
    let from_exists = Path::new(&op.from).exists();
    let to_exists = Path::new(&op.to).exists();
    if !from_exists && to_exists {
        return MoveOutcome::AlreadyDone;
    }
    if !from_exists {
        return MoveOutcome::Skipped("source_missing".into());
    }
    if to_exists {
        return MoveOutcome::Skipped("target_exists".into());
    }
    if guard.resolve(&op.from, true).is_err() || guard.resolve(&op.to, true).is_err() {
        return MoveOutcome::Skipped("outside_granted_folders".into());
    }
    if guard.open_verified(&op.from, false, false).is_err() {
        return MoveOutcome::Skipped("not_a_regular_file".into());
    }
    if let Some(p) = Path::new(&op.to).parent() {
        if let Err(e) = std::fs::create_dir_all(p) {
            return MoveOutcome::Skipped(classify_io(&e));
        }
    }
    match std::fs::rename(&op.from, &op.to) {
        Ok(()) => MoveOutcome::Moved,
        Err(e) => MoveOutcome::Skipped(classify_io(&e)),
    }
}
