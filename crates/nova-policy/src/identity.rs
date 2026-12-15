//! Handle-based file identity and final-path verification (SEC-007, SECURITY §6 step 5).
//!
//! After `PathGuard::resolve` approved a path lexically and by walking components, the file is
//! opened WITHOUT following reparse points, and the *handle* is queried for (a) its reparse
//! attribute, (b) its final on-disk path and (c) its volume/file-index identity. The final path
//! must still lie inside the root. This closes the check-then-open (TOCTOU) window left by the
//! path walk. Destructive operations must go through `PathGuard::open_*` and compare
//! `FileIdentity` immediately before acting.

use nova_types::{ErrorCode, NovaError, NovaResult};
use std::fs::File;
use std::path::PathBuf;

/// Stable identity of an open file: (volume, index). Hard links share it; renames keep it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume: u64,
    pub index: u64,
}

#[derive(Debug)]
pub struct VerifiedFile {
    pub file: File,
    pub path: PathBuf,
    pub identity: FileIdentity,
    pub hard_links: u32,
    pub is_dir: bool,
}

fn rej(key: &str) -> NovaError {
    NovaError::new(ErrorCode::E_PATH_REJECTED, key)
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, GetFinalPathNameByHandleW, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT,
    };

    pub fn open(path: &std::path::Path, write: bool, create: bool) -> NovaResult<VerifiedFile> {
        let mut o = std::fs::OpenOptions::new();
        o.read(true)
            .share_mode(1 | 2 | 4) // read|write|delete sharing: do not block other programs
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        if write {
            o.write(true);
            if create {
                o.create(true);
            }
        }
        let file = o.open(path).map_err(|_| rej("path.open_failed"))?;
        let h = file.as_raw_handle();

        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: `h` is a valid open handle owned by `file`; `info` is a valid out-pointer.
        if unsafe { GetFileInformationByHandle(h, &mut info) } == 0 {
            return Err(rej("path.identity_failed"));
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(rej("path.reparse_point"));
        }

        let mut buf = vec![0u16; 32_768];
        // SAFETY: buffer length is passed in u16 units; flags 0 = DOS volume name, normalized.
        let n =
            unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        if n == 0 || n >= buf.len() {
            return Err(rej("path.final_path_failed"));
        }
        let final_s = String::from_utf16_lossy(&buf[..n]);
        let final_s = final_s.strip_prefix(r"\\?\").unwrap_or(&final_s);
        if final_s.starts_with("UNC\\") {
            return Err(rej("path.unc"));
        }
        Ok(VerifiedFile {
            file,
            path: PathBuf::from(final_s),
            identity: FileIdentity {
                volume: info.dwVolumeSerialNumber as u64,
                index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
            },
            hard_links: info.nNumberOfLinks,
            is_dir: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
        })
    }
}

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    pub fn open(path: &std::path::Path, write: bool, create: bool) -> NovaResult<VerifiedFile> {
        let mut o = std::fs::OpenOptions::new();
        o.read(true).custom_flags(libc_o_nofollow());
        if write {
            o.write(true);
            if create {
                o.create(true);
            }
        }
        let file = o.open(path).map_err(|_| rej("path.open_failed"))?;
        let m = file.metadata().map_err(|_| rej("path.identity_failed"))?;
        let fin = std::fs::canonicalize(path).map_err(|_| rej("path.final_path_failed"))?;
        Ok(VerifiedFile {
            file,
            path: fin,
            identity: FileIdentity {
                volume: m.dev(),
                index: m.ino(),
            },
            hard_links: m.nlink() as u32,
            is_dir: m.is_dir(),
        })
    }

    // O_NOFOLLOW is 0o400000 on Linux x86/ARM64 generic; avoid a libc dependency.
    fn libc_o_nofollow() -> i32 {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            0o400000
        }
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            0x100
        }
    }
}

pub(crate) fn open_verified(
    path: &std::path::Path,
    write: bool,
    create: bool,
) -> NovaResult<VerifiedFile> {
    imp::open(path, write, create)
}
