//! Large-file download with exact size and SHA-256 verification. HTTPS only, public addresses only
//! (same resolver policy as research, re-checked on every redirect). The destination appears only after
//! verification; a partial file is kept as `<dest>.part` so an interrupted download resumes.
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use nova_types::{ErrorCode, NovaError, NovaResult};
use sha2::{Digest, Sha256};

use crate::Web;

fn err(c: ErrorCode, k: &str) -> NovaError {
    NovaError::new(c, k)
}
fn io(_: std::io::Error) -> NovaError {
    err(ErrorCode::E_INTERNAL, "download.io")
}

fn part_path(dest: &Path) -> PathBuf {
    let mut s = dest.as_os_str().to_owned();
    s.push(".part");
    PathBuf::from(s)
}

impl Web {
    pub fn download(
        &self,
        url: &str,
        dest: &Path,
        size: u64,
        sha256: &str,
        cancel: &AtomicBool,
        mut progress: impl FnMut(u64, u64),
    ) -> NovaResult<()> {
        let parsed = crate::validate_url_ports(url, self.strict)?;
        if self.strict && parsed.scheme() != "https" {
            return Err(err(ErrorCode::E_NET_BLOCKED, "web.https_required"));
        }
        if dest.exists() {
            return Err(err(ErrorCode::E_CONFLICT, "download.exists"));
        }
        let part = part_path(dest);
        let mut have = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        let mut hash = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        if have >= size {
            have = 0;
        }
        let mut req = self.large.get(parsed.as_str());
        if have > 0 {
            req = req.set("Range", &format!("bytes={have}-"));
        }
        let resp = req
            .call()
            .map_err(|_| err(ErrorCode::E_NET_BLOCKED, "web.network_error"))?;
        if self.strict && !resp.get_url().starts_with("https://") {
            return Err(err(ErrorCode::E_NET_BLOCKED, "web.https_required"));
        }
        let mut file = if have > 0 && resp.status() == 206 {
            let mut old = File::open(&part).map_err(io)?;
            loop {
                let n = old.read(&mut buf).map_err(io)?;
                if n == 0 {
                    break;
                }
                hash.update(&buf[..n]);
            }
            OpenOptions::new().append(true).open(&part).map_err(io)?
        } else {
            have = 0;
            File::create(&part).map_err(io)?
        };
        let mut body = resp.into_reader();
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(err(ErrorCode::E_CANCELLED, "download.cancelled"));
            }
            let n = body
                .read(&mut buf)
                .map_err(|_| err(ErrorCode::E_NET_BLOCKED, "web.read_failed"))?;
            if n == 0 {
                break;
            }
            have += n as u64;
            if have > size {
                drop(file);
                let _ = fs::remove_file(&part);
                return Err(err(ErrorCode::E_VALIDATION, "download.size_mismatch"));
            }
            hash.update(&buf[..n]);
            file.write_all(&buf[..n]).map_err(io)?;
            progress(have, size);
        }
        file.sync_all().map_err(io)?;
        drop(file);
        if have != size {
            // Connection ended early: keep the partial file for resume.
            return Err(err(ErrorCode::E_NET_BLOCKED, "download.incomplete"));
        }
        if !hex::encode(hash.finalize()).eq_ignore_ascii_case(sha256) {
            let _ = fs::remove_file(&part);
            return Err(err(ErrorCode::E_VALIDATION, "download.hash_mismatch"));
        }
        fs::rename(&part, dest).map_err(io)
    }

    pub(crate) fn large_agent(builder: ureq::AgentBuilder) -> ureq::Agent {
        builder
            .redirects(5)
            .timeout_connect(Duration::from_secs(15))
            .timeout_read(Duration::from_secs(60))
            .build()
    }
}
