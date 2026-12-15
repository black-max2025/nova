//! Shared types: stable error codes and permission/risk enums (ARCHITECTURE §6, SECURITY §3).

use serde::{Deserialize, Serialize};

/// Stable error code enum exposed to the UI. The UI never shows raw backend text;
/// it localizes `message_key`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum ErrorCode {
    E_PERM_DENIED,
    E_APPROVAL_REQUIRED,
    E_APPROVAL_EXPIRED,
    E_VALIDATION,
    E_PATH_REJECTED,
    E_ENGINE_UNAVAILABLE,
    E_ENGINE_INCOMPATIBLE,
    E_OOM_RISK,
    E_NET_DISABLED,
    E_NET_BLOCKED,
    E_DOWNLOAD_HASH,
    E_CANCELLED,
    E_TIMEOUT,
    E_NOT_FOUND,
    E_CONFLICT,
    E_INTERNAL,
}

#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[error("{code:?}: {message_key}")]
pub struct NovaError {
    pub code: ErrorCode,
    pub message_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl NovaError {
    pub fn new(code: ErrorCode, message_key: impl Into<String>) -> Self {
        Self {
            code,
            message_key: message_key.into(),
            details: None,
        }
    }
    pub fn with_details(mut self, d: impl Into<String>) -> Self {
        self.details = Some(d.into());
        self
    }
}

pub type NovaResult<T> = Result<T, NovaError>;

/// Rust-enforced permission classes (MASTER_SPEC §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Permission {
    SysRead,
    FsRead,
    FsWrite,
    FsDelete,
    Net,
    Download,
    AppLaunch,
    ProcTerminate,
    Upload,
    Schedule,
}

impl Permission {
    /// Only read-class permissions may be PERSISTENT by default (SECURITY §3).
    pub fn may_persist_by_default(self) -> bool {
        matches!(self, Permission::SysRead | Permission::FsRead)
    }
    /// Permissions downgraded to ONCE when the turn carries web taint (SECURITY §3 rule 4).
    pub fn downgraded_by_taint(self) -> bool {
        matches!(
            self,
            Permission::FsWrite
                | Permission::FsDelete
                | Permission::AppLaunch
                | Permission::ProcTerminate
                | Permission::Upload
                | Permission::Download
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Risk {
    Low,
    /// Requires a native OS dialog opened from Rust (delete, terminate, upload, overwrite, ...).
    High,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantMode {
    Once,
    Session,
    Persistent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Taint {
    #[default]
    Clean,
    WebContent,
}
