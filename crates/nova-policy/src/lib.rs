//! Rust-enforced policy: path guard, grants, action-hash-bound approvals, taint (SECURITY §3, §6).
//! Nothing here trusts the UI or the model.

pub mod approval;
pub mod engine;
pub mod identity;
pub mod path_guard;

pub use approval::{ActionPlan, ApprovalStore};
pub use engine::{Capability, Grant, PolicyEngine, ToolRequest};
pub use identity::{FileIdentity, VerifiedFile};
pub use path_guard::{PathGuard, RootMode};
