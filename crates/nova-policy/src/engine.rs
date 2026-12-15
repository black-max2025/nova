//! Grants, taint downgrade and capability minting (SECURITY §3).

use crate::approval::{ActionPlan, ApprovalStore};
use nova_types::{ErrorCode, GrantMode, NovaError, NovaResult, Permission, Risk, Taint};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct Grant {
    pub perm: Permission,
    pub mode: GrantMode,
    /// Set for ONCE grants after use.
    pub consumed: bool,
}

#[derive(Debug, Clone)]
pub struct ToolRequest {
    pub plan: ActionPlan,
    pub perm: Permission,
    pub risk: Risk,
    /// Reads of non-sensitive system data need no approval; everything else needs one.
    pub needs_approval: bool,
    /// Optional approval id supplied by the caller.
    pub approval_id: Option<String>,
}

/// Unforgeable proof that the policy engine authorized exactly this action.
/// Not `Clone`, not serializable; constructor is private to this module.
#[derive(Debug)]
pub struct Capability {
    perm: Permission,
    action_hash: String,
    _private: (),
}

impl Capability {
    pub fn perm(&self) -> Permission {
        self.perm
    }
    pub fn action_hash(&self) -> &str {
        &self.action_hash
    }
}

pub struct PolicyEngine {
    grants: Vec<Grant>,
    pub approvals: ApprovalStore,
    /// SESSION mode for write-class permissions must be explicitly enabled in settings.
    allow_session_write_grants: bool,
}

impl PolicyEngine {
    pub fn new() -> Self {
        // PERM_SYS_READ is granted by default (SECURITY §3).
        Self {
            grants: vec![Grant {
                perm: Permission::SysRead,
                mode: GrantMode::Persistent,
                consumed: false,
            }],
            approvals: ApprovalStore::new(),
            allow_session_write_grants: false,
        }
    }

    pub fn set_allow_session_write_grants(&mut self, v: bool) {
        self.allow_session_write_grants = v;
    }

    pub fn grant(&mut self, perm: Permission, mode: GrantMode) -> NovaResult<()> {
        if mode == GrantMode::Persistent && !perm.may_persist_by_default() {
            return Err(NovaError::new(
                ErrorCode::E_PERM_DENIED,
                "perm.persistent_not_allowed",
            ));
        }
        if mode == GrantMode::Session
            && !perm.may_persist_by_default()
            && !self.allow_session_write_grants
        {
            return Err(NovaError::new(
                ErrorCode::E_PERM_DENIED,
                "perm.session_not_enabled",
            ));
        }
        self.grants.push(Grant {
            perm,
            mode,
            consumed: false,
        });
        Ok(())
    }

    pub fn revoke(&mut self, perm: Permission) {
        self.grants.retain(|g| g.perm != perm);
    }

    fn find_grant(&mut self, perm: Permission, taint: Taint) -> Option<&mut Grant> {
        self.grants.iter_mut().find(|g| {
            if g.perm != perm || g.consumed {
                return false;
            }
            // Rule 4: web taint downgrades standing grants to ONCE for sensitive classes.
            if taint == Taint::WebContent && perm.downgraded_by_taint() && g.mode != GrantMode::Once
            {
                return false;
            }
            true
        })
    }

    /// The only way to obtain a `Capability`. Re-evaluated on every call; UI toggles only
    /// express intent. Model-supplied "permission" claims are not an input here.
    pub fn authorize(
        &mut self,
        req: &ToolRequest,
        taint: Taint,
        now: Instant,
    ) -> NovaResult<Capability> {
        let denied = || NovaError::new(ErrorCode::E_PERM_DENIED, "perm.denied");
        let tainted_sensitive = taint == Taint::WebContent && req.perm.downgraded_by_taint();

        // Standing/one-shot grant must exist (taint filtering handled in find_grant).
        let has_grant = self.find_grant(req.perm, taint).is_some();
        if !has_grant {
            return Err(denied());
        }

        // Tainted turns always need a fresh approval for sensitive classes.
        if req.needs_approval || tainted_sensitive || req.risk == Risk::High {
            let id = req.approval_id.as_deref().ok_or_else(|| {
                NovaError::new(ErrorCode::E_APPROVAL_REQUIRED, "approval.required")
            })?;
            self.approvals.consume(id, &req.plan, now)?;
        }

        // Consume ONCE grants.
        if let Some(g) = self.find_grant(req.perm, taint) {
            if g.mode == GrantMode::Once {
                g.consumed = true;
            }
        }

        Ok(Capability {
            perm: req.perm,
            action_hash: req.plan.hash(),
            _private: (),
        })
    }
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::DEFAULT_APPROVAL_TTL;
    use serde_json::json;

    fn req(perm: Permission, risk: Risk, needs: bool, id: Option<String>) -> ToolRequest {
        ToolRequest {
            plan: ActionPlan {
                tool: "x".into(),
                version: 1,
                args: json!({"p": 1}),
            },
            perm,
            risk,
            needs_approval: needs,
            approval_id: id,
        }
    }

    fn approve(e: &mut PolicyEngine, r: &ToolRequest, now: Instant) -> String {
        let a = e
            .approvals
            .request(&r.plan, r.risk, DEFAULT_APPROVAL_TTL, now);
        e.approvals
            .resolve(&a.approval_id, &a.nonce, true, true, now)
            .unwrap();
        a.approval_id
    }

    #[test]
    fn sys_read_granted_by_default() {
        let mut e = PolicyEngine::new();
        assert!(e
            .authorize(
                &req(Permission::SysRead, Risk::Low, false, None),
                Taint::Clean,
                Instant::now()
            )
            .is_ok());
    }

    // SEC-S3: no grant → denied for every S3/S4 class
    #[test]
    fn ungranted_permissions_denied() {
        let mut e = PolicyEngine::new();
        for p in [
            Permission::FsRead,
            Permission::FsWrite,
            Permission::FsDelete,
            Permission::Net,
            Permission::Download,
            Permission::AppLaunch,
            Permission::ProcTerminate,
            Permission::Upload,
            Permission::Schedule,
        ] {
            let err = e
                .authorize(
                    &req(p, Risk::Low, false, None),
                    Taint::Clean,
                    Instant::now(),
                )
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::E_PERM_DENIED, "{p:?}");
        }
    }

    #[test]
    fn persistent_write_grants_refused() {
        let mut e = PolicyEngine::new();
        assert!(e
            .grant(Permission::FsDelete, GrantMode::Persistent)
            .is_err());
        assert!(e.grant(Permission::FsWrite, GrantMode::Session).is_err());
        e.set_allow_session_write_grants(true);
        assert!(e.grant(Permission::FsWrite, GrantMode::Session).is_ok());
        assert!(e.grant(Permission::FsRead, GrantMode::Persistent).is_ok());
    }

    #[test]
    fn approval_required_when_flagged() {
        let mut e = PolicyEngine::new();
        e.grant(Permission::FsDelete, GrantMode::Once).unwrap();
        let now = Instant::now();
        let r = req(Permission::FsDelete, Risk::High, true, None);
        assert_eq!(
            e.authorize(&r, Taint::Clean, now).unwrap_err().code,
            ErrorCode::E_APPROVAL_REQUIRED
        );
        let id = approve(&mut e, &r, now);
        let r2 = ToolRequest {
            approval_id: Some(id),
            ..r
        };
        assert!(e.authorize(&r2, Taint::Clean, now).is_ok());
    }

    #[test]
    fn once_grant_is_consumed() {
        let mut e = PolicyEngine::new();
        e.grant(Permission::FsWrite, GrantMode::Once).unwrap();
        let now = Instant::now();
        let r = req(Permission::FsWrite, Risk::Low, false, None);
        assert!(e.authorize(&r, Taint::Clean, now).is_ok());
        assert_eq!(
            e.authorize(&r, Taint::Clean, now).unwrap_err().code,
            ErrorCode::E_PERM_DENIED
        );
    }

    // T1 / rule 4: taint downgrades standing grants and forces fresh approval
    #[test]
    fn taint_blocks_standing_grant_for_sensitive_perm() {
        let mut e = PolicyEngine::new();
        e.set_allow_session_write_grants(true);
        e.grant(Permission::FsWrite, GrantMode::Session).unwrap();
        let now = Instant::now();
        let r = req(Permission::FsWrite, Risk::Low, false, None);
        assert_eq!(
            e.authorize(&r, Taint::WebContent, now).unwrap_err().code,
            ErrorCode::E_PERM_DENIED
        );
        assert!(e.authorize(&r, Taint::Clean, now).is_ok());
    }

    #[test]
    fn taint_with_once_grant_still_needs_fresh_approval() {
        let mut e = PolicyEngine::new();
        e.grant(Permission::FsWrite, GrantMode::Once).unwrap();
        let now = Instant::now();
        let r = req(Permission::FsWrite, Risk::Low, false, None);
        assert_eq!(
            e.authorize(&r, Taint::WebContent, now).unwrap_err().code,
            ErrorCode::E_APPROVAL_REQUIRED
        );
        let id = approve(&mut e, &r, now);
        let r2 = ToolRequest {
            approval_id: Some(id),
            ..r
        };
        assert!(e.authorize(&r2, Taint::WebContent, now).is_ok());
    }

    #[test]
    fn taint_does_not_affect_read_class() {
        let mut e = PolicyEngine::new();
        assert!(e
            .authorize(
                &req(Permission::SysRead, Risk::Low, false, None),
                Taint::WebContent,
                Instant::now()
            )
            .is_ok());
    }

    #[test]
    fn approval_for_other_plan_does_not_authorize() {
        let mut e = PolicyEngine::new();
        e.grant(Permission::FsDelete, GrantMode::Once).unwrap();
        let now = Instant::now();
        let approved = req(Permission::FsDelete, Risk::High, true, None);
        let id = approve(&mut e, &approved, now);
        let mut other = approved.clone();
        other.plan.args = json!({"p": 2});
        other.approval_id = Some(id);
        assert!(e.authorize(&other, Taint::Clean, now).is_err());
    }
}
