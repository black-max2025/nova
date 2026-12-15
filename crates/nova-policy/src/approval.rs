//! Action plans, canonical hashing and approval records (AGT-007, SEC-S9).

use nova_types::{ErrorCode, NovaError, NovaResult, Risk};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub const DEFAULT_APPROVAL_TTL: Duration = Duration::from_secs(120);

/// A fully-resolved description of what will be executed. Rendered to the user by Rust,
/// never by the model, and hashed canonically.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionPlan {
    pub tool: String,
    pub version: u32,
    pub args: Value,
}

fn sort_value(v: &Value) -> Value {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort();
            let mut o = Map::new();
            for k in keys {
                o.insert(k.clone(), sort_value(&m[k]));
            }
            Value::Object(o)
        }
        Value::Array(a) => Value::Array(a.iter().map(sort_value).collect()),
        x => x.clone(),
    }
}

impl ActionPlan {
    pub fn canonical_json(&self) -> String {
        serde_json::to_string(&sort_value(
            &serde_json::to_value(self).expect("serializable"),
        ))
        .expect("serializable")
    }
    pub fn hash(&self) -> String {
        hex::encode(Sha256::digest(self.canonical_json().as_bytes()))
    }
}

#[derive(Debug, Clone)]
struct Record {
    action_hash: String,
    nonce: String,
    expires: Instant,
    risk: Risk,
    resolved: bool,
    used: bool,
    approved: bool,
}

#[derive(Default)]
pub struct ApprovalStore {
    records: HashMap<String, Record>,
    seq: u64,
}

/// Handed to the UI/native dialog so it can display what is being approved.
#[derive(Debug, Clone)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub nonce: String,
    pub action_hash: String,
    pub risk: Risk,
}

fn random_hex(n: usize) -> String {
    use rand::RngCore;
    let mut b = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

impl ApprovalStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request(
        &mut self,
        plan: &ActionPlan,
        risk: Risk,
        ttl: Duration,
        now: Instant,
    ) -> ApprovalRequest {
        self.seq += 1;
        let id = format!("ap-{}-{}", self.seq, random_hex(8));
        let rec = Record {
            action_hash: plan.hash(),
            nonce: random_hex(16),
            expires: now + ttl,
            risk,
            resolved: false,
            used: false,
            approved: false,
        };
        let req = ApprovalRequest {
            approval_id: id.clone(),
            nonce: rec.nonce.clone(),
            action_hash: rec.action_hash.clone(),
            risk,
        };
        self.records.insert(id, rec);
        req
    }

    /// Resolve a pending approval. `nonce` must match the one issued with the request.
    /// High-risk approvals can only be resolved with `native_dialog = true`
    /// (i.e. by Rust code that opened an OS dialog), never from a UI command.
    pub fn resolve(
        &mut self,
        id: &str,
        nonce: &str,
        approve: bool,
        native_dialog: bool,
        now: Instant,
    ) -> NovaResult<()> {
        let r = self
            .records
            .get_mut(id)
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "approval.unknown"))?;
        if now >= r.expires {
            return Err(NovaError::new(
                ErrorCode::E_APPROVAL_EXPIRED,
                "approval.expired",
            ));
        }
        if r.resolved || r.nonce != nonce {
            return Err(NovaError::new(
                ErrorCode::E_APPROVAL_REQUIRED,
                "approval.nonce_invalid",
            ));
        }
        if r.risk == Risk::High && !native_dialog {
            return Err(NovaError::new(
                ErrorCode::E_PERM_DENIED,
                "approval.native_required",
            ));
        }
        r.resolved = true;
        r.approved = approve;
        Ok(())
    }

    /// Consume an approval for execution. The hash is recomputed from the *actual* plan;
    /// any mismatch, replay, expiry or denial fails.
    pub fn consume(&mut self, id: &str, actual: &ActionPlan, now: Instant) -> NovaResult<()> {
        let r = self
            .records
            .get_mut(id)
            .ok_or_else(|| NovaError::new(ErrorCode::E_APPROVAL_REQUIRED, "approval.unknown"))?;
        if now >= r.expires {
            return Err(NovaError::new(
                ErrorCode::E_APPROVAL_EXPIRED,
                "approval.expired",
            ));
        }
        if !r.resolved || !r.approved || r.used || r.action_hash != actual.hash() {
            return Err(NovaError::new(
                ErrorCode::E_APPROVAL_REQUIRED,
                "approval.mismatch",
            ));
        }
        r.used = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plan(p: &str) -> ActionPlan {
        ActionPlan {
            tool: "fs.delete_plan".into(),
            version: 1,
            args: json!({"files": [p], "n": 1}),
        }
    }

    #[test]
    fn hash_is_deterministic_and_key_order_independent() {
        let a = ActionPlan {
            tool: "t".into(),
            version: 1,
            args: json!({"a": 1, "b": 2}),
        };
        let b = ActionPlan {
            tool: "t".into(),
            version: 1,
            args: json!({"b": 2, "a": 1}),
        };
        assert_eq!(a.hash(), b.hash());
    }

    #[test]
    fn happy_path() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::Low, DEFAULT_APPROVAL_TTL, now);
        s.resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap();
        s.consume(&r.approval_id, &p, now).unwrap();
    }

    #[test]
    fn modified_plan_is_rejected() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let r = s.request(&plan("a"), Risk::Low, DEFAULT_APPROVAL_TTL, now);
        s.resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap();
        let e = s.consume(&r.approval_id, &plan("b"), now).unwrap_err();
        assert_eq!(e.code, ErrorCode::E_APPROVAL_REQUIRED);
    }

    #[test]
    fn replay_is_rejected() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::Low, DEFAULT_APPROVAL_TTL, now);
        s.resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap();
        s.consume(&r.approval_id, &p, now).unwrap();
        assert_eq!(
            s.consume(&r.approval_id, &p, now).unwrap_err().code,
            ErrorCode::E_APPROVAL_REQUIRED
        );
    }

    #[test]
    fn expired_is_rejected() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::Low, Duration::from_secs(1), now);
        s.resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap();
        let later = now + Duration::from_secs(2);
        assert_eq!(
            s.consume(&r.approval_id, &p, later).unwrap_err().code,
            ErrorCode::E_APPROVAL_EXPIRED
        );
    }

    #[test]
    fn wrong_nonce_and_unresolved_and_denied_fail() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::Low, DEFAULT_APPROVAL_TTL, now);
        assert!(s.resolve(&r.approval_id, "bad", true, false, now).is_err());
        assert!(s.consume(&r.approval_id, &p, now).is_err()); // unresolved
        s.resolve(&r.approval_id, &r.nonce, false, false, now)
            .unwrap();
        assert!(s.consume(&r.approval_id, &p, now).is_err()); // denied
    }

    #[test]
    fn approval_for_different_tool_is_rejected() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::Low, DEFAULT_APPROVAL_TTL, now);
        s.resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap();
        let mut other = p.clone();
        other.tool = "fs.move_plan".into();
        assert!(s.consume(&r.approval_id, &other, now).is_err());
    }

    #[test]
    fn high_risk_requires_native_dialog() {
        let mut s = ApprovalStore::new();
        let now = Instant::now();
        let p = plan("a");
        let r = s.request(&p, Risk::High, DEFAULT_APPROVAL_TTL, now);
        let e = s
            .resolve(&r.approval_id, &r.nonce, true, false, now)
            .unwrap_err();
        assert_eq!(e.code, ErrorCode::E_PERM_DENIED);
        s.resolve(&r.approval_id, &r.nonce, true, true, now)
            .unwrap();
        s.consume(&r.approval_id, &p, now).unwrap();
    }
}
