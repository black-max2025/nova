//! Hash-chained, tamper-evident audit log (SEC-005, SECURITY §10).
//! `entry_hash = SHA-256(prev_hash || canonical_json(entry))`.
//! Depends on nothing else in the workspace.

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// One audit record. `phase` is `intent` or `outcome` (two-phase entries per tool call).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEntry {
    pub ts: String,
    pub session: String,
    pub actor: String,
    pub tool: String,
    pub phase: String,
    /// Already-redacted arguments (paths and counts only; never file contents or secrets).
    pub args_redacted: Value,
    pub perm: String,
    pub decision: String,
    pub approval_id: Option<String>,
    pub result: String,
    pub duration_ms: Option<u64>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyResult {
    Ok {
        entries: u64,
        head: String,
    },
    /// First sequence number whose hash or link does not verify.
    Broken {
        seq: i64,
    },
}

/// Canonical JSON: object keys sorted recursively, no whitespace.
pub fn canonical_json(v: &Value) -> String {
    fn sort(v: &Value) -> Value {
        match v {
            Value::Object(m) => {
                let mut keys: Vec<_> = m.keys().cloned().collect();
                keys.sort();
                let mut out = Map::new();
                for k in keys {
                    out.insert(k.clone(), sort(&m[&k]));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.iter().map(sort).collect()),
            other => other.clone(),
        }
    }
    // serde_json's default Map is BTreeMap (sorted) unless preserve_order is enabled;
    // we sort explicitly so the result does not depend on that feature.
    serde_json::to_string(&sort(v)).expect("Value always serializes")
}

fn entry_hash(prev: &str, entry: &AuditEntry) -> Result<String, AuditError> {
    let json = canonical_json(&serde_json::to_value(entry)?);
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(json.as_bytes());
    Ok(hex::encode(h.finalize()))
}

pub struct AuditLog {
    conn: Connection,
}

impl AuditLog {
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, AuditError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, AuditError> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS audit_log(
               seq INTEGER PRIMARY KEY AUTOINCREMENT,
               entry_json TEXT NOT NULL,
               prev_hash TEXT NOT NULL,
               entry_hash TEXT NOT NULL
             );",
        )?;
        Ok(Self { conn })
    }

    pub fn head(&self) -> Result<String, AuditError> {
        let h: Option<String> = self
            .conn
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .ok();
        Ok(h.unwrap_or_else(|| GENESIS_HASH.to_string()))
    }

    /// Append an entry; returns its sequence number.
    pub fn append(&mut self, entry: &AuditEntry) -> Result<i64, AuditError> {
        let tx = self.conn.transaction()?;
        let prev: String = tx
            .query_row(
                "SELECT entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap_or_else(|_| GENESIS_HASH.to_string());
        let hash = entry_hash(&prev, entry)?;
        let json = canonical_json(&serde_json::to_value(entry)?);
        tx.execute(
            "INSERT INTO audit_log(entry_json, prev_hash, entry_hash) VALUES (?1, ?2, ?3)",
            params![json, prev, hash],
        )?;
        let seq = tx.last_insert_rowid();
        tx.commit()?;
        Ok(seq)
    }

    /// Recompute the whole chain (`audit_verify_chain`). Tamper-evident, not tamper-proof.
    pub fn verify_chain(&self) -> Result<VerifyResult, AuditError> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, entry_json, prev_hash, entry_hash FROM audit_log ORDER BY seq ASC",
        )?;
        let mut rows = stmt.query([])?;
        let mut prev = GENESIS_HASH.to_string();
        let mut n = 0u64;
        while let Some(r) = rows.next()? {
            let seq: i64 = r.get(0)?;
            let json: String = r.get(1)?;
            let stored_prev: String = r.get(2)?;
            let stored_hash: String = r.get(3)?;
            let Ok(entry) = serde_json::from_str::<AuditEntry>(&json) else {
                return Ok(VerifyResult::Broken { seq });
            };
            if stored_prev != prev || entry_hash(&prev, &entry)? != stored_hash {
                return Ok(VerifyResult::Broken { seq });
            }
            prev = stored_hash;
            n += 1;
        }
        Ok(VerifyResult::Ok {
            entries: n,
            head: prev,
        })
    }

    pub fn count(&self) -> Result<i64, AuditError> {
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM audit_log", [], |r| r.get(0))?)
    }

    /// Export as JSONL (audit_export).
    pub fn export_jsonl(&self) -> Result<String, AuditError> {
        let mut stmt = self
            .conn
            .prepare("SELECT entry_json FROM audit_log ORDER BY seq ASC")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = String::new();
        for r in rows {
            out.push_str(&r?);
            out.push('\n');
        }
        Ok(out)
    }

    #[cfg(test)]
    fn raw(&self) -> &Connection {
        &self.conn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn e(tool: &str, phase: &str) -> AuditEntry {
        AuditEntry {
            ts: "2026-12-15T00:00:00Z".into(),
            session: "s1".into(),
            actor: "user".into(),
            tool: tool.into(),
            phase: phase.into(),
            args_redacted: json!({"path": "C:\\Users\\u\\a.txt", "count": 1}),
            perm: "FsRead".into(),
            decision: "allow".into(),
            approval_id: None,
            result: "ok".into(),
            duration_ms: Some(3),
        }
    }

    #[test]
    fn empty_chain_verifies() {
        let log = AuditLog::open_in_memory().unwrap();
        assert_eq!(
            log.verify_chain().unwrap(),
            VerifyResult::Ok {
                entries: 0,
                head: GENESIS_HASH.into()
            }
        );
    }

    #[test]
    fn chain_links_and_verifies() {
        let mut log = AuditLog::open_in_memory().unwrap();
        for i in 0..5 {
            log.append(&e(&format!("t{i}"), "intent")).unwrap();
        }
        match log.verify_chain().unwrap() {
            VerifyResult::Ok { entries, head } => {
                assert_eq!(entries, 5);
                assert_eq!(head, log.head().unwrap());
            }
            other => panic!("{other:?}"),
        }
    }

    // SEC-S13: tamper detection
    #[test]
    fn modified_entry_is_detected() {
        let mut log = AuditLog::open_in_memory().unwrap();
        for i in 0..4 {
            log.append(&e(&format!("t{i}"), "outcome")).unwrap();
        }
        let tampered = canonical_json(&serde_json::to_value(e("evil", "outcome")).unwrap());
        log.raw()
            .execute("UPDATE audit_log SET entry_json=?1 WHERE seq=2", [tampered])
            .unwrap();
        assert_eq!(log.verify_chain().unwrap(), VerifyResult::Broken { seq: 2 });
    }

    #[test]
    fn deleted_entry_is_detected() {
        let mut log = AuditLog::open_in_memory().unwrap();
        for i in 0..4 {
            log.append(&e(&format!("t{i}"), "outcome")).unwrap();
        }
        log.raw()
            .execute("DELETE FROM audit_log WHERE seq=2", [])
            .unwrap();
        assert_eq!(log.verify_chain().unwrap(), VerifyResult::Broken { seq: 3 });
    }

    #[test]
    fn rewritten_hash_without_relinking_is_detected() {
        let mut log = AuditLog::open_in_memory().unwrap();
        for i in 0..3 {
            log.append(&e(&format!("t{i}"), "outcome")).unwrap();
        }
        log.raw()
            .execute("UPDATE audit_log SET entry_hash='deadbeef' WHERE seq=1", [])
            .unwrap();
        assert!(matches!(
            log.verify_chain().unwrap(),
            VerifyResult::Broken { .. }
        ));
    }

    #[test]
    fn persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("audit.db");
        {
            let mut log = AuditLog::open(&p).unwrap();
            log.append(&e("a", "intent")).unwrap();
        }
        let mut log = AuditLog::open(&p).unwrap();
        log.append(&e("a", "outcome")).unwrap();
        assert!(matches!(
            log.verify_chain().unwrap(),
            VerifyResult::Ok { entries: 2, .. }
        ));
    }

    #[test]
    fn canonical_json_is_order_independent() {
        let a = json!({"b": 1, "a": {"y": 2, "x": 3}});
        let b = json!({"a": {"x": 3, "y": 2}, "b": 1});
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_json(&a), r#"{"a":{"x":3,"y":2},"b":1}"#);
    }

    #[test]
    fn export_is_jsonl() {
        let mut log = AuditLog::open_in_memory().unwrap();
        log.append(&e("a", "intent")).unwrap();
        log.append(&e("b", "intent")).unwrap();
        assert_eq!(log.export_jsonl().unwrap().lines().count(), 2);
    }
}
