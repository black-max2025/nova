//! SQLite persistence: versioned migrations, settings, conversations/messages (+FTS5), model and
//! engine registries (ARCHITECTURE §5). Later features add migrations; nothing here is a stub:
//! every table below is read and written by a repository method with tests.

use nova_types::{ErrorCode, NovaError, NovaResult};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use std::path::Path;

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_core.sql")),
    (2, include_str!("../migrations/0002_features.sql")),
    (3, include_str!("../migrations/0003_jobs.sql")),
    (4, include_str!("../migrations/0004_usage.sql")),
];

fn internal(e: impl std::fmt::Display) -> NovaError {
    NovaError::new(ErrorCode::E_INTERNAL, "db.error").with_details(e.to_string())
}

pub struct Db {
    conn: Connection,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Message {
    pub id: i64,
    pub conv_id: i64,
    pub role: String,
    pub content: String,
    pub reasoning: Option<String>,
    pub mode: Option<String>,
    pub model_id: Option<i64>,
    pub partial: bool,
    pub tokens_in: Option<i64>,
    pub tokens_out: Option<i64>,
    pub tps: Option<f64>,
    pub created: i64,
}

/// Generation statistics stored with a finished assistant message.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct MsgStats {
    pub tokens_in: Option<i64>,
    pub tokens_out: Option<i64>,
    pub tps: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Conversation {
    pub id: i64,
    pub title: String,
    pub created: i64,
    pub updated: i64,
    pub archived: bool,
    pub private: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelRow {
    pub id: i64,
    pub path: String,
    pub managed: bool,
    pub size: i64,
    pub mtime: i64,
    pub sha256: Option<String>,
    pub arch: Option<String>,
    pub params: Option<i64>,
    pub quant: Option<String>,
    pub ctx_train: Option<i64>,
    pub meta_json: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EngineRow {
    pub id: i64,
    pub tag: String,
    pub tier: String,
    pub path: String,
    pub sha256: String,
    pub verified: bool,
    pub status: String,
}

impl Db {
    pub fn open(path: &Path) -> NovaResult<Self> {
        Self::init(Connection::open(path).map_err(internal)?)
    }
    pub fn open_in_memory() -> NovaResult<Self> {
        Self::init(Connection::open_in_memory().map_err(internal)?)
    }

    fn init(conn: Connection) -> NovaResult<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;",
        )
        .map_err(internal)?;
        let mut db = Self { conn };
        db.migrate()?;
        Ok(db)
    }

    /// Apply pending migrations transactionally. A DB from a *newer* NOVA is refused (no downgrade).
    fn migrate(&mut self) -> NovaResult<()> {
        self.conn
            .execute_batch(
                "CREATE TABLE IF NOT EXISTS schema_migrations(version INTEGER PRIMARY KEY, applied INTEGER NOT NULL);",
            )
            .map_err(internal)?;
        let cur: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
                [],
                |r| r.get(0),
            )
            .map_err(internal)?;
        let latest = MIGRATIONS.last().map(|m| m.0).unwrap_or(0);
        if cur > latest {
            return Err(NovaError::new(ErrorCode::E_CONFLICT, "db.newer_schema"));
        }
        for (v, sql) in MIGRATIONS.iter().filter(|m| m.0 > cur) {
            let tx = self.conn.transaction().map_err(internal)?;
            tx.execute_batch(sql).map_err(internal)?;
            tx.execute(
                "INSERT INTO schema_migrations(version, applied) VALUES (?1, ?2)",
                params![v, now()],
            )
            .map_err(internal)?;
            tx.commit().map_err(internal)?;
        }
        Ok(())
    }

    pub fn schema_version(&self) -> NovaResult<i64> {
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(version),0) FROM schema_migrations",
                [],
                |r| r.get(0),
            )
            .map_err(internal)
    }

    /// Consistent online backup (BAK-001): `VACUUM INTO` a new file.
    pub fn backup_to(&self, dest: &Path) -> NovaResult<()> {
        if dest.exists() {
            return Err(NovaError::new(ErrorCode::E_CONFLICT, "db.backup_exists"));
        }
        self.conn
            .execute("VACUUM INTO ?1", [dest.to_string_lossy().as_ref()])
            .map_err(internal)?;
        Ok(())
    }

    // ---------- settings ----------
    pub fn setting_get(&self, key: &str) -> NovaResult<Option<serde_json::Value>> {
        let v: Option<String> = self
            .conn
            .query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(internal)?;
        v.map(|s| serde_json::from_str(&s).map_err(internal))
            .transpose()
    }
    pub fn setting_set(&self, key: &str, value: &serde_json::Value) -> NovaResult<()> {
        if key.is_empty() || key.len() > 100 {
            return Err(NovaError::new(ErrorCode::E_VALIDATION, "settings.bad_key"));
        }
        self.conn
            .execute(
                "INSERT INTO settings(key,value) VALUES(?1,?2) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                params![key, value.to_string()],
            )
            .map_err(internal)?;
        Ok(())
    }

    // ---------- conversations / messages ----------
    pub fn conv_create(&self, title: &str, private: bool) -> NovaResult<i64> {
        let t = now();
        self.conn
            .execute(
                "INSERT INTO conversations(title,created,updated,private) VALUES(?1,?2,?2,?3)",
                params![title, t, private],
            )
            .map_err(internal)?;
        Ok(self.conn.last_insert_rowid())
    }
    pub fn conv_list(&self, include_archived: bool) -> NovaResult<Vec<Conversation>> {
        let mut st = self
            .conn
            .prepare("SELECT id,title,created,updated,archived,private FROM conversations WHERE archived<=?1 ORDER BY updated DESC, id DESC")
            .map_err(internal)?;
        let rows = st
            .query_map([include_archived as i64], |r| {
                Ok(Conversation {
                    id: r.get(0)?,
                    title: r.get(1)?,
                    created: r.get(2)?,
                    updated: r.get(3)?,
                    archived: r.get(4)?,
                    private: r.get(5)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn conv_rename(&self, id: i64, title: &str) -> NovaResult<()> {
        self.conn
            .execute(
                "UPDATE conversations SET title=?2 WHERE id=?1",
                params![id, title],
            )
            .map_err(internal)?;
        Ok(())
    }
    pub fn conv_delete(&self, id: i64) -> NovaResult<()> {
        let n = self
            .conn
            .execute("DELETE FROM conversations WHERE id=?1", [id])
            .map_err(internal)?;
        if n == 0 {
            return Err(NovaError::new(ErrorCode::E_NOT_FOUND, "conv.not_found"));
        }
        Ok(())
    }

    pub fn msg_append(
        &self,
        conv_id: i64,
        role: &str,
        content: &str,
        mode: Option<&str>,
        model_id: Option<i64>,
        partial: bool,
    ) -> NovaResult<i64> {
        let t = now();
        self.conn
            .execute(
                "INSERT INTO messages(conv_id,role,content,mode,model_id,partial,created) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![conv_id, role, content, mode, model_id, partial, t],
            )
            .map_err(|e| match e {
                rusqlite::Error::SqliteFailure(..) => NovaError::new(ErrorCode::E_VALIDATION, "msg.invalid").with_details(e.to_string()),
                o => internal(o),
            })?;
        let id = self.conn.last_insert_rowid();
        self.conn
            .execute(
                "UPDATE conversations SET updated=?2 WHERE id=?1",
                params![conv_id, t],
            )
            .map_err(internal)?;
        Ok(id)
    }

    /// Finalize or checkpoint an assistant message (streaming writes use `partial = true`).
    pub fn msg_update(
        &self,
        id: i64,
        content: &str,
        reasoning: Option<&str>,
        partial: bool,
        stats: MsgStats,
    ) -> NovaResult<()> {
        let n = self
            .conn
            .execute(
                "UPDATE messages SET content=?2, reasoning=?3, partial=?4, tokens_in=?5, tokens_out=?6, tps=?7 WHERE id=?1",
                params![id, content, reasoning, partial, stats.tokens_in, stats.tokens_out, stats.tps],
            )
            .map_err(internal)?;
        if n == 0 {
            return Err(NovaError::new(ErrorCode::E_NOT_FOUND, "msg.not_found"));
        }
        Ok(())
    }
    pub fn msg_delete(&self, id: i64) -> NovaResult<()> {
        self.conn
            .execute("DELETE FROM messages WHERE id=?1", [id])
            .map_err(internal)?;
        Ok(())
    }

    pub fn msg_list(&self, conv_id: i64) -> NovaResult<Vec<Message>> {
        let mut st = self
            .conn
            .prepare("SELECT id,conv_id,role,content,reasoning,mode,model_id,partial,tokens_in,tokens_out,tps,created FROM messages WHERE conv_id=?1 ORDER BY id")
            .map_err(internal)?;
        let rows = st
            .query_map([conv_id], |r| {
                Ok(Message {
                    id: r.get(0)?,
                    conv_id: r.get(1)?,
                    role: r.get(2)?,
                    content: r.get(3)?,
                    reasoning: r.get(4)?,
                    mode: r.get(5)?,
                    model_id: r.get(6)?,
                    partial: r.get(7)?,
                    tokens_in: r.get(8)?,
                    tokens_out: r.get(9)?,
                    tps: r.get(10)?,
                    created: r.get(11)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }

    /// Full-text search (CHT-010). The query is quoted as a phrase so user input cannot inject FTS syntax.
    pub fn msg_search(&self, q: &str, limit: u32) -> NovaResult<Vec<(i64, i64)>> {
        let phrase = format!("\"{}\"", q.replace('"', "\"\""));
        let mut st = self
            .conn
            .prepare("SELECT m.id, m.conv_id FROM messages_fts f JOIN messages m ON m.id=f.rowid WHERE messages_fts MATCH ?1 ORDER BY rank LIMIT ?2")
            .map_err(internal)?;
        let rows = st
            .query_map(params![phrase, limit], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }

    // ---------- models ----------
    #[allow(clippy::too_many_arguments)]
    pub fn model_upsert(
        &self,
        path: &str,
        managed: bool,
        size: i64,
        mtime: i64,
        sha256: Option<&str>,
        arch: Option<&str>,
        params_n: Option<i64>,
        quant: Option<&str>,
        ctx_train: Option<i64>,
        meta_json: &str,
    ) -> NovaResult<i64> {
        self.conn
            .execute(
                "INSERT INTO models(path,managed,size,mtime,sha256,arch,params,quant,ctx_train,meta_json) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
                 ON CONFLICT(path) DO UPDATE SET managed=excluded.managed,size=excluded.size,mtime=excluded.mtime,sha256=excluded.sha256,
                 arch=excluded.arch,params=excluded.params,quant=excluded.quant,ctx_train=excluded.ctx_train,meta_json=excluded.meta_json",
                params![path, managed, size, mtime, sha256, arch, params_n, quant, ctx_train, meta_json],
            )
            .map_err(internal)?;
        self.conn
            .query_row("SELECT id FROM models WHERE path=?1", [path], |r| r.get(0))
            .map_err(internal)
    }
    fn model_from_row(r: &rusqlite::Row) -> rusqlite::Result<ModelRow> {
        Ok(ModelRow {
            id: r.get(0)?,
            path: r.get(1)?,
            managed: r.get(2)?,
            size: r.get(3)?,
            mtime: r.get(4)?,
            sha256: r.get(5)?,
            arch: r.get(6)?,
            params: r.get(7)?,
            quant: r.get(8)?,
            ctx_train: r.get(9)?,
            meta_json: r.get(10)?,
        })
    }
    const MODEL_COLS: &'static str =
        "id,path,managed,size,mtime,sha256,arch,params,quant,ctx_train,meta_json";
    pub fn model_list(&self) -> NovaResult<Vec<ModelRow>> {
        let mut st = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM models ORDER BY id",
                Self::MODEL_COLS
            ))
            .map_err(internal)?;
        let rows = st.query_map([], Self::model_from_row).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn model_get(&self, id: i64) -> NovaResult<ModelRow> {
        self.conn
            .query_row(
                &format!("SELECT {} FROM models WHERE id=?1", Self::MODEL_COLS),
                [id],
                Self::model_from_row,
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "model.not_found"))
    }
    pub fn model_delete(&self, id: i64) -> NovaResult<()> {
        let n = self
            .conn
            .execute("DELETE FROM models WHERE id=?1", [id])
            .map_err(internal)?;
        if n == 0 {
            return Err(NovaError::new(ErrorCode::E_NOT_FOUND, "model.not_found"));
        }
        Ok(())
    }

    // ---------- engines ----------
    pub fn engine_upsert(
        &self,
        tag: &str,
        tier: &str,
        path: &str,
        sha256: &str,
        verified: bool,
    ) -> NovaResult<i64> {
        self.conn
            .execute(
                "INSERT INTO engines(tag,tier,path,sha256,verified) VALUES(?1,?2,?3,?4,?5)
                 ON CONFLICT(tag,tier) DO UPDATE SET path=excluded.path,sha256=excluded.sha256,verified=excluded.verified",
                params![tag, tier, path, sha256, verified],
            )
            .map_err(internal)?;
        self.conn
            .query_row(
                "SELECT id FROM engines WHERE tag=?1 AND tier=?2",
                params![tag, tier],
                |r| r.get(0),
            )
            .map_err(internal)
    }
    pub fn engine_list(&self) -> NovaResult<Vec<EngineRow>> {
        let mut st = self
            .conn
            .prepare("SELECT id,tag,tier,path,sha256,verified,status FROM engines ORDER BY id")
            .map_err(internal)?;
        let rows = st
            .query_map([], |r| {
                Ok(EngineRow {
                    id: r.get(0)?,
                    tag: r.get(1)?,
                    tier: r.get(2)?,
                    path: r.get(3)?,
                    sha256: r.get(4)?,
                    verified: r.get(5)?,
                    status: r.get(6)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
}

mod features;
mod jobs;
pub use features::*;
pub use jobs::*;

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn migrates_and_reopens_idempotently() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nova.db");
        {
            let db = Db::open(&p).unwrap();
            assert_eq!(db.schema_version().unwrap(), 4);
            db.setting_set("language", &json!("ar")).unwrap();
        }
        let db = Db::open(&p).unwrap();
        assert_eq!(db.schema_version().unwrap(), 4);
        assert_eq!(db.setting_get("language").unwrap(), Some(json!("ar")));
    }

    #[test]
    fn newer_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nova.db");
        drop(Db::open(&p).unwrap());
        Connection::open(&p)
            .unwrap()
            .execute("INSERT INTO schema_migrations VALUES (99, 0)", [])
            .unwrap();
        assert_eq!(Db::open(&p).err().unwrap().code, ErrorCode::E_CONFLICT);
    }

    #[test]
    fn settings_roundtrip_and_validation() {
        let db = Db::open_in_memory().unwrap();
        assert_eq!(db.setting_get("x").unwrap(), None);
        db.setting_set("theme", &json!({"mode": "dark"})).unwrap();
        db.setting_set("theme", &json!({"mode": "light"})).unwrap();
        assert_eq!(db.setting_get("theme").unwrap().unwrap()["mode"], "light");
        assert_eq!(
            db.setting_set("", &json!(1)).unwrap_err().code,
            ErrorCode::E_VALIDATION
        );
    }

    #[test]
    fn chat_roundtrip_with_arabic_and_partial_flag() {
        let db = Db::open_in_memory().unwrap();
        let c = db.conv_create("محادثة", false).unwrap();
        db.msg_append(c, "user", "مرحبا كيف حالك؟", Some("normal"), None, false)
            .unwrap();
        let a = db
            .msg_append(c, "assistant", "أه", Some("normal"), None, true)
            .unwrap();
        db.msg_update(
            a,
            "أهلاً بك!",
            Some("thinking…"),
            false,
            MsgStats {
                tokens_in: Some(5),
                tokens_out: Some(7),
                tps: Some(3.2),
            },
        )
        .unwrap();
        let ms = db.msg_list(c).unwrap();
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[0].content, "مرحبا كيف حالك؟");
        assert!(!ms[1].partial);
        assert_eq!(ms[1].tokens_out, Some(7));
        assert_eq!(ms[1].reasoning.as_deref(), Some("thinking…"));
        assert_eq!(db.conv_list(false).unwrap()[0].title, "محادثة");
        assert_eq!(
            db.msg_update(999, "x", None, false, MsgStats::default())
                .unwrap_err()
                .code,
            ErrorCode::E_NOT_FOUND
        );
    }

    #[test]
    fn invalid_role_rejected_and_cascade_delete() {
        let db = Db::open_in_memory().unwrap();
        let c = db.conv_create("t", false).unwrap();
        assert_eq!(
            db.msg_append(c, "hacker", "x", None, None, false)
                .unwrap_err()
                .code,
            ErrorCode::E_VALIDATION
        );
        assert_eq!(
            db.msg_append(12345, "user", "x", None, None, false)
                .unwrap_err()
                .code,
            ErrorCode::E_VALIDATION
        ); // FK enforced
        db.msg_append(c, "user", "hello world", None, None, false)
            .unwrap();
        db.conv_delete(c).unwrap();
        assert!(db.msg_list(c).unwrap().is_empty());
        assert!(
            db.msg_search("hello", 10).unwrap().is_empty(),
            "FTS must follow deletes"
        );
        assert_eq!(db.conv_delete(c).unwrap_err().code, ErrorCode::E_NOT_FOUND);
    }

    #[test]
    fn fts_search_finds_and_resists_syntax_injection() {
        let db = Db::open_in_memory().unwrap();
        let c = db.conv_create("t", false).unwrap();
        let m = db
            .msg_append(c, "user", "the quick brown fox", None, None, false)
            .unwrap();
        db.msg_append(c, "user", "lazy dog", None, None, false)
            .unwrap();
        assert_eq!(db.msg_search("quick brown", 10).unwrap(), vec![(m, c)]);
        // Syntax characters are treated as literal text, not operators; must not error.
        for q in ["fox OR dog", "\"unbalanced", "a* NEAR b", "col:fox", ")("] {
            assert!(db.msg_search(q, 10).is_ok(), "{q}");
        }
        db.msg_update(m, "now about cats", None, false, MsgStats::default())
            .unwrap();
        assert!(db.msg_search("fox", 10).unwrap().is_empty());
        assert_eq!(db.msg_search("cats", 10).unwrap().len(), 1);
    }

    #[test]
    fn model_and_engine_registries() {
        let db = Db::open_in_memory().unwrap();
        let id = db
            .model_upsert(
                "C:\\m\\a.gguf",
                false,
                100,
                1,
                None,
                Some("llama"),
                Some(3_000_000_000),
                Some("Q4_K_M"),
                Some(4096),
                "{}",
            )
            .unwrap();
        let id2 = db
            .model_upsert(
                "C:\\m\\a.gguf",
                false,
                200,
                2,
                Some("ab"),
                Some("llama"),
                None,
                Some("Q4_K_M"),
                Some(4096),
                "{}",
            )
            .unwrap();
        assert_eq!(id, id2, "upsert by path");
        assert_eq!(db.model_get(id).unwrap().size, 200);
        assert_eq!(db.model_list().unwrap().len(), 1);
        db.model_delete(id).unwrap();
        assert_eq!(db.model_get(id).unwrap_err().code, ErrorCode::E_NOT_FOUND);
        db.engine_upsert("b1", "x1", "C:\\e", "h", true).unwrap();
        db.engine_upsert("b1", "x1", "C:\\e2", "h2", false).unwrap();
        let es = db.engine_list().unwrap();
        assert_eq!(
            (es.len(), es[0].path.as_str(), es[0].verified),
            (1, "C:\\e2", false)
        );
    }

    #[test]
    fn backup_produces_openable_copy_and_refuses_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("nova.db")).unwrap();
        db.setting_set("k", &json!(1)).unwrap();
        let b = dir.path().join("backup.db");
        db.backup_to(&b).unwrap();
        assert_eq!(
            Db::open(&b).unwrap().setting_get("k").unwrap(),
            Some(json!(1))
        );
        assert_eq!(db.backup_to(&b).unwrap_err().code, ErrorCode::E_CONFLICT);
    }
}
