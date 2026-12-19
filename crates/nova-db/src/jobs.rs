//! Persistence for durable jobs (see migration 0003). The manifest is stored once and never rewritten.
use super::*;
use rusqlite::params;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobRow {
    pub op_id: String,
    pub kind: String,
    pub manifest_json: String,
    pub manifest_sha256: String,
    pub state: String,
    pub created: i64,
    pub updated: i64,
    pub total: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct JobItem {
    pub idx: i64,
    pub src: String,
    pub dst: String,
    pub state: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct JobCounts {
    pub pending: i64,
    pub done: i64,
    pub skipped: i64,
    pub failed: i64,
    pub undone: i64,
}

fn internal(e: rusqlite::Error) -> NovaError {
    NovaError::new(ErrorCode::E_INTERNAL, "db.jobs").with_details(e.to_string())
}

impl Db {
    pub fn job_create(
        &mut self,
        op_id: &str,
        kind: &str,
        manifest_json: &str,
        sha: &str,
        items: &[(String, String)],
    ) -> NovaResult<()> {
        let t = now();
        let tx = self.conn.transaction().map_err(internal)?;
        tx.execute(
            "INSERT INTO jobs(op_id,kind,manifest_json,manifest_sha256,state,created,updated,total) VALUES(?1,?2,?3,?4,'running',?5,?5,?6)",
            params![op_id, kind, manifest_json, sha, t, items.len() as i64],
        )
        .map_err(internal)?;
        for (i, (s, d)) in items.iter().enumerate() {
            tx.execute(
                "INSERT INTO job_items(op_id,idx,src,dst,state,updated) VALUES(?1,?2,?3,?4,'pending',?5)",
                params![op_id, i as i64, s, d, t],
            )
            .map_err(internal)?;
        }
        tx.commit().map_err(internal)
    }
    pub fn job_get(&self, op_id: &str) -> NovaResult<JobRow> {
        self.conn
            .query_row(
                "SELECT op_id,kind,manifest_json,manifest_sha256,state,created,updated,total FROM jobs WHERE op_id=?1",
                [op_id],
                |r| {
                    Ok(JobRow {
                        op_id: r.get(0)?,
                        kind: r.get(1)?,
                        manifest_json: r.get(2)?,
                        manifest_sha256: r.get(3)?,
                        state: r.get(4)?,
                        created: r.get(5)?,
                        updated: r.get(6)?,
                        total: r.get(7)?,
                    })
                },
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "job.unknown"))
    }
    pub fn job_list(&self, limit: i64) -> NovaResult<Vec<JobRow>> {
        let mut st = self
            .conn
            .prepare("SELECT op_id,kind,'',manifest_sha256,state,created,updated,total FROM jobs ORDER BY created DESC LIMIT ?1")
            .map_err(internal)?;
        let rows = st
            .query_map([limit], |r| {
                Ok(JobRow {
                    op_id: r.get(0)?,
                    kind: r.get(1)?,
                    manifest_json: r.get(2)?,
                    manifest_sha256: r.get(3)?,
                    state: r.get(4)?,
                    created: r.get(5)?,
                    updated: r.get(6)?,
                    total: r.get(7)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn job_running_ids(&self) -> NovaResult<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT op_id FROM jobs WHERE state='running' ORDER BY created")
            .map_err(internal)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn job_set_state(&self, op_id: &str, state: &str) -> NovaResult<()> {
        self.conn
            .execute(
                "UPDATE jobs SET state=?2, updated=?3 WHERE op_id=?1",
                params![op_id, state, now()],
            )
            .map_err(internal)?;
        Ok(())
    }
    pub fn job_items(
        &self,
        op_id: &str,
        state: Option<&str>,
        limit: i64,
    ) -> NovaResult<Vec<JobItem>> {
        let mut st = self
            .conn
            .prepare("SELECT idx,src,dst,state,reason FROM job_items WHERE op_id=?1 AND (?2 IS NULL OR state=?2) ORDER BY idx LIMIT ?3")
            .map_err(internal)?;
        let rows = st
            .query_map(params![op_id, state, limit], |r| {
                Ok(JobItem {
                    idx: r.get(0)?,
                    src: r.get(1)?,
                    dst: r.get(2)?,
                    state: r.get(3)?,
                    reason: r.get(4)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    /// Checkpoint one item (committed immediately, so a crash loses at most the item in flight).
    pub fn job_item_set(&self, op_id: &str, idx: i64, state: &str, reason: &str) -> NovaResult<()> {
        self.conn
            .execute(
                "UPDATE job_items SET state=?3, reason=?4, updated=?5 WHERE op_id=?1 AND idx=?2",
                params![op_id, idx, state, reason, now()],
            )
            .map_err(internal)?;
        Ok(())
    }
    pub fn job_counts(&self, op_id: &str) -> NovaResult<JobCounts> {
        let mut c = JobCounts::default();
        let mut st = self
            .conn
            .prepare("SELECT state, COUNT(*) FROM job_items WHERE op_id=?1 GROUP BY state")
            .map_err(internal)?;
        let rows = st
            .query_map([op_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(internal)?;
        for r in rows {
            let (s, n) = r.map_err(internal)?;
            match s.as_str() {
                "pending" => c.pending = n,
                "done" => c.done = n,
                "skipped" => c.skipped = n,
                "failed" => c.failed = n,
                "undone" => c.undone = n,
                _ => {}
            }
        }
        Ok(c)
    }
}

impl Db {
    pub fn usage_record(&self, path: &str, source: &str) -> NovaResult<()> {
        self.conn
            .execute(
                "INSERT INTO usage_events(path,ts,source) VALUES(?1,?2,?3)",
                params![path, now(), source],
            )
            .map_err(internal)?;
        Ok(())
    }
    /// (uses in the last 30 days, total uses, age in days of the latest use)
    pub fn usage_summary(&self, path: &str) -> NovaResult<(u32, u32, Option<u64>)> {
        let t = now();
        let (recent, total, last): (i64, i64, Option<i64>) = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(ts>=?2),0), COUNT(*), MAX(ts) FROM usage_events WHERE path=?1",
                params![path, t - 30 * 86400],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(internal)?;
        Ok((
            recent as u32,
            total as u32,
            last.map(|l| ((t - l).max(0) / 86400) as u64),
        ))
    }
    pub fn pin_set(&self, path: &str, on: bool) -> NovaResult<()> {
        if on {
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO pins(path,created) VALUES(?1,?2)",
                    params![path, now()],
                )
                .map_err(internal)?;
        } else {
            self.conn
                .execute("DELETE FROM pins WHERE path=?1", [path])
                .map_err(internal)?;
        }
        Ok(())
    }
    pub fn pins(&self) -> NovaResult<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT path FROM pins ORDER BY path")
            .map_err(internal)?;
        let rows = st.query_map([], |r| r.get(0)).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
}
