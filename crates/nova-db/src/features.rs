//! Persistent memory, reminders, approved applications and user data tables.
use super::*;

fn internal(e: rusqlite::Error) -> NovaError {
    NovaError::new(
        ErrorCode::E_INTERNAL,
        format!("db.{e}").chars().take(60).collect::<String>(),
    )
}
fn bad(k: &str) -> NovaError {
    NovaError::new(ErrorCode::E_VALIDATION, k)
}

// ---------- calendar helpers (UTC) ----------
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + if m <= 2 { 1 } else { 0 }, m, d)
}
fn dim(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ => {
            if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 {
                29
            } else {
                28
            }
        }
    }
}

/// The occurrence after `due` for a recurrence rule: none | daily | weekly | monthly | yearly | interval:<seconds >= 60>.
pub fn next_due(due: i64, recurrence: &str) -> Option<i64> {
    match recurrence {
        "none" => None,
        "daily" => Some(due + 86_400),
        "weekly" => Some(due + 7 * 86_400),
        "monthly" | "yearly" => {
            let days = due.div_euclid(86_400);
            let secs = due.rem_euclid(86_400);
            let (y, m, d) = civil_from_days(days);
            let (ny, nm) = if recurrence == "yearly" {
                (y + 1, m)
            } else if m == 12 {
                (y + 1, 1)
            } else {
                (y, m + 1)
            };
            Some(days_from_civil(ny, nm, d.min(dim(ny, nm))) * 86_400 + secs)
        }
        r => r
            .strip_prefix("interval:")
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|s| *s >= 60)
            .map(|s| due + s),
    }
}
pub fn valid_recurrence(r: &str) -> bool {
    matches!(r, "none" | "daily" | "weekly" | "monthly" | "yearly") || next_due(0, r).is_some()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryItem {
    pub id: i64,
    pub kind: String,
    pub text: String,
    pub tags: String,
    pub source: String,
    pub created: i64,
    pub updated: i64,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Reminder {
    pub id: i64,
    pub title: String,
    pub body: String,
    pub due: i64,
    pub recurrence: String,
    pub enabled: bool,
    pub last_fired: Option<i64>,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ApprovedApp {
    pub id: i64,
    pub name: String,
    pub path: String,
    pub sha256: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DataTable {
    pub id: i64,
    pub name: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<String>>,
}

impl Db {
    // ---------- memory ----------
    pub fn memory_add(&self, kind: &str, text: &str, tags: &str, source: &str) -> NovaResult<i64> {
        if text.trim().is_empty()
            || text.len() > 8000
            || tags.len() > 300
            || !matches!(kind, "note" | "fact" | "preference")
            || !matches!(source, "user" | "assistant")
        {
            return Err(bad("memory.invalid"));
        }
        let t = now();
        self.conn.execute("INSERT INTO memory(kind,text,tags,source,created,updated) VALUES(?1,?2,?3,?4,?5,?5)", params![kind, text.trim(), tags.trim(), source, t]).map_err(internal)?;
        Ok(self.conn.last_insert_rowid())
    }
    pub fn memory_update(&self, id: i64, text: &str, tags: &str) -> NovaResult<()> {
        if text.trim().is_empty() || text.len() > 8000 || tags.len() > 300 {
            return Err(bad("memory.invalid"));
        }
        let n = self
            .conn
            .execute(
                "UPDATE memory SET text=?2,tags=?3,updated=?4 WHERE id=?1",
                params![id, text.trim(), tags.trim(), now()],
            )
            .map_err(internal)?;
        if n == 0 {
            Err(NovaError::new(ErrorCode::E_NOT_FOUND, "memory.not_found"))
        } else {
            Ok(())
        }
    }
    pub fn memory_delete(&self, id: i64) -> NovaResult<()> {
        self.conn
            .execute("DELETE FROM memory WHERE id=?1", params![id])
            .map_err(internal)?;
        Ok(())
    }
    fn mem_row(r: &rusqlite::Row) -> rusqlite::Result<MemoryItem> {
        Ok(MemoryItem {
            id: r.get(0)?,
            kind: r.get(1)?,
            text: r.get(2)?,
            tags: r.get(3)?,
            source: r.get(4)?,
            created: r.get(5)?,
            updated: r.get(6)?,
        })
    }
    pub fn memory_list(&self) -> NovaResult<Vec<MemoryItem>> {
        let mut st = self.conn.prepare("SELECT id,kind,text,tags,source,created,updated FROM memory ORDER BY updated DESC, id DESC").map_err(internal)?;
        let rows = st.query_map([], Self::mem_row).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    /// Each whitespace-separated term is quoted (no FTS syntax injection) and prefix-matched; all terms must match.
    pub fn memory_search(&self, q: &str, limit: u32) -> NovaResult<Vec<MemoryItem>> {
        let terms: Vec<String> = q
            .split_whitespace()
            .take(8)
            .map(|t| format!("\"{}\"*", t.replace('"', "\"\"")))
            .collect();
        if terms.is_empty() {
            return Ok(vec![]);
        }
        let mut st = self.conn.prepare("SELECT m.id,m.kind,m.text,m.tags,m.source,m.created,m.updated FROM memory_fts f JOIN memory m ON m.id=f.rowid WHERE memory_fts MATCH ?1 ORDER BY rank LIMIT ?2").map_err(internal)?;
        let rows = st
            .query_map(params![terms.join(" "), limit], Self::mem_row)
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }

    // ---------- reminders ----------
    pub fn reminder_add(
        &self,
        title: &str,
        body: &str,
        due: i64,
        recurrence: &str,
    ) -> NovaResult<i64> {
        if title.trim().is_empty()
            || title.len() > 200
            || body.len() > 2000
            || !valid_recurrence(recurrence)
            || due < 0
        {
            return Err(bad("reminder.invalid"));
        }
        self.conn
            .execute(
                "INSERT INTO reminders(title,body,due,recurrence,created) VALUES(?1,?2,?3,?4,?5)",
                params![title.trim(), body, due, recurrence, now()],
            )
            .map_err(internal)?;
        Ok(self.conn.last_insert_rowid())
    }
    fn rem_row(r: &rusqlite::Row) -> rusqlite::Result<Reminder> {
        Ok(Reminder {
            id: r.get(0)?,
            title: r.get(1)?,
            body: r.get(2)?,
            due: r.get(3)?,
            recurrence: r.get(4)?,
            enabled: r.get::<_, i64>(5)? != 0,
            last_fired: r.get(6)?,
        })
    }
    pub fn reminder_list(&self) -> NovaResult<Vec<Reminder>> {
        let mut st = self.conn.prepare("SELECT id,title,body,due,recurrence,enabled,last_fired FROM reminders ORDER BY enabled DESC, due").map_err(internal)?;
        let rows = st.query_map([], Self::rem_row).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn reminder_due(&self, at: i64) -> NovaResult<Vec<Reminder>> {
        let mut st = self.conn.prepare("SELECT id,title,body,due,recurrence,enabled,last_fired FROM reminders WHERE enabled=1 AND due<=?1 ORDER BY due").map_err(internal)?;
        let rows = st.query_map(params![at], Self::rem_row).map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    /// Record that `r` was delivered at `at`. One-shot reminders are disabled; recurring ones advance to the first
    /// occurrence strictly after `at` (missed occurrences while the app was closed collapse into this single firing).
    pub fn reminder_fired(&self, id: i64, at: i64) -> NovaResult<()> {
        self.reminder_claim(id, at).map(|_| ())
    }

    /// Atomically claim the firing of reminder `id`: returns true only for the process/thread that actually advanced
    /// or disabled it (the running app and the background tick may race; exactly one notification results).
    pub fn reminder_claim(&self, id: i64, at: i64) -> NovaResult<bool> {
        let r: Reminder = self
            .conn
            .query_row(
                "SELECT id,title,body,due,recurrence,enabled,last_fired FROM reminders WHERE id=?1",
                params![id],
                Self::rem_row,
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "reminder.not_found"))?;
        let mut nd = next_due(r.due, &r.recurrence);
        let mut guard = 0;
        while let Some(d) = nd {
            if d > at || guard > 100_000 {
                break;
            }
            nd = next_due(d, &r.recurrence);
            guard += 1;
        }
        let changed = match nd {
            Some(d) => self.conn.execute(
                "UPDATE reminders SET due=?2,last_fired=?3 WHERE id=?1 AND enabled=1 AND due=?4",
                params![id, d, at, r.due],
            ),
            None => self.conn.execute(
                "UPDATE reminders SET enabled=0,last_fired=?2 WHERE id=?1 AND enabled=1 AND due=?3",
                params![id, at, r.due],
            ),
        }
        .map_err(internal)?;
        Ok(changed == 1)
    }
    /// Move a reminder to a new due time and (re-)enable it (snooze / edit).
    pub fn reminder_reschedule(&self, id: i64, due: i64) -> NovaResult<()> {
        let n = self
            .conn
            .execute(
                "UPDATE reminders SET due=?2,enabled=1 WHERE id=?1",
                params![id, due],
            )
            .map_err(internal)?;
        if n == 0 {
            return Err(NovaError::new(ErrorCode::E_NOT_FOUND, "reminder.not_found"));
        }
        Ok(())
    }
    pub fn reminder_set_enabled(&self, id: i64, on: bool) -> NovaResult<()> {
        self.conn
            .execute(
                "UPDATE reminders SET enabled=?2 WHERE id=?1",
                params![id, on as i64],
            )
            .map_err(internal)?;
        Ok(())
    }
    pub fn reminder_delete(&self, id: i64) -> NovaResult<()> {
        self.conn
            .execute("DELETE FROM reminders WHERE id=?1", params![id])
            .map_err(internal)?;
        Ok(())
    }

    // ---------- approved applications ----------
    pub fn app_add(&self, name: &str, path: &str, sha256: &str) -> NovaResult<i64> {
        if name.trim().is_empty() || name.len() > 100 || path.is_empty() || sha256.len() != 64 {
            return Err(bad("app.invalid"));
        }
        self.conn.execute("INSERT INTO approved_apps(name,path,sha256,added) VALUES(?1,?2,?3,?4) ON CONFLICT(path) DO UPDATE SET name=excluded.name, sha256=excluded.sha256", params![name.trim(), path, sha256, now()]).map_err(internal)?;
        self.conn
            .query_row(
                "SELECT id FROM approved_apps WHERE path=?1",
                params![path],
                |r| r.get(0),
            )
            .map_err(internal)
    }
    pub fn app_list(&self) -> NovaResult<Vec<ApprovedApp>> {
        let mut st = self
            .conn
            .prepare("SELECT id,name,path,sha256 FROM approved_apps ORDER BY name")
            .map_err(internal)?;
        let rows = st
            .query_map([], |r| {
                Ok(ApprovedApp {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    path: r.get(2)?,
                    sha256: r.get(3)?,
                })
            })
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn app_get(&self, id: i64) -> NovaResult<ApprovedApp> {
        self.conn
            .query_row(
                "SELECT id,name,path,sha256 FROM approved_apps WHERE id=?1",
                params![id],
                |r| {
                    Ok(ApprovedApp {
                        id: r.get(0)?,
                        name: r.get(1)?,
                        path: r.get(2)?,
                        sha256: r.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "app.not_found"))
    }
    pub fn app_delete(&self, id: i64) -> NovaResult<()> {
        self.conn
            .execute("DELETE FROM approved_apps WHERE id=?1", params![id])
            .map_err(internal)?;
        Ok(())
    }

    // ---------- data tables ----------
    pub fn table_save(
        &self,
        name: &str,
        columns: &[String],
        rows: &[Vec<String>],
    ) -> NovaResult<i64> {
        if name.trim().is_empty()
            || name.len() > 100
            || columns.is_empty()
            || columns.len() > 64
            || rows.len() > 100_000
            || rows.iter().any(|r| r.len() != columns.len())
        {
            return Err(bad("table.invalid"));
        }
        let (c, r) = (
            serde_json::to_string(columns).map_err(|_| bad("table.invalid"))?,
            serde_json::to_string(rows).map_err(|_| bad("table.invalid"))?,
        );
        let t = now();
        self.conn.execute("INSERT INTO data_tables(name,columns_json,rows_json,created,updated) VALUES(?1,?2,?3,?4,?4) ON CONFLICT(name) DO UPDATE SET columns_json=excluded.columns_json, rows_json=excluded.rows_json, updated=excluded.updated", params![name.trim(), c, r, t]).map_err(internal)?;
        self.conn
            .query_row(
                "SELECT id FROM data_tables WHERE name=?1",
                params![name.trim()],
                |r| r.get(0),
            )
            .map_err(internal)
    }
    pub fn table_list(&self) -> NovaResult<Vec<(i64, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT id,name FROM data_tables ORDER BY updated DESC")
            .map_err(internal)?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(internal)?;
        rows.collect::<Result<_, _>>().map_err(internal)
    }
    pub fn table_get(&self, id: i64) -> NovaResult<DataTable> {
        let (name, c, r): (String, String, String) = self
            .conn
            .query_row(
                "SELECT name,columns_json,rows_json FROM data_tables WHERE id=?1",
                params![id],
                |x| Ok((x.get(0)?, x.get(1)?, x.get(2)?)),
            )
            .optional()
            .map_err(internal)?
            .ok_or_else(|| NovaError::new(ErrorCode::E_NOT_FOUND, "table.not_found"))?;
        Ok(DataTable {
            id,
            name,
            columns: serde_json::from_str(&c).map_err(|_| bad("table.corrupt"))?,
            rows: serde_json::from_str(&r).map_err(|_| bad("table.corrupt"))?,
        })
    }
    pub fn table_delete(&self, id: i64) -> NovaResult<()> {
        self.conn
            .execute("DELETE FROM data_tables WHERE id=?1", params![id])
            .map_err(internal)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn db() -> Db {
        Db::open_in_memory().unwrap()
    }

    #[test]
    fn next_due_rules() {
        let jan31 = days_from_civil(2025, 1, 31) * 86400 + 3600;
        assert_eq!(
            civil_from_days(next_due(jan31, "monthly").unwrap().div_euclid(86400)),
            (2025, 2, 28)
        );
        assert_eq!(next_due(jan31, "monthly").unwrap().rem_euclid(86400), 3600);
        let leap = days_from_civil(2024, 2, 29) * 86400;
        assert_eq!(
            civil_from_days(next_due(leap, "yearly").unwrap().div_euclid(86400)),
            (2025, 2, 28)
        );
        let dec = days_from_civil(2025, 12, 15) * 86400;
        assert_eq!(
            civil_from_days(next_due(dec, "monthly").unwrap().div_euclid(86400)),
            (2026, 1, 15)
        );
        assert_eq!(next_due(0, "interval:90"), Some(90));
        assert_eq!(next_due(0, "interval:10"), None);
        assert!(!valid_recurrence("hourly"));
        assert!(valid_recurrence("weekly"));
    }

    #[test]
    fn reminders_fire_once_and_recur() {
        let d = db();
        let one = d.reminder_add("once", "", 1000, "none").unwrap();
        let daily = d.reminder_add("daily", "b", 1000, "daily").unwrap();
        let future = d.reminder_add("later", "", 10_000_000, "none").unwrap();
        let due = d.reminder_due(1000 + 5 * 86400).unwrap();
        assert_eq!(
            due.iter().map(|r| r.id).collect::<Vec<_>>(),
            vec![one, daily]
        );
        for r in &due {
            d.reminder_fired(r.id, 1000 + 5 * 86400).unwrap();
        }
        assert!(
            d.reminder_due(1000 + 5 * 86400).unwrap().is_empty(),
            "missed occurrences collapse into one firing"
        );
        let l = d.reminder_list().unwrap();
        assert!(!l.iter().find(|r| r.id == one).unwrap().enabled);
        assert_eq!(
            l.iter().find(|r| r.id == daily).unwrap().due,
            1000 + 6 * 86400
        );
        assert!(l.iter().find(|r| r.id == future).unwrap().enabled);
        assert!(d.reminder_add("", "", 1, "none").is_err());
        assert!(d.reminder_add("x", "", 1, "hourly").is_err());
    }

    #[test]
    fn reminder_claim_is_exactly_once_and_reschedule_rearms() {
        let d = db();
        let id = d.reminder_add("once", "", 1000, "none").unwrap();
        assert!(
            d.reminder_claim(id, 2000).unwrap(),
            "first process wins the claim"
        );
        assert!(
            !d.reminder_claim(id, 2000).unwrap(),
            "second process must not fire it again"
        );
        assert!(d.reminder_due(2000).unwrap().is_empty());
        d.reminder_reschedule(id, 5000).unwrap();
        assert_eq!(
            d.reminder_due(5000).unwrap().len(),
            1,
            "snooze re-arms a fired reminder"
        );
        assert!(d.reminder_reschedule(99_999, 1).is_err());
    }

    #[test]
    fn memory_crud_and_search_incl_arabic() {
        let d = db();
        let a = d
            .memory_add("fact", "My cat is called Milo", "pets", "user")
            .unwrap();
        d.memory_add("note", "اجتماع الفريق يوم الأحد", "عمل", "user")
            .unwrap();
        assert_eq!(d.memory_search("milo", 10).unwrap()[0].id, a);
        assert_eq!(d.memory_search("الأحد", 10).unwrap().len(), 1);
        assert_eq!(d.memory_search("اجتماع الفريق", 10).unwrap().len(), 1);
        assert!(d.memory_search("\" OR 1=1 --", 10).unwrap().is_empty());
        d.memory_update(a, "My cat is called Felix", "pets")
            .unwrap();
        assert!(d.memory_search("milo", 10).unwrap().is_empty());
        assert_eq!(d.memory_search("felix", 10).unwrap().len(), 1);
        d.memory_delete(a).unwrap();
        assert!(d.memory_search("felix", 10).unwrap().is_empty());
        assert!(d.memory_add("bogus", "x", "", "user").is_err());
        assert!(d.memory_add("note", "   ", "", "user").is_err());
    }

    #[test]
    fn apps_and_tables_roundtrip() {
        let d = db();
        let h = "a".repeat(64);
        let id = d
            .app_add("Notepad", "C:\\Windows\\notepad.exe", &h)
            .unwrap();
        assert_eq!(d.app_get(id).unwrap().name, "Notepad");
        assert_eq!(
            d.app_add("Notepad2", "C:\\Windows\\notepad.exe", &h)
                .unwrap(),
            id
        );
        assert!(d.app_add("x", "p", "short").is_err());
        d.app_delete(id).unwrap();
        assert!(d.app_get(id).is_err());
        let cols = vec!["a".to_string(), "ب".to_string()];
        let t = d
            .table_save("t1", &cols, &[vec!["1".into(), "٢".into()]])
            .unwrap();
        assert_eq!(d.table_get(t).unwrap().rows[0][1], "٢");
        assert_eq!(d.table_save("t1", &cols, &[]).unwrap(), t);
        assert!(d
            .table_save("bad", &cols, &[vec!["only one".into()]])
            .is_err());
        d.table_delete(t).unwrap();
        assert!(d.table_list().unwrap().is_empty());
    }
}
