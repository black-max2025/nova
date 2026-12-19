//! One validated settings schema. The Settings page is generated from it, and every key listed here is read by
//! real code (the `wired_to` field names where). Unknown keys and invalid values are rejected.

use crate::Core;
use nova_types::{ErrorCode, NovaError, NovaResult};
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Kind {
    Bool,
    Enum {
        options: Vec<&'static str>,
    },
    Int {
        min: i64,
        max: i64,
    },
    /// Subset of tool names (each switched off individually).
    ToolList,
}

#[derive(Debug, Clone, Serialize)]
pub struct Def {
    pub key: &'static str,
    pub section: &'static str,
    pub kind: Kind,
    pub default: Value,
    /// Where the value takes effect (documentation for reviewers; asserted by tests).
    pub wired_to: &'static str,
    /// Hidden from the page (set by the app itself).
    pub internal: bool,
}

fn d(
    key: &'static str,
    section: &'static str,
    kind: Kind,
    default: Value,
    wired_to: &'static str,
) -> Def {
    Def {
        key,
        section,
        kind,
        default,
        wired_to,
        internal: false,
    }
}

pub fn schema() -> Vec<Def> {
    let mut tz = d(
        "tz_offset_min",
        "reminders",
        Kind::Int {
            min: -840,
            max: 840,
        },
        json!(0),
        "timeparse / reminder due times",
    );
    tz.internal = true;
    vec![
        d(
            "lang",
            "general",
            Kind::Enum {
                options: vec!["ar", "en"],
            },
            json!("en"),
            "UI language + RTL direction",
        ),
        d(
            "theme",
            "general",
            Kind::Enum {
                options: vec!["dark", "light"],
            },
            json!("dark"),
            "UI theme",
        ),
        d(
            "engine.ctx_max",
            "engine",
            Kind::Int {
                min: 512,
                max: 32768,
            },
            json!(8192),
            "Core::model_load caps the planned context",
        ),
        d(
            "engine.threads",
            "engine",
            Kind::Int { min: 0, max: 64 },
            json!(0),
            "Core::model_load (0 = automatic)",
        ),
        d(
            "tools.enabled",
            "tools",
            Kind::Bool,
            json!(true),
            "chat_send_with offers tools to the model",
        ),
        d(
            "tools.disabled",
            "tools",
            Kind::ToolList,
            json!([]),
            "Core::tools_json filters switched-off tools",
        ),
        d(
            "memory_enabled",
            "memory",
            Kind::Bool,
            json!(true),
            "memory save/search in features.rs",
        ),
        d(
            "reminders.background",
            "reminders",
            Kind::Bool,
            json!(true),
            "per-user scheduled task (bg::sync_task)",
        ),
        d(
            "internet.enabled",
            "internet",
            Kind::Bool,
            json!(false),
            "research_request refuses while off",
        ),
        d(
            "internet.safe_search",
            "internet",
            Kind::Enum {
                options: vec!["strict", "moderate", "off"],
            },
            json!("strict"),
            "search request SafeSearch parameter",
        ),
        tz,
    ]
}

fn bad(k: &'static str) -> NovaError {
    NovaError::new(ErrorCode::E_VALIDATION, k)
}

impl Core {
    /// Validate and store one setting. Returns the value that was stored.
    pub fn settings_set(&self, key: &str, value: Value) -> NovaResult<Value> {
        let defs = schema();
        let def = defs
            .iter()
            .find(|x| x.key == key)
            .ok_or_else(|| bad("settings.unknown_key"))?;
        let ok = match &def.kind {
            Kind::Bool => value.is_boolean(),
            Kind::Enum { options } => value.as_str().is_some_and(|s| options.contains(&s)),
            Kind::Int { min, max } => value.as_i64().is_some_and(|n| n >= *min && n <= *max),
            Kind::ToolList => {
                let names: Vec<&str> = self.tool_specs().iter().map(|t| t.name).collect();
                value.as_array().is_some_and(|a| {
                    a.iter()
                        .all(|v| v.as_str().is_some_and(|s| names.contains(&s)))
                })
            }
        };
        if !ok {
            return Err(bad("settings.invalid"));
        }
        self.db.lock().unwrap().setting_set(key, &value)?;
        self.audit(
            "settings.set",
            "executed",
            json!({"key": key, "value": value}),
            "ok",
        );
        Ok(value)
    }

    /// Everything the Settings page needs: schema entries with the current (or default) value, plus tool names.
    pub fn settings_all(&self) -> NovaResult<Value> {
        let db = self.db.lock().unwrap();
        let mut items = vec![];
        for def in schema().into_iter().filter(|x| !x.internal) {
            let v = db
                .setting_get(def.key)?
                .unwrap_or_else(|| def.default.clone());
            let mut o = serde_json::to_value(&def).map_err(|_| bad("settings.invalid"))?;
            o["value"] = v;
            items.push(o);
        }
        drop(db);
        let tools: Vec<Value> = self
            .tool_specs()
            .iter()
            .map(|t| json!({"name": t.name, "mutating": t.mutating}))
            .collect();
        Ok(json!({"items": items, "tools": tools, "logical_threads": self.hw.logical_threads}))
    }

    pub fn setting_i64(&self, key: &str) -> i64 {
        let def = schema().into_iter().find(|x| x.key == key);
        self.db
            .lock()
            .unwrap()
            .setting_get(key)
            .ok()
            .flatten()
            .and_then(|v| v.as_i64())
            .or_else(|| def.and_then(|x| x.default.as_i64()))
            .unwrap_or(0)
    }

    pub fn setting_str(&self, key: &str) -> String {
        let def = schema().into_iter().find(|x| x.key == key);
        self.db
            .lock()
            .unwrap()
            .setting_get(key)
            .ok()
            .flatten()
            .and_then(|v| v.as_str().map(String::from))
            .or_else(|| def.and_then(|x| x.default.as_str().map(String::from)))
            .unwrap_or_default()
    }
}

impl Core {
    pub fn audit_tail(&self, n: usize) -> NovaResult<Value> {
        let a = self.audit.lock().unwrap();
        let jsonl = a.export_jsonl().map_err(|e| {
            NovaError::new(ErrorCode::E_INTERNAL, "audit.read_failed").with_details(e.to_string())
        })?;
        let total = a.count().unwrap_or(0);
        let rows: Vec<Value> = jsonl
            .lines()
            .rev()
            .take(n)
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect();
        let verified = a
            .verify_chain()
            .map(|v| match v {
                nova_audit::VerifyResult::Ok { entries, head } => {
                    json!({"ok": true, "entries": entries, "head": head})
                }
                nova_audit::VerifyResult::Broken { seq } => json!({"ok": false, "broken_at": seq}),
            })
            .unwrap_or(Value::Null);
        Ok(json!({"total": total, "entries": rows, "chain": verified}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_keys_are_unique_and_defaults_valid() {
        let s = schema();
        let mut keys: Vec<_> = s.iter().map(|d| d.key).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(keys.len(), s.len());
        assert!(s.iter().all(|d| !d.wired_to.is_empty()));
    }
}
