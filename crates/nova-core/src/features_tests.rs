use super::*;
use nova_files::{Filter, OrganizeBy};
use nova_types::ErrorCode;
use serde_json::json;

fn core(dir: &std::path::Path) -> Core {
    Core::open(&dir.join("data")).unwrap()
}
fn tree(dir: &std::path::Path) -> std::path::PathBuf {
    let r = dir.join("docs");
    std::fs::create_dir_all(&r).unwrap();
    std::fs::write(r.join("a.txt"), b"same content here").unwrap();
    std::fs::write(r.join("b.txt"), b"same content here").unwrap();
    std::fs::write(r.join("c.md"), b"different").unwrap();
    // The Windows runner temp path contains an 8.3 alias; the UI folder picker yields long paths.
    let c = std::fs::canonicalize(&r).unwrap();
    let c = c.to_string_lossy();
    std::path::PathBuf::from(c.strip_prefix(r"\\?\").unwrap_or(&c))
}

#[test]
fn high_risk_approval_cannot_be_resolved_from_ui_and_replay_is_refused() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let r = tree(d.path());
    c.fs_root_add(&r, true).unwrap();
    let base = r.to_string_lossy().to_string();
    let files = vec![format!("{base}/a.txt")];
    let out = format!("{base}/out.zip");
    let ap = c.fs_zip_request(&base, &files, &out).unwrap();
    assert!(ap.risk_high);
    // UI path (native_dialog=false) is refused for high risk
    assert_eq!(
        c.approval_resolve(&ap.id, &ap.nonce, true, false)
            .unwrap_err()
            .code,
        ErrorCode::E_PERM_DENIED
    );
    // not approved yet -> cannot run
    assert!(c.fs_zip_run(&ap.id, &base, &files, &out).is_err());
    // native dialog path
    c.approval_resolve(&ap.id, &ap.nonce, true, true).unwrap();
    // plan tampering (different file list / output) is refused
    let evil = vec![format!("{base}/c.md")];
    assert!(c.fs_zip_run(&ap.id, &base, &evil, &out).is_err());
    // the tampered attempt must not have burned... it did not consume (hash mismatch); exact plan works once
    let (rep, ver) = c.fs_zip_run(&ap.id, &base, &files, &out).unwrap();
    assert!(ver.ok);
    assert_eq!(rep.entries.len(), 1);
    // replay refused
    assert!(c
        .fs_zip_run(&ap.id, &base, &files, &format!("{base}/out2.zip"))
        .is_err());
    assert!(matches!(
        c.audit_verify().unwrap(),
        nova_audit::VerifyResult::Ok { .. }
    ));
}

#[test]
fn wrong_nonce_and_denied_approvals_fail() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    c.settings_set("internet.enabled", json!(true)).unwrap();
    let ap = c.research_request("rust language").unwrap();
    assert!(!ap.risk_high);
    assert!(c
        .approval_resolve(&ap.id, "bad-nonce", true, false)
        .is_err());
    c.approval_resolve(&ap.id, &ap.nonce, false, false).unwrap(); // denied
    assert!(c.research_run(&ap.id, "rust language").is_err());
    // never-approved id
    assert!(c.research_run("ap-999-x", "q").is_err());
}

#[test]
fn research_approval_is_bound_to_the_query() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    c.settings_set("internet.enabled", json!(true)).unwrap();
    let ap = c.research_request("weather in cairo").unwrap();
    c.approval_resolve(&ap.id, &ap.nonce, true, false).unwrap();
    // different query than approved -> refused before any network access
    let e = c
        .research_run(&ap.id, "something else entirely")
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::E_APPROVAL_REQUIRED);
}

#[test]
fn files_scan_duplicates_report_and_roots_enforced() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let r = tree(d.path());
    let root = r.to_string_lossy().to_string();
    // no root granted yet -> refused
    assert!(c.fs_scan(&root, &Filter::default()).is_err());
    c.fs_root_add(&r, false).unwrap();
    assert_eq!(c.fs_scan(&root, &Filter::default()).unwrap().files.len(), 3);
    let dups = c.fs_duplicates(&root).unwrap();
    assert_eq!(dups.len(), 1);
    let rep = c.fs_space_report(&root).unwrap();
    assert_eq!(rep.file_count, 3);
    assert_eq!(rep.duplicate_wasted_bytes, 17);
    // read-only root: write operations rejected at plan time
    let files = vec![format!("{root}/a.txt")];
    assert!(c
        .fs_zip_request(&root, &files, &format!("{root}/x.zip"))
        .is_err());
    // outside root
    assert!(c
        .fs_scan(d.path().to_str().unwrap(), &Filter::default())
        .is_err());
}

#[test]
fn organize_moves_only_after_native_approval() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let r = tree(d.path());
    c.fs_root_add(&r, true).unwrap();
    let root = r.to_string_lossy().to_string();
    let dest = format!("{root}/sorted");
    let ops = c
        .fs_organize_plan(&root, &dest, OrganizeBy::Extension)
        .unwrap();
    assert_eq!(ops.len(), 3);
    let ap = c.fs_organize_request(&ops).unwrap();
    assert!(c.fs_organize_apply(&ap.id, &ops).is_err());
    c.approval_resolve(&ap.id, &ap.nonce, true, true).unwrap();
    assert_eq!(c.fs_organize_apply(&ap.id, &ops).unwrap(), 3);
    assert!(!r.join("a.txt").exists());
    assert!(r.join("sorted").exists());
}

#[test]
fn memory_crud_search_and_injection_toggle() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let id = c
        .memory_add("note", "My favourite programming language is Rust", "lang")
        .unwrap();
    c.memory_add("note", "أحب القهوة العربية", "").unwrap();
    assert_eq!(c.memory_list(Some("rust")).unwrap().len(), 1);
    assert_eq!(c.memory_list(Some("القهوة")).unwrap().len(), 1);
    let ctx = c.memory_context("tell me about programming").unwrap();
    assert!(ctx.contains("Rust"));
    c.db.lock()
        .unwrap()
        .setting_set("memory_enabled", &json!(false))
        .unwrap();
    assert!(c.memory_context("programming").is_none());
    c.memory_delete(id).unwrap();
    assert_eq!(c.memory_list(None).unwrap().len(), 1);
}

#[test]
fn reminders_fire_once_and_recurring_advance() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    c.reminder_add("once", "", 1000, "none").unwrap();
    c.reminder_add("daily", "", 1000, "daily").unwrap();
    assert!(c.reminders_fire_due(999).unwrap().is_empty());
    let f = c.reminders_fire_due(1000).unwrap();
    assert_eq!(f.len(), 2);
    assert!(
        c.reminders_fire_due(1001).unwrap().is_empty(),
        "must not fire twice"
    );
    let list = c.reminder_list().unwrap();
    let daily = list.iter().find(|r| r.title == "daily").unwrap();
    assert_eq!(daily.due, 1000 + 86400);
    assert!(c.reminders_fire_due(1000 + 86400).unwrap().len() == 1);
}

#[test]
fn table_export_csv_and_xlsx_without_overwrite() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let id = c
        .table_save(
            "T",
            &["a".into(), "b".into()],
            &[vec!["=1+1".into(), "x".into()]],
        )
        .unwrap();
    let out = d.path().join("t.csv");
    c.table_export(id, "csv", &out).unwrap();
    let s = std::fs::read_to_string(&out).unwrap();
    assert!(s.contains("'=1+1"), "{s}");
    assert!(
        c.table_export(id, "csv", &out).is_err(),
        "must not overwrite"
    );
    c.table_export(id, "xlsx", &d.path().join("t.xlsx"))
        .unwrap();
    assert!(c.table_export(id, "pdf", &d.path().join("t.pdf")).is_err());
}

#[cfg(unix)]
#[test]
fn app_launch_requires_native_approval_and_pinned_hash() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    let exe = d.path().join("tool");
    std::fs::copy("/bin/true", &exe).unwrap();
    std::fs::set_permissions(&exe, std::fs::Permissions::from_mode(0o755)).unwrap();
    let app = c.app_register("Tool", &exe).unwrap();
    let ap = c.app_launch_request(app.id).unwrap();
    assert!(ap.risk_high);
    assert!(c.approval_resolve(&ap.id, &ap.nonce, true, false).is_err());
    assert!(c.app_launch(&ap.id, app.id).is_err());
    c.approval_resolve(&ap.id, &ap.nonce, true, true).unwrap();
    let pid = c.app_launch(&ap.id, app.id).unwrap();
    assert!(pid > 0);
    // tampered binary: a new approval for the same app must fail at launch (hash pinned)
    std::fs::remove_file(&exe).unwrap(); // the launched copy may still be running (ETXTBSY)
    std::fs::write(&exe, b"#!/bin/sh\nexit 0\n").unwrap();
    let ap2 = c.app_launch_request(app.id).unwrap();
    c.approval_resolve(&ap2.id, &ap2.nonce, true, true).unwrap();
    assert!(c.app_launch(&ap2.id, app.id).is_err());
}

#[test]
fn secret_detector_blocks_secrets_but_allows_normal_notes() {
    let d = tempfile::tempdir().unwrap();
    let c = core(d.path());
    for bad in [
        "my password: Hunter2!x",
        "password = s3cretPass",
        "card 4111 1111 1111 1111 expires 12/30",
        "4111-1111-1111-1111",
        "token ghp_abcdefghijklmnopqrstuvwxyz0123456789",
        "key sk-proj-abcdefghijklmnopqrstuv",
        "AKIAIOSFODNN7EXAMPLE",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "-----BEGIN RSA PRIVATE KEY----- MIIE... -----END RSA PRIVATE KEY-----",
        "كلمة المرور: abc12345",
        "d41d8cd98f00b204e9800998ecf8427e0123",
    ] {
        assert!(c.memory_add("note", bad, "").is_err(), "should block: {bad}");
    }
    for good in [
        "I prefer short answers",
        "My phone case is blue, order 12345",
        "I need a password manager recommendation",
        "تاريخ الميلاد ١٠ مايو",
        "Meeting at 4111 Main Street",
    ] {
        assert!(
            c.memory_add("note", good, "").is_ok(),
            "should allow: {good}"
        );
    }
    assert!(c.memory_wipe("delete please").is_err());
    assert_eq!(c.memory_wipe("DELETE").unwrap(), 5);
    assert!(c.memory_list(None).unwrap().is_empty());
}
