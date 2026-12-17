use super::*;
use calamine::{open_workbook, Data, Reader, Xlsx};
use nova_policy::path_guard::RootMode;

fn guard() -> (tempfile::TempDir, PathGuard, std::path::PathBuf) {
    let td = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(td.path()).unwrap();
    let root = std::path::PathBuf::from(
        root.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    let mut g = PathGuard::new();
    g.add_root(&root, RootMode::ReadWrite).unwrap();
    (td, g, root)
}
fn table() -> (Vec<String>, Vec<Vec<String>>) {
    (
        vec!["الاسم".into(), "Qty".into(), "Note".into()],
        vec![
            vec!["أحمد".into(), "3".into(), "plain".into()],
            vec![
                "x".into(),
                "4".into(),
                "=HYPERLINK(\"http://evil\",\"x\")".into(),
            ],
            vec!["comma, \"quote\"".into(), "5".into(), "line1\nline2".into()],
        ],
    )
}

#[test]
fn csv_has_bom_arabic_escaping_and_formula_guard() {
    let (_t, g, r) = guard();
    let (c, rows) = table();
    let p = r.join("t.csv");
    export_csv(&g, p.to_str().unwrap(), &c, &rows).unwrap();
    let b = std::fs::read(&p).unwrap();
    assert_eq!(&b[..3], b"\xEF\xBB\xBF");
    let s = String::from_utf8(b[3..].to_vec()).unwrap();
    assert!(s.starts_with("الاسم,Qty,Note\r\n"));
    assert!(s.contains("أحمد,3,plain"));
    assert!(
        s.contains("'=HYPERLINK"),
        "formula must be neutralised: {s}"
    );
    assert!(s.contains("\"comma, \"\"quote\"\"\""));
    assert!(s.contains("\"line1\nline2\""));
}

#[test]
fn xlsx_roundtrip_read_back_matches_and_formula_is_text() {
    let (_t, g, r) = guard();
    let (c, rows) = table();
    let p = r.join("t.xlsx");
    assert!(export_xlsx(&g, p.to_str().unwrap(), "Report", &c, &rows).unwrap() > 1000);
    let mut wb: Xlsx<_> = open_workbook(&p).unwrap();
    let range = wb.worksheet_range("Report").unwrap();
    assert_eq!(range.height(), 4);
    assert_eq!(range.get((0, 0)), Some(&Data::String("الاسم".into())));
    assert_eq!(range.get((1, 0)), Some(&Data::String("أحمد".into())));
    assert_eq!(
        range.get((2, 2)),
        Some(&Data::String("=HYPERLINK(\"http://evil\",\"x\")".into())),
        "stored as text, not a formula"
    );
    assert_eq!(
        range.get((3, 2)),
        Some(&Data::String("line1\nline2".into()))
    );
}

#[test]
fn never_overwrites_and_respects_roots_and_shape() {
    let (_t, g, r) = guard();
    let (c, rows) = table();
    let p = r.join("o.csv");
    export_csv(&g, p.to_str().unwrap(), &c, &rows).unwrap();
    assert_eq!(
        export_csv(&g, p.to_str().unwrap(), &c, &rows)
            .unwrap_err()
            .code,
        ErrorCode::E_CONFLICT
    );
    let other = tempfile::tempdir().unwrap();
    assert!(export_csv(&g, other.path().join("x.csv").to_str().unwrap(), &c, &rows).is_err());
    assert!(export_csv(
        &g,
        r.join("bad.csv").to_str().unwrap(),
        &c,
        &[vec!["short".into()]]
    )
    .is_err());
    assert!(export_xlsx(
        &g,
        r.join("n.xlsx").to_str().unwrap(),
        "[bad]:name",
        &c,
        &rows
    )
    .is_ok());
}
