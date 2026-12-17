use super::*;
use nova_policy::path_guard::{PathGuard, RootMode};

fn setup() -> (tempfile::TempDir, PathGuard, PathBuf) {
    let td = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(td.path()).unwrap();
    let root = PathBuf::from(
        root.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_string(),
    );
    let mut g = PathGuard::new();
    g.add_root(&root, RootMode::ReadWrite).unwrap();
    (td, g, root)
}
fn w(p: &Path, s: &[u8]) -> String {
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, s).unwrap();
    p.to_string_lossy().to_string()
}

#[test]
fn scan_and_filter() {
    let (_t, g, r) = setup();
    w(&r.join("a.txt"), b"hello");
    w(&r.join("sub/b.TXT"), b"hello world");
    w(&r.join("sub/c.png"), &[1u8; 5000]);
    let all = scan(&g, r.to_str().unwrap(), &Filter::default()).unwrap();
    assert_eq!(all.files.len(), 3);
    let f = Filter {
        exts: vec!["txt".into()],
        ..Default::default()
    };
    assert_eq!(scan(&g, r.to_str().unwrap(), &f).unwrap().files.len(), 2);
    let f = Filter {
        min_size: Some(1000),
        ..Default::default()
    };
    assert_eq!(
        scan(&g, r.to_str().unwrap(), &f).unwrap().files[0].ext,
        "png"
    );
    let f = Filter {
        name_contains: Some("B.t".into()),
        ..Default::default()
    };
    assert_eq!(scan(&g, r.to_str().unwrap(), &f).unwrap().files.len(), 1);
}

#[test]
fn scan_outside_root_rejected() {
    let (_t, g, _r) = setup();
    let other = tempfile::tempdir().unwrap();
    assert!(scan(&g, other.path().to_str().unwrap(), &Filter::default()).is_err());
}

#[test]
fn duplicates_by_content_not_name_and_hardlink_excluded() {
    let (_t, g, r) = setup();
    let big = vec![7u8; 200_000];
    let a = w(&r.join("x/one.bin"), &big);
    let b = w(&r.join("y/two.dat"), &big);
    let mut almost = big.clone();
    *almost.last_mut().unwrap() = 8; // same size and same first 64 KiB, different tail
    w(&r.join("z/three.bin"), &almost);
    w(&r.join("z/unique.bin"), b"unique");
    std::fs::hard_link(&a, r.join("x/hard.bin")).unwrap();
    let files = scan(&g, r.to_str().unwrap(), &Filter::default())
        .unwrap()
        .files;
    let d = find_duplicates(&g, &files).unwrap();
    assert_eq!(d.len(), 1, "{d:?}");
    assert_eq!(
        d[0].files.len(),
        2,
        "hard link must not count as a duplicate: {:?}",
        d[0].files
    );
    // Path equality ignores the `/` vs `\\` difference on Windows.
    assert!(d[0].files.iter().any(|f| Path::new(f) == Path::new(&b)));
    assert_eq!(d[0].wasted, 200_000);
}

#[test]
fn zip_roundtrip_verify_and_savings() {
    let (_t, g, r) = setup();
    let f1 = w(&r.join("d/a.txt"), &vec![b'a'; 100_000]);
    let f2 = w(&r.join("d/b.txt"), b"short");
    let out = r.join("out.zip").to_string_lossy().to_string();
    let rep = zip_create(&g, r.to_str().unwrap(), &[f1, f2], &out).unwrap();
    assert_eq!(rep.entries.len(), 2);
    assert_eq!(rep.entries[0].name, "d/a.txt");
    assert!(
        rep.saved_bytes > 90_000,
        "compressible data must save space: {}",
        rep.saved_bytes
    );
    assert_eq!(rep.zip_bytes, std::fs::metadata(&out).unwrap().len());
    let v = zip_verify(&g, &out, Some(&rep.entries)).unwrap();
    assert!(v.ok, "{v:?}");
    // overwrite refused
    assert_eq!(
        zip_create(
            &g,
            r.to_str().unwrap(),
            &[r.join("d/b.txt").to_string_lossy().to_string()],
            &out
        )
        .unwrap_err()
        .code,
        ErrorCode::E_CONFLICT
    );
    // originals untouched
    assert!(r.join("d/a.txt").exists());
}

#[test]
fn zip_verify_detects_corruption_and_tamper() {
    let (_t, g, r) = setup();
    let f1 = w(
        &r.join("a.txt"),
        &(0..50_000u32)
            .flat_map(|i| i.to_le_bytes())
            .collect::<Vec<_>>(),
    );
    let out = r.join("c.zip").to_string_lossy().to_string();
    let rep = zip_create(&g, r.to_str().unwrap(), &[f1], &out).unwrap();
    let mut bytes = std::fs::read(&out).unwrap();
    let mid = bytes.len() / 3;
    bytes[mid] ^= 0xFF;
    std::fs::write(&out, &bytes).unwrap();
    let v = zip_verify(&g, &out, Some(&rep.entries));
    assert!(
        v.map(|x| !x.ok).unwrap_or(true),
        "corruption must be detected"
    );
}

fn evil_zip(path: &Path, name: &str) {
    let f = std::fs::File::create(path).unwrap();
    let mut z = zip::ZipWriter::new(f);
    z.start_file(name, zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(b"pwned").unwrap();
    z.finish().unwrap();
}

#[test]
fn safe_extract_rejects_slip_and_unsafe_names() {
    let (_t, g, r) = setup();
    for (i, name) in [
        "../evil.txt",
        "a/../../evil.txt",
        "/abs.txt",
        "C:/win.txt",
        "x/CON",
        "ads.txt:stream",
    ]
    .iter()
    .enumerate()
    {
        let z = r.join(format!("e{i}.zip"));
        evil_zip(&z, name);
        let dest = r.join(format!("out{i}"));
        let res = safe_extract(&g, z.to_str().unwrap(), dest.to_str().unwrap());
        assert!(res.is_err(), "{name} must be rejected");
        assert!(!r.join("evil.txt").exists());
        assert!(!dest.join("evil.txt").exists());
    }
}

#[test]
fn safe_extract_ok_and_no_overwrite() {
    let (_t, g, r) = setup();
    let f1 = w(&r.join("src/a.txt"), b"data");
    let z = r.join("ok.zip").to_string_lossy().to_string();
    zip_create(&g, r.join("src").to_str().unwrap(), &[f1], &z).unwrap();
    let dest = r.join("dest");
    assert_eq!(safe_extract(&g, &z, dest.to_str().unwrap()).unwrap(), 1);
    assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"data");
    assert_eq!(
        safe_extract(&g, &z, dest.to_str().unwrap())
            .unwrap_err()
            .code,
        ErrorCode::E_CONFLICT
    );
}

#[test]
fn organize_plan_and_apply() {
    let (_t, g, r) = setup();
    w(&r.join("in/a.txt"), b"1");
    w(&r.join("in/b.png"), b"2");
    w(&r.join("in/sub/a.txt"), b"3"); // same name as in/a.txt
    let files = scan(&g, r.join("in").to_str().unwrap(), &Filter::default())
        .unwrap()
        .files;
    let dest = r.join("sorted");
    let ops = organize_plan(&files, dest.to_str().unwrap(), OrganizeBy::Extension);
    assert_eq!(ops.len(), 3);
    let targets: std::collections::HashSet<_> = ops.iter().map(|o| o.to.to_lowercase()).collect();
    assert_eq!(targets.len(), 3, "clashing names must be uniquified");
    assert_eq!(organize_apply(&g, &ops).unwrap(), 3);
    assert!(!r.join("in/a.txt").exists());
    assert!(dest.join("png/b.png").exists());
    assert_eq!(std::fs::read(dest.join("txt/a (1).txt")).unwrap().len(), 1);
}

#[test]
fn organize_never_overwrites() {
    let (_t, g, r) = setup();
    let a = w(&r.join("a.txt"), b"1");
    let t = w(&r.join("t/a.txt"), b"keep");
    let res = organize_apply(
        &g,
        &[MoveOp {
            from: a,
            to: t.clone(),
        }],
    );
    assert_eq!(res.unwrap_err().code, ErrorCode::E_CONFLICT);
    assert_eq!(std::fs::read(t).unwrap(), b"keep");
}

#[test]
fn recycle_requires_unchanged_file() {
    let (_t, g, r) = setup();
    let a = w(&r.join("victim.txt"), b"original");
    let plan = removal_plan(&g, std::slice::from_ref(&a)).unwrap();
    std::fs::write(&a, b"CHANGED AFTER APPROVAL").unwrap();
    assert_eq!(recycle(&g, &plan).unwrap_err().code, ErrorCode::E_CONFLICT);
    assert!(Path::new(&a).exists(), "changed file must not be removed");
}

#[test]
fn recycle_outside_root_rejected() {
    let (_t, g, _r) = setup();
    let other = tempfile::tempdir().unwrap();
    let p = w(&other.path().join("x.txt"), b"x");
    assert!(removal_plan(&g, &[p]).is_err());
}

#[cfg(windows)]
#[test]
fn recycle_moves_to_recycle_bin_on_windows() {
    let (_t, g, r) = setup();
    let a = w(&r.join("to-bin.txt"), b"bye");
    let plan = removal_plan(&g, std::slice::from_ref(&a)).unwrap();
    assert_eq!(recycle(&g, &plan).unwrap(), 1);
    assert!(!Path::new(&a).exists());
}

#[cfg(not(windows))]
#[test]
fn recycle_unsupported_off_windows() {
    let (_t, g, r) = setup();
    let a = w(&r.join("x.txt"), b"x");
    let plan = removal_plan(&g, std::slice::from_ref(&a)).unwrap();
    assert!(recycle(&g, &plan).is_err());
    assert!(Path::new(&a).exists());
}
