//! P2 core API contract: typed errors, cancellation, password change, locking.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use arkps_core::{
    ArchiveHandle, ArchiveSession, CancellationToken, ChangePasswordOptions, CompactOptions,
    ConflictPolicy, CreateOptions, EntrySort, ErrorCode, OperationOutcome, OperationProgress,
};

fn tmpdir(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("arkps-p2-api-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(path: &PathBuf, bytes: usize, seed: u8) {
    let v: Vec<u8> = (0..bytes).map(|i| (i as u8).wrapping_add(seed)).collect();
    fs::write(path, v).unwrap();
}

#[test]
fn api_create_add_list_extract_and_cancel() {
    let d = tmpdir("basic");
    let a = d.join("a.arkps");
    let f1 = d.join("one.bin");
    let f2 = d.join("two.bin");
    let f3 = d.join("three.bin");
    write(&f1, 4096, 1);
    write(&f2, 8192, 2);
    write(&f3, 3000, 3);

    let mut s = ArchiveHandle::new(a.clone())
        .create(b"p2-api-passphrase", &CreateOptions::default(), &[])
        .unwrap();
    assert!(!s.is_locked());

    let r = s
        .add(
            &[f1.clone(), f2.clone()],
            ConflictPolicy::Reject,
            &CancellationToken::new(),
            None,
        )
        .unwrap();
    assert_eq!(r.outcome, OperationOutcome::Completed);
    let commit2 = r.commit.unwrap();

    // Cancellation before the commit must not advance the newest commit.
    let token = CancellationToken::new();
    let mut seen = 0usize;
    let mut cb = |p: &OperationProgress| {
        seen += 1;
        if seen == 1 {
            token.cancel();
        }
        let _ = p;
    };
    let err = s
        .add(
            &[f3.clone()],
            ConflictPolicy::Reject,
            &token,
            Some(&mut cb),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Cancelled);
    assert_eq!(s.history(10).unwrap()[0].commit_id, commit2);

    let list = s.list(None, EntrySort::Path, false).unwrap();
    assert_eq!(list.len(), 2);
    let hits = s.search("two", 10).unwrap();
    assert_eq!(hits.len(), 1);

    let out = d.join("out");
    let rep = s
        .extract(&out, &[], &CancellationToken::new(), None)
        .unwrap();
    assert_eq!(rep.files, 2);
    assert_eq!(fs::read(out.join("one.bin")).unwrap(), fs::read(&f1).unwrap());
    assert_eq!(fs::read(out.join("two.bin")).unwrap(), fs::read(&f2).unwrap());

    // lock / unlock keeps the session usable.
    s.lock();
    assert!(s.is_locked());
    assert!(s.list(None, EntrySort::Path, false).is_err());
    s.unlock().unwrap();
    assert_eq!(s.list(None, EntrySort::Path, false).unwrap().len(), 2);

    // Wrong password is an AUTH error, not a structural one.
    s.lock();
    let bad = ArchiveSession::open(&a, b"wrong-password");
    assert!(bad.is_err());
    assert_eq!(bad.err().unwrap().code, ErrorCode::Auth);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn api_change_password_semantics() {
    let d = tmpdir("pw");
    let a = d.join("a.arkps");
    let f = d.join("f.bin");
    write(&f, 1024, 7);
    let mut s = ArchiveHandle::new(a.clone())
        .create(b"first-password", &CreateOptions::default(), &[f])
        .unwrap();
    let old_commit = s.history(1).unwrap()[0].commit_id;

    let r = s
        .change_password(
            b"second-password",
            &ChangePasswordOptions::default(),
        )
        .unwrap();
    assert!(!r.dek_rotated);
    // A v4 password change appends one authenticated key-state commit but does
    // not rewrite any data block.
    assert_eq!(s.history(1).unwrap()[0].commit_id, old_commit + 1);
    s.lock();
    assert!(ArchiveSession::open(&a, b"first-password").is_err());
    assert!(ArchiveSession::open(&a, b"second-password").is_ok());

    // Same-password change is rejected before any slot is touched.
    let err = s
        .change_password(
            b"second-password",
            &ChangePasswordOptions::default(),
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Usage);
    s.lock();
    assert!(ArchiveSession::open(&a, b"second-password").is_ok());
    s.unlock().unwrap();

    let meta = s.metadata().unwrap();
    assert_eq!(meta.format_version, 4);
    assert_eq!(meta.active_key_slots, 1);
    assert_eq!(meta.key_slot_capacity, 4);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn compaction_keeps_session_writable() {
    let d = tmpdir("compact-session");
    let a = d.join("a.arkps");
    let f = d.join("f.bin");
    write(&f, 2048, 11);
    let mut s = ArchiveHandle::new(a.clone())
        .create(b"compact-passphrase", &CreateOptions::default(), &[f])
        .unwrap();

    let rep = s
        .compact(&CompactOptions {
            compression_level: 3,
            dry_run: false,
        })
        .unwrap();
    assert!(rep.replaced, "real compaction must replace the archive");
    assert!(s.is_writable(), "compaction must leave a writable session");

    // A lock/unlock cycle after compaction must not silently downgrade the
    // session to read-only.
    s.lock();
    s.unlock().unwrap();
    assert!(s.is_writable());

    s.change_password(b"compact-passphrase-2", &ChangePasswordOptions::default())
        .unwrap();

    let extra = d.join("extra.bin");
    write(&extra, 1024, 12);
    let r = s
        .add(
            &[extra],
            ConflictPolicy::Reject,
            &CancellationToken::new(),
            None,
        )
        .unwrap();
    assert_eq!(r.outcome, OperationOutcome::Completed);

    let _ = fs::remove_dir_all(&d);
}

#[test]
fn path_hardening_rejects_traversal_and_sanitizes_windows_names() {
    for bad in ["../evil", "/abs", "a\\b", "a//b", "a/./b", "a/b.", "a/b "] {
        assert!(
            arkps_format::validate_path(bad).is_err(),
            "must reject {bad:?}"
        );
    }
    assert!(arkps_format::validate_path("dir/正常 文件.txt").is_ok());
    assert_eq!(arkps_core::sanitize_windows_component("CON"), "_CON");
    assert_eq!(arkps_core::sanitize_windows_component("con.txt"), "_con.txt");
    assert_eq!(arkps_core::sanitize_windows_component("COM1"), "_COM1");
    assert_eq!(arkps_core::sanitize_windows_component("COM0"), "COM0");
    assert_eq!(arkps_core::sanitize_windows_component("plain.txt"), "plain.txt");
}
