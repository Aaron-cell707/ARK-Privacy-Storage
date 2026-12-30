//! MAINT-001 P6-01: the archive being created must never become its own input.
//!
//! Behaviour under test (core level, no CLI/GUI):
//! * output inside the input directory -> excluded, archive still valid;
//! * output equal to an input -> refused before any file is written;
//! * cancel during creation -> `Cancelled`, no residue on disk;
//! * failure during creation -> residue removed only when provably commit-free;
//! * an unrelated `.arkps` file in the input tree is *not* excluded.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkps_core::{create_archive, AddOptions, Archive, ConflictPolicy, CreateOptions, ErrorKind};

fn tmpdir(tag: &str) -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("arkps-m1-{tag}-{}-{n}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

fn write(path: &Path, bytes: usize, seed: u8) {
    let v: Vec<u8> = (0..bytes).map(|i| (i as u8).wrapping_add(seed)).collect();
    fs::write(path, v).unwrap();
}

const PW: &[u8] = b"maint-001-passphrase";

#[test]
fn output_inside_input_dir_is_excluded_not_archived() {
    let d = tmpdir("inside");
    let input = d.join("input");
    fs::create_dir_all(input.join("nested")).unwrap();
    write(&input.join("a.bin"), 5000, 1);
    write(&input.join("nested/b.bin"), 3000, 2);
    let out = input.join("out.arkps");

    let archive = create_archive(
        &out,
        PW,
        &CreateOptions::default(),
        std::slice::from_ref(&input),
    )
    .unwrap();

    assert_eq!(archive.self_excluded.len(), 1, "the archive itself must be reported as excluded");
    assert!(archive.self_excluded[0].ends_with("out.arkps"));
    let names: Vec<&str> = archive.entries.keys().map(|s| s.as_str()).collect();
    assert!(names.contains(&"input/a.bin"));
    assert!(names.contains(&"input/nested/b.bin"));
    assert!(
        !names.iter().any(|p| p.ends_with("out.arkps")),
        "archive must not contain itself: {names:?}"
    );
    drop(archive);

    // Reopening proves the commit is valid and the file is not corrupt.
    let mut reopened = Archive::open(&out, PW).unwrap();
    let report = reopened.verify(true).unwrap();
    assert!(report.blocks_checked >= 2);
}

#[test]
fn output_equal_to_input_is_refused_before_writing() {
    let d = tmpdir("same");
    let f = d.join("data.bin");
    write(&f, 1024, 3);
    let target = d.join("same.arkps");
    // The input *is* the target path.
    let err = create_archive(&target, PW, &CreateOptions::default(), &[target.clone()])
        .err().expect("creating an archive from itself must be refused");
    assert_eq!(err.kind, ErrorKind::Usage, "{} ", err.message);
    assert_eq!(err.archive_created, Some(false));
    assert!(!target.exists(), "a refusal must not leave a file behind");
}

#[test]
fn cancel_before_start_creates_nothing() {
    let d = tmpdir("cancel0");
    let input = d.join("input");
    fs::create_dir_all(&input).unwrap();
    write(&input.join("a.bin"), 4096, 4);
    let out = d.join("out.arkps");

    let token = Arc::new(AtomicBool::new(true));
    let mut opts = CreateOptions::default();
    opts.cancel = Some(token);
    let err = create_archive(&out, PW, &opts, &[input]).err().expect("cancel must abort");
    assert_eq!(err.kind, ErrorKind::Cancelled);
    assert!(!out.exists(), "cancelled creation must not leave a file");
}

#[test]
fn cancel_mid_create_leaves_no_residue() {
    let d = tmpdir("cancel1");
    let input = d.join("input");
    fs::create_dir_all(&input).unwrap();
    // Big enough that the run does not finish between files.
    for i in 0..6 {
        write(&input.join(format!("f{i}.bin")), 4 * 1024 * 1024, i as u8);
    }
    let out = d.join("out.arkps");

    let token = Arc::new(AtomicBool::new(false));
    let mut opts = CreateOptions::default();
    opts.cancel = Some(token.clone());
    let t = token.clone();
    let killer = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(80));
        t.store(true, Ordering::Relaxed);
    });
    let err = create_archive(&out, PW, &opts, &[input]).err().expect("cancel must abort");
    killer.join().unwrap();
    assert_eq!(err.kind, ErrorKind::Cancelled, "{}", err.message);
    assert_eq!(err.archive_created, Some(false));
    assert!(
        !out.exists(),
        "cancelled creation must clean up its own empty/partial file"
    );
}

#[test]
fn unrelated_arkps_file_is_not_excluded() {
    let d = tmpdir("other");
    let input = d.join("input");
    fs::create_dir_all(&input).unwrap();
    write(&input.join("a.bin"), 2048, 5);
    // A different archive that happens to live in the input tree.
    let other = input.join("other.arkps");
    write(&other, 4096, 6);

    let out = d.join("out.arkps");
    let archive = create_archive(&out, PW, &CreateOptions::default(), &[input]).unwrap();
    let names: Vec<&str> = archive.entries.keys().map(|s| s.as_str()).collect();
    assert!(
        names.contains(&"input/other.arkps"),
        "an unrelated .arkps must stay in the archive: {names:?}"
    );
}

#[test]
fn add_paths_excludes_the_open_archive() {
    let d = tmpdir("addself");
    let dir = d.join("work");
    fs::create_dir_all(&dir).unwrap();
    write(&dir.join("keep.bin"), 3000, 7);
    let out = dir.join("live.arkps");

    let mut archive =
        create_archive(&out, PW, &CreateOptions::default(), &[dir.join("keep.bin")]).unwrap();
    let r = archive
        .add_paths(&[dir.clone()], &AddOptions::new(3), None, None)
        .unwrap();
    assert_eq!(r.excluded.len(), 1);
    assert!(r.excluded[0].ends_with("live.arkps"));
    let names: Vec<&str> = archive.entries.keys().map(|s| s.as_str()).collect();
    assert!(!names.iter().any(|p| p.ends_with("live.arkps")));
}

#[test]
fn conflict_policy_still_rejects_duplicates() {
    let d = tmpdir("dup");
    let f = d.join("one.bin");
    write(&f, 100, 8);
    let out = d.join("a.arkps");
    let mut archive = create_archive(&out, PW, &CreateOptions::default(), &[f.clone()]).unwrap();
    let mut opts = AddOptions::new(3);
    opts.conflict = ConflictPolicy::Reject;
    let err = archive
        .add_paths(&[f], &opts, None, None)
        .err().expect("duplicate entry must be rejected");
    assert_eq!(err.kind, ErrorKind::Conflict);
}