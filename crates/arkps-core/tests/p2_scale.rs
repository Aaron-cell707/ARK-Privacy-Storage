//! 10,000-commit file-management scale test. Ignored by default; run with:
//!   ARKPS_SCALE_COMMITS=10000 cargo test --release -p arkps-core --test p2_scale -- --ignored --nocapture
use std::fs;
use std::path::PathBuf;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use arkps_core::{
    ArchiveHandle, ArchiveSession, CancellationToken, ConflictPolicy, CreateOptions, EntrySort,
};

fn tmpdir() -> PathBuf {
    let n = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let d = std::env::temp_dir().join(format!("arkps-p2-scale-{}-{n}", std::process::id()));
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
#[ignore]
fn ten_thousand_commits_remain_usable() {
    let n: usize = std::env::var("ARKPS_SCALE_COMMITS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000);
    let d = tmpdir();
    let a = d.join("scale.arkps");
    let mut s = ArchiveHandle::new(a.clone())
        .create(b"scale-passphrase", &CreateOptions::default(), &[])
        .unwrap();
    let tok = CancellationToken::new();
    let started = Instant::now();
    for i in 0..n {
        let f = d.join(format!("f{i}.txt"));
        fs::write(&f, format!("payload-{i}")).unwrap();
        let r = s
            .add(&[f.clone()], ConflictPolicy::Reject, &tok, None)
            .unwrap();
        assert_eq!(r.commit, Some(i as u64 + 2));
        fs::remove_file(&f).unwrap();
    }
    let add_elapsed = started.elapsed();
    let bytes = fs::metadata(&a).unwrap().len();
    let meta = s.metadata().unwrap();
    assert_eq!(meta.newest_commit, n as u64 + 1);
    drop(s);

    let open_started = Instant::now();
    let mut s2 = ArchiveSession::open(&a, b"scale-passphrase").unwrap();
    let open_elapsed = open_started.elapsed();
    let list = s2.list(None, EntrySort::Path, false).unwrap();
    assert_eq!(list.len(), n);
    let verify = s2.verify(true).unwrap();
    assert!(verify.blocks_checked >= n);
    eprintln!(
        "SCALE commits={n} add_ms={} open_ms={} archive_bytes={bytes} entries={} commits_in_memory={} verify_blocks={}",
        add_elapsed.as_millis(),
        open_elapsed.as_millis(),
        list.len(),
        meta.commits_in_memory,
        verify.blocks_checked
    );
    let _ = fs::remove_dir_all(&d);
}
