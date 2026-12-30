//! P1 parser fuzz baseline (deterministic, no external fuzz runner).
//!
//! This is not a substitute for coverage-guided fuzzing (that stays P2/P5). It
//! is the first harness that throws hostile bytes at the real parser and proves
//! the failure mode is a typed error rather than a panic, an OOM or a hang.

use std::fs;
use std::path::PathBuf;

use arkps_core::{create_archive, verify_full_chain_file, Archive, CoreError, CreateOptions};

const PASS: &[u8] = b"fuzz-baseline-password";

fn work_dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("arkps-fuzz-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn build(dir: &PathBuf) -> PathBuf {
    let src = dir.join("seed.bin");
    let mut data = vec![0u8; 300 * 1024];
    let mut s: u64 = 0x1234_5678_9abc_def0;
    for b in data.iter_mut() {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s >> 19) as u8;
    }
    fs::write(&src, &data).unwrap();
    let archive = dir.join("seed.arkps");
    let mut a = create_archive(&archive, PASS, &CreateOptions::default(), &[src]).unwrap();
    // second commit so the parser also walks a commit chain
    let src2 = dir.join("seed2.bin");
    fs::write(&src2, b"second commit payload").unwrap();
    a.add_paths(&[src2], &arkps_core::AddOptions::new(3), None, None)
        .unwrap();
    drop(a);
    archive
}

fn try_open(bytes: &[u8], dir: &PathBuf, tag: &str) {
    let p = dir.join(format!("case-{tag}.arkps"));
    fs::write(&p, bytes).unwrap();
    // Both entry points must return a typed error or a consistent archive.
    match Archive::open(&p, PASS) {
        Ok(mut a) => {
            let _ = a.verify(true);
        }
        Err(e) => {
            let _: CoreError = e;
        }
    }
    if let Ok(f) = arkps_storage::open_reader(&p) {
        let _ = verify_full_chain_file(f, PASS);
    }
    let _ = fs::remove_file(&p);
}

#[test]
fn mutated_archives_never_panic() {
    let dir = work_dir();
    let archive = build(&dir);
    let base = fs::read(&archive).unwrap();

    // 1. every header byte forced to 0xFF / 0x00
    for off in 0..128usize {
        for v in [0x00u8, 0xFFu8] {
            let mut b = base.clone();
            b[off] = v;
            try_open(&b, &dir, &format!("h{off}-{v}"));
        }
    }

    // 2. random single-byte mutations over the whole file
    let mut s: u64 = 0xDEAD_BEEF_CAFE_1234;
    for i in 0..600 {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        let off = (s as usize) % base.len();
        let mut b = base.clone();
        b[off] ^= 1u8 << ((s >> 8) % 8);
        try_open(&b, &dir, &format!("m{i}"));
    }

    // 3. truncations at structural boundaries
    for cut in [0usize, 1, 64, 127, 128, 129, 200, base.len() / 2, base.len() - 1] {
        try_open(&base[..cut.min(base.len())], &dir, &format!("t{cut}"));
    }

    // 4. hostile length fields: 8-byte ct_len set to extremes
    for (pos, val) in [
        (128usize + 2, u64::MAX),
        (128 + 2, 1u64 << 63),
        (128 + 2, 0),
    ] {
        if pos + 10 < base.len() {
            let mut b = base.clone();
            b[pos..pos + 8].copy_from_slice(&val.to_le_bytes());
            try_open(&b, &dir, &format!("len{val}"));
        }
    }

    let _ = fs::remove_dir_all(&dir);
}
