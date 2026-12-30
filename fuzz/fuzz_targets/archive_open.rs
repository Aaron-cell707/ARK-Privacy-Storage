#![no_main]
//! Whole-file open path: header parse, KDF/slot authentication, commit
//! discovery and recovery scanning. Mostly rejects at the header for random
//! input; valid-archive seeds explore the authenticated path.

use arkps_core::Archive;
use libfuzzer_sys::fuzz_target;
use std::io::Write;

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let Ok(mut f) = tempfile::NamedTempFile::new() else {
        return;
    };
    if f.write_all(data).is_err() {
        return;
    }
    let _ = f.flush();
    let _ = Archive::open(f.path(), b"arkps-fuzz-password");
});
