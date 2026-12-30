#![no_main]
//! Windows path-sanitisation and extraction destination logic.

use arkps_core::{relative_dest, sanitize_windows_component};
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = sanitize_windows_component(s);
        let _ = relative_dest(Path::new("C:\\arkps-fuzz-root"), s);
    }
});
