#![no_main]
//! Authenticated INDEX payload parser (post-AEAD plaintext path).

use arkps_format::{IndexKind, IndexPayload};
use libfuzzer_sys::fuzz_target;

const ARCHIVE_ID: [u8; 16] = *b"arkps-fuzz-aid16";

fuzz_target!(|data: &[u8]| {
    let _ = IndexPayload::decode(data, &ARCHIVE_ID, 0, IndexKind::Delta);
    let _ = IndexPayload::decode(data, &ARCHIVE_ID, 0, IndexKind::Full);
});
