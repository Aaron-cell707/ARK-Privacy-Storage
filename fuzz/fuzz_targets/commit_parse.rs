#![no_main]
//! Authenticated COMMIT payload parser (post-AEAD plaintext path).

use arkps_format::CommitBody;
use libfuzzer_sys::fuzz_target;

const ARCHIVE_ID: [u8; 16] = *b"arkps-fuzz-aid16";

fuzz_target!(|data: &[u8]| {
    let _ = CommitBody::decode(data, &ARCHIVE_ID);
});
