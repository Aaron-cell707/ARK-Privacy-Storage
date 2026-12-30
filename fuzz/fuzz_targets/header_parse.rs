#![no_main]
//! Format header, key-slot table, record header and trailer parser coverage.

use arkps_format::{Header, KeySlot, RecordHeader, SlotTable, Trailer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Header::parse(data);
    if data.len() >= 112 {
        let _ = KeySlot::decode(&data[..112]);
    }
    if data.len() >= 496 {
        let _ = SlotTable::decode(&data[..496]);
    }
    if data.len() >= 34 {
        let _ = RecordHeader::parse(&data[..34]);
    }
    if data.len() >= 48 {
        let _ = Trailer::parse(&data[..48], data.len() as u64);
    }
});
