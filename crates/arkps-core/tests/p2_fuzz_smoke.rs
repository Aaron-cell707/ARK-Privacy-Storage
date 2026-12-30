//! P2 deterministic mutation fuzzing of every untrusted parser.
//!
//! This is NOT coverage-guided libFuzzer. `cargo-fuzz`/nightly is not installed
//! in this offline environment, so this harness mutates a fixed corpus with a
//! reproducible PRNG and records real execution counts. Findings are still
//! permanent regression tests; the limitation is stated in P2-FUZZ-REPORT.md.

use std::panic::{catch_unwind, AssertUnwindSafe};

use arkps_compression::decompress_block;
use arkps_format::{
    validate_path, CommitBody, Header, IndexKind, IndexPayload, KeySlot, RecordHeader, Trailer,
};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }
}

fn mutation_seed() -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    // A valid v3 header (one active slot) exercises the header paths.
    let slot = KeySlot {
        state: 1,
        kdf_id: 1,
        kdf: arkps_crypto::KdfParams {
            m_cost_kib: 65536,
            t_cost: 3,
            p_cost: 1,
            salt: [1u8; 16],
        },
        nonce: [2u8; 24],
        wrapped_dek: [3u8; 48],
        flags: 0,
    };
    let mut slots = [KeySlot::empty(); 4];
    slots[0] = slot;
    let hdr = Header::new_v3(1024 * 1024, [7u8; 16], slots, 0, 8, 64).unwrap();
    out.push(hdr.encode().to_vec());
    // Valid index and commit encodings.
    let idx = IndexPayload {
        commit_id: 1,
        kind: IndexKind::Full,
        entries: vec![(
            "dir/file.txt".to_string(),
            arkps_format::Entry {
                kind: arkps_format::KIND_FILE,
                size: 3,
                blocks: vec![arkps_format::BlockRef {
                    id: [1u8; 16],
                    offset: 0,
                    frame_len: 10,
                }],
            },
        )],
    };
    out.push(idx.encode(&[7u8; 16]));
    let body = CommitBody {
        commit_id: 1,
        prev_offset: 0,
        prev_tag: [0u8; 16],
        data_start: 576,
        data_end: 586,
        index_kind: IndexKind::Full,
        segments: vec![arkps_format::Segment {
            offset: 576,
            frame_len: 10,
            tag: [1u8; 16],
        }],
        entry_count: 1,
        flags: 0,
        slot_generation: 1,
        slot_table_digest: [0u8; 32],
    };
    out.push(body.encode(&[7u8; 16]));
    out.push(vec![0u8; 576]);
    out.push(vec![0xffu8; 256]);
    out.push(b"ARKPS3\0\0".to_vec());
    out
}

fn mutate(rng: &mut Rng, seed: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.extend_from_slice(seed);
    let ops = 1 + rng.below(8);
    for _ in 0..ops {
        match rng.below(4) {
            0 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] ^= 1 << rng.below(8);
            }
            1 if !out.is_empty() => {
                let i = rng.below(out.len());
                out[i] = rng.byte();
            }
            2 => {
                let n = rng.below(16);
                for _ in 0..n {
                    out.push(rng.byte());
                }
            }
            _ if !out.is_empty() => {
                let i = rng.below(out.len());
                out.truncate(i);
            }
            _ => {}
        }
    }
    // Sometimes splice interesting 8-byte values into the first 64 bytes.
    if out.len() >= 8 && rng.below(4) == 0 {
        let i = rng.below(out.len().min(64) - 7);
        let v = [0u64, u64::MAX, 1 << 31, 1 << 40, 64 * 1024 * 1024][rng.below(5)];
        out[i..i + 8].copy_from_slice(&v.to_le_bytes());
    }
}

fn run_target(name: &str, iters: usize, mut f: impl FnMut(&[u8])) -> usize {
    let mut rng = Rng(0x9E3779B97F4A7C15 ^ name.len() as u64);
    let seeds = mutation_seed();
    let mut buf = Vec::new();
    let mut panics = 0usize;
    for i in 0..iters {
        let seed = &seeds[i % seeds.len()];
        mutate(&mut rng, seed, &mut buf);
        let data = buf.clone();
        if catch_unwind(AssertUnwindSafe(|| f(&data))).is_err() {
            panics += 1;
            eprintln!("PANIC target={name} iter={i} len={} hex={}", data.len(), hex(&data));
        }
    }
    panics
}

fn hex(b: &[u8]) -> String {
    b.iter().take(96).map(|x| format!("{x:02x}")).collect()
}

#[test]
fn fuzz_parsers_within_budget() {
    let iters: usize = std::env::var("ARKPS_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4000);
    let mut panics = 0usize;

    panics += run_target("header", iters, |b| {
        let _ = Header::parse(b);
    });
    panics += run_target("record_header", iters, |b| {
        let _ = RecordHeader::parse(b);
    });
    panics += run_target("index", iters, |b| {
        let _ = IndexPayload::decode(b, &[7u8; 16], 1, IndexKind::Full);
    });
    panics += run_target("commit", iters, |b| {
        let _ = CommitBody::decode(b, &[7u8; 16]);
    });
    panics += run_target("trailer", iters, |b| {
        let _ = Trailer::parse(b, b.len() as u64);
    });
    panics += run_target("key_slot", iters, |b| {
        let _ = KeySlot::decode(b);
    });
    panics += run_target("path", iters, |b| {
        if let Ok(s) = std::str::from_utf8(b) {
            let _ = validate_path(s);
        }
    });
    panics += run_target("decompress", iters, |b| {
        if b.len() >= 8 {
            let flags = b[0] & 1;
            let _ = decompress_block(flags, &b[1..], 1024 * 1024);
        }
    });

    eprintln!(
        "FUZZ iters_per_target={iters} targets=8 total_execs={} panics={panics}",
        iters * 8
    );
    assert_eq!(panics, 0, "parser panicked under mutation");
}
