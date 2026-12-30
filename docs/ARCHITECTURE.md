# ARK-PS Architecture

This document describes the archive design as actually implemented in `crates/`
at version `0.4.0-rc.3.1`, and summarises the engine-selection decision that
shaped it. It contains no host-specific paths: every claim below maps to a
constant or function in this repository.

---

## 1. Design goals

ARK-PS is a single-file encrypted archive (`*.arkps`) for local privacy storage.
The requirements that drive the format, in priority order:

1. **Authenticated encryption with position and ownership binding** — any
   tampering with a block, or any relocation of a block, must be detected.
2. **Encrypted index and filenames** — without the passphrase, nothing about
   the content is readable, and plaintext scanning yields no hits.
3. **Random access** — a single file must be extractable from a very large
   archive without decrypting or decompressing the whole archive.
4. **Incremental append** — adding a small file to a 10 GiB archive must write
   roughly the size of that file, not a copy of the archive.
5. **Fragment identity + physical shuffling** — on-disk order must not reveal
   logical order, and block identifiers must not be sequential.
6. **Crash safety** — an interrupted write must leave the archive at its last
   committed state.
7. **Standalone offline recovery** — a damaged archive must be inspectable and
   repairable by a tool that does not depend on the GUI or a source tree.

---

## 2. Workspace layout (8 crates)

| Crate | Type | Responsibility |
| --- | --- | --- |
| `arkps-crypto` | lib | Cryptographic policy layer. Argon2id KDF, XChaCha20-Poly1305 AEAD, HKDF domain separation, DEK wrapping, `Zeroizing` key hygiene, process-wide KDF budget. A thin adapter over reviewed crates — no invented primitives. |
| `arkps-format` | lib | On-disk layout only: magic numbers, header/record/trailer encoding, bounds checks, path rules. Never touches a key or a file handle, so the parser is testable in isolation. |
| `arkps-compression` | lib | Independent per-block zstd compression. No cross-block dictionary and no shared state, so each block decompresses on its own. |
| `arkps-storage` | lib | Local file, locking and atomic-replacement primitives. Implements the single-writer contract and Windows-specific `share_mode` semantics. |
| `arkps-core` | lib | The archive engine: writer (append + commit), reader (index resolution + random-access extract), record framing/AAD, key lifecycle and DEK rotation, compaction, error taxonomy, fault injection. |
| `arkps-cli` | bin | The `arkps` command-line entry point: create / add / extract / list / remove / rename / check / rotate / compact. |
| `arkps-recovery` | bin | Standalone offline recovery: report the newest authenticated commit, optionally truncate uncommitted trailing bytes, verify every live block. Deliberately independent of the main CLI's argument surface. |
| `arkps-bench` | bin | In-process benchmark harness emitting one JSON object per line, used to assemble benchmark tables without parsing prose. |

Plus `gui/`: a **Tauri 2** desktop application (`arkps-desktop`) with a
React 19 + TypeScript + Vite front end. It is intentionally kept **outside** the
core Cargo workspace so that a GUI build cannot alter core feature unification
or the audited lock file.

```
crates/arkps-{crypto,format,compression,storage,core,cli,recovery,bench}
gui/{src,src-tauri,public,installer,packaging,vendor}
fuzz/fuzz_targets
```

---

## 3. The v4 container

Defined in `arkps-format`. Current constants:

```
MAGIC_V4            = "ARKPS4\0\0"        FORMAT_VERSION_V4 = 4
HEADER_V4_LEN       = 1088 B              AUTH_HEADER_V4_LEN = 96 B
REC_HDR_LEN         = 34 B                TAG_LEN = 16 B
TRAILER_LEN         = 48 B                REC_OVERHEAD = 34 + 16 = 50 B
SLOT_COUNT = 4      SLOT_LEN = 112 B      SLOT_TABLE_COUNT = 2   SLOT_TABLE_LEN = 496 B
```

```
+------------------------------------------------------+
| Header  1088 B                                       |
|   [ 0 .. 96 )   core header                          |
|                 format version, suite, KDF params,   |
|                 salt, shuffle_window, archive id ...  |
|                 -> 96 B prefix authenticated by      |
|                    EVERY record's AAD                |
|   [ 96 .. 592 ) key-slot table A  (496 B)            |
|   [592 ..1088)  key-slot table B  (496 B)            |
|                 state/active header (8) +            |
|                 generation (8) + MAC (32) +          |
|                 4 x 112 B wrapped-DEK slots          |
+------------------------------------------------------+
| Record * N   type 1 = DATA                           |
|              type 2 = INDEX_DELTA                    |
|              type 3 = COMMIT                         |
|              type 4 = INDEX_FULL                     |
|   each = [34 B frame header][ciphertext][16 B tag]   |
+------------------------------------------------------+
| CommitTrailer 48 B  plaintext discovery hint + CRC-32 |
|   (a hint for locating the last commit -- never a     |
|    trust root; authenticity always comes from the     |
|    AEAD tag of the commit record itself)              |
+------------------------------------------------------+
```

The two slot tables (A/B) form a ping-pong pair: a key change writes the
non-active table and then flips the active selector plus its generation, so an
interrupted key rotation cannot leave the archive without a valid slot table.

A **commit unit** is `[data ...][index][commit][trailer]`. Appending only ever
adds bytes at EOF, which is what makes incremental growth cheap.

---

## 4. Per-block pipeline: compress, then seal

```
plaintext chunk (1 MiB default)
  -> zstd, independently per block            (arkps-compression)
     -> flags + 8-byte plaintext length prefix INSIDE the AEAD envelope
        -> XChaCha20-Poly1305 seal            (arkps-crypto)
           -> [34 B frame header | ciphertext | 16 B tag]
```

Two properties matter here:

- **Compression before encryption, per block, with no shared dictionary.**
  Because there is no cross-block state, any single block can be opened,
  decrypted and decompressed alone. The length prefix lives inside the
  authenticated envelope, so the decompressor allocates exactly once and a
  lying length is rejected by the tag.
- **Nonce reuse is structurally avoided**: each record carries a fresh
  24-byte `XNonce`, and each commit gets its own DEK.

---

## 5. AAD binding (the anti-tamper core)

`arkps_crypto::build_aad` produces:

```
header_prefix (96 B) || record_type (1) || flags (1)
  || ciphertext_len (8, LE) || context (16) || frame_offset (8, LE)
```

`context` is the **random 16-byte block id** for `DATA` records, and all-zero
for `INDEX` / `COMMIT` records. The binding gives three separate detections:

| Bound field | Attack it defeats |
| --- | --- |
| `header_prefix` | any edit to the header, including KDF-parameter downgrades |
| `context` (block id) | swapping two blocks, or moving a block between files/archives |
| `frame_offset` | relocating a block to a different physical position |

This is the reason `arkps-core/compact.rs` notes that relocation requires fresh
sealing: a compaction that moves bytes physically *must* re-encrypt, because the
offset is authenticated. It is also the property that distinguishes ARK-PS from
"page-level authentication" designs, which authenticate a page but not the
mapping "block <-> file/offset".

---

## 6. Key hierarchy (Argon2id envelope encryption)

```
passphrase --Argon2id(salt, m, t, p)--> KEK
KEK + HKDF-info "ARKPS-v4 key-wrap" --> wrap key
wrap key --XChaCha20-Poly1305(AAD = wrap-magic || format || archive_id
                              || slot || KDF id || params)--> wraps DEK (32 B)
DEK --HKDF-info "ARKPS-v4 data" / "index" / "commit" / "slot-table"--> per-purpose keys
```

- Per-purpose subkeys are separated by ASCII domain strings that are part of the
  wrap AAD / HKDF info, so a key derived for one role cannot be replayed in
  another (`ARKPS-v4 data`, `ARKPS-v4 index`, `ARKPS-v4 commit`,
  `ARKPS-v4 slot-table`, wrap magic `ARKPSKW4`).
- KDF parameters are bounded rather than unbounded:
  `m_cost` in `[8 MiB, 1 GiB]`, `t_cost <= 16`, `p_cost <= 8`, and an absolute
  ceiling of `2 GiB * 32 passes`.
- Because a hostile file could carry maxed-out KDF parameters, `arkps-crypto`
  also enforces a **process-wide KDF budget** of `96 GiB * pass` per rolling
  60-second window and serialises Argon2 executions in-process, so two
  concurrent unlock requests cannot each spend the full budget.
- Key material lives in `Zeroizing`; it is never formatted or logged.

DEK rotation re-wraps and re-seals under a new DEK and produces a new archive
id. Note the honest cost: rotation is a whole-archive rebuild, not an in-place
re-wrap.

---

## 7. Fragment identifiers and physical shuffling

Two mechanisms remove the "order on disk == order in the archive" signal:

1. **128-bit random block identifiers.** For every data block the writer calls
   `arkps_crypto::random_array::<16>()`. The id is not the block's position and
   is not derivable from previous ids. Sequential `block_index` numbering is
   gone; the mapping `random id -> physical offset` lives **inside the encrypted
   index**, so it is unreadable without the passphrase.
2. **Physical reordering within a shuffle window.** `shuffle_window` (default
   `8`, maximum `4096`) controls how many pending blocks are buffered and
   written in randomized order before the writer flushes and `fsync`s the
   window. Larger windows spread a file's blocks further apart at the cost of
   memory; the writer fsyncs once per window rather than once per block.

Consequence: file length, file order and block order are not visible from the
raw byte layout. Residual leakage is limited to total size, growth, record and
commit counts, and the KDF parameters and salt — see
`docs/SECURITY-AND-LIMITATIONS.md`.

---

## 8. Concurrency, atomic commit and crash recovery

**Single writer, two locks** (`arkps-storage`), taken in this order:

1. a **path lock** — a small file under the per-user locks directory keyed by the
   canonical archive path. It survives archive replacement, so compaction cannot
   open a TOCTOU window between "close old file" and "rename new file" for
   cooperating writers.
2. an **archive handle opened with `share_mode(0)`** — on Windows this denies
   every other open of the same file object, including opens through a hard link.

Readers open with `share_mode(READ | WRITE | DELETE)` so they never block a
writer.

**Commit protocol.** Data blocks are appended and fsynced first, then the index
and commit records, then the 48-byte trailer. Commitment is established by the
AEAD-valid commit record, not by the trailer. Recovery after a crash therefore
scans the bounded tail window, finds the newest authenticated commit, and treats
everything after it as uncommitted garbage:

```
arkps-recovery <archive> [--scan-mib N] [--truncate --yes]
```

`--scan-mib` bounds the tail scan; `--truncate` discards the uncommitted trailing
bytes after verification. Measured on a 10 GiB archive with a 64 MiB garbage
tail: ~167 ms and ~66 MiB peak RSS, because the scan reads only 34-byte frame
headers and skips 48-byte trailers. Normal open reads `EOF-48`, the commit
record and the index chain without walking the data area.

Cancellation is cooperative and checked **inside the block loop**, so a large
running task stops at the next block boundary rather than at the end of a file.
No commit means nothing is exposed as content.

---

## 9. Why this format and not a reused engine (four-route summary)

The format is a rewrite, informed by four evaluated routes. Scores were the
weighted outcome of attack tests, random-access benchmarks and space-overhead
measurements.

| Dimension | ZAR 0.20.0 | SQLCipher prototype | zpaqfranz | 7-Zip |
| --- | --- | --- | --- | --- |
| Block AEAD + AAD binding | **5/5** (all attacks rejected) | 1/5 (silent wrong data on block swap) | 3/5 (checksums, not AEAD semantics) | 3/5 |
| Encrypted index / filenames | 5/5 | 4/5 | 5/5 | 5/5 |
| Random access | **5/5** | 3/5 | 1/5 | 4/5 |
| Incremental without rewrite | 1/5 (76x-668x amplification) | 5/5 | 5/5 | 5/5 |
| Random id + physical shuffle | 1/5 (format change needed) | 4/5 | 1/5 | 1/5 |
| Deletion | 2/5 | 4/5 | 0/5 | 4/5 |
| Crash / concurrency | 3/5 | 4/5 (WAL) | 3/5 | 2/5 |
| Licensing / distribution | **5/5** (MIT/Apache, pure Rust) | 3/5 | 4/5 | 2/5 |

**Verdict.** ZAR was the best cryptographic and random-access reference but
failed the incremental and shuffle requirements structurally: its `add` staged a
full copy, its `block_index` was sequential with a plaintext frame header, and
its CLI refused `remove`/`join` on encrypted archives. SQLCipher was eliminated
not on effort but on a hard defect — authenticating database *pages* does not
authenticate the *block-to-offset* binding, so a swapped ciphertext payload
returned silently wrong data. zpaqfranz encrypts the finished archive as a whole,
which is mutually exclusive with random access and incremental commit. 7-Zip
proved append-only commit is cheap and stayed the behavioural baseline.

Therefore ARK-PS keeps the *proven* parts (AEAD semantics, AAD design, Argon2id
wrapping, commit/crash semantics) and rewrites the *layout* (`arkps-format`,
`arkps-core::writer`) to add random ids, shuffling and append-only commits.

---

## 10. Extension and identifier naming

- File extension `.arkps`; magic `ARKPS4\0\0` (v2/v3 magics retained read-only
  for migration, `migrate` writes a new v4 file).
- Format version is tracked independently of the crate version so the on-disk
  contract can evolve without forcing a tool upgrade.
- Suite identifier `SUITE_XCHACHA_ARGON2_ZSTD` records which primitive triple a
  file was written with, so a future suite change is explicit, not implied.

## 11. Fuzzing surface

`fuzz/fuzz_targets/` covers the four untrusted-input parsers plus open:
`header_parse`, `commit_parse`, `index_parse`, `path_parse`, `archive_open`.
Corpus and crash artifacts are intentionally not committed. The same parsers are
additionally exercised as deterministic `cargo test` cases in
`crates/arkps-core/tests/{p2_fuzz_smoke,parser_fuzz_smoke}.rs`, so the fuzzing
logic is regression-checked even without a fuzz harness.
 
