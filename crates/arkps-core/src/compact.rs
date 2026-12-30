//! Compaction: rebuild the live set into a new file, verify it completely, then
//! replace the original under the stable path lock.
//!
//! Because every DATA record binds its physical offset in the AAD, moving a
//! block to a new offset requires re-encryption. Compaction therefore decrypts
//! and re-encrypts every live block with a fresh nonce; this cost is measured
//! and reported (`P1-COMPACTION-DESIGN.md`). The original file is never
//! modified in place and remains intact until the replacement succeeds.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Instant;

use crate::keys::KeySet;
use arkps_format::{self as fmt, CommitBody, Entry, Header, IndexKind, IndexPayload, Segment};


use crate::archive::Archive;
use crate::api::CancellationToken;
use crate::error::{CoreError, ErrorKind, Result};
use crate::record::{append_record, get_file_len, read_block, sync};
use crate::writer::live_index;

#[derive(Debug, Clone, Default)]
pub struct CompactOptions {
    pub compression_level: i32,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct CompactReport {
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub entries: usize,
    pub blocks: usize,
    pub bytes_reencrypted: u64,
    pub duration_ms: u128,
    pub replaced: bool,
    pub dry_run: bool,
}

pub fn compact(path: &Path, password: &[u8], opts: &CompactOptions) -> Result<CompactReport> {
    compact_with_progress(path, password, opts, None)
}

/// Compaction with phase-level progress:
/// `compact:rebuild` (live bytes re-encrypted), `compact:verify` (full block
/// verification of the rebuilt file) and `compact:publish` (atomic replace).
/// Data rebuild reaching 100 % does not mean the archive is usable yet.
pub fn compact_with_progress(
    path: &Path,
    password: &[u8],
    opts: &CompactOptions,
    mut progress: Option<&mut dyn FnMut(&str, u64, u64)>,
) -> Result<CompactReport> {
    let started = Instant::now();
    let _path_lock = arkps_storage::PathLock::acquire(path)?;
    let file = arkps_storage::open_rw_shared(path)?;
    let mut old = Archive::from_file(path, file, None, password, 16, false)?;
    old.require_v3_mutable()?;
    let old_bytes = old.file_len()?;
    let token = old.freshness_token()?;
    let live = live_index(&old.entries);
    let total: u64 = live
        .iter()
        .filter(|(_, e)| e.kind == fmt::KIND_FILE)
        .map(|(_, e)| e.size)
        .sum();
    if let Some(cb) = progress.as_deref_mut() {
        cb("compact:rebuild", 0, total);
    }

    let temp = temp_path(path);
    let rebuild_result = {
        let mut tick = |done: u64| {
            if let Some(cb) = progress.as_deref_mut() {
                cb("compact:rebuild", done, total);
            }
        };
        let header = old.header.clone();
        let keys = old.keys.clone();
        let commit_id = old.newest.body.commit_id + 1;
        rebuild_with(
            &mut old,
            &header,
            &keys,
            commit_id,
            &temp,
            &live,
            opts.compression_level,
            None,
            Some(&mut tick),
        )
    };
    let (new_bytes, blocks, plain_bytes) = match rebuild_result {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
    };
    if let Some(cb) = progress.as_deref_mut() {
        cb("compact:verify", 0, total);
    }

    // ---- full verification before anything touches the original
    let verify_result = (|| -> Result<()> {
        let mut new = Archive::open(&temp, password)?;
        compare_entries(&mut old, &mut new)?;
        let v = new.verify(true)?;
        if v.blocks_checked != blocks {
            return Err(CoreError::structure(format!(
                "rebuilt archive verified {} blocks, expected {blocks}",
                v.blocks_checked
            )));
        }
        if new.newest.body.commit_id != old.newest.body.commit_id + 1 {
            return Err(CoreError::structure("rebuilt commit id mismatch"));
        }
        Ok(())
    })();
    if let Err(e) = verify_result {
        let _ = std::fs::remove_file(&temp);
        return Err(CoreError::structure(format!(
            "rebuilt archive failed verification, original untouched: {e}"
        )));
    }

    if opts.dry_run {
        let _ = std::fs::remove_file(&temp);
        return Ok(CompactReport {
            old_bytes,
            new_bytes,
            entries: live.len(),
            blocks,
            bytes_reencrypted: plain_bytes,
            duration_ms: started.elapsed().as_millis(),
            replaced: false,
            dry_run: true,
        });
    }

    // ---- prove the source did not change while we were rebuilding
    let now_token = old.freshness_token()?;
    if now_token != token {
        let _ = std::fs::remove_file(&temp);
        return Err(CoreError::new(
            crate::error::ErrorKind::Busy,
            "archive changed during compaction; rebuilt file discarded",
        ));
    }
    drop(old); // close our handle so the path can be replaced
    if let Some(cb) = progress.as_deref_mut() {
        cb("compact:publish", total, total);
    }
    if let Err(e) = arkps_storage::replace_file(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(CoreError::io(format!(
            "atomic replace failed, original intact: {e}"
        )));
    }
    arkps_storage::sync_parent_dir(path)?;

    // ---- post-replacement identity check
    let check = Archive::open(path, password)?;
    if check.newest.body.commit_id != token.2 + 1 {
        return Err(CoreError::structure(
            "replacement succeeded but post-check found an unexpected commit id",
        ));
    }
    if check.entries.len() != live.len() {
        return Err(CoreError::structure(
            "replacement succeeded but post-check entry count differs",
        ));
    }
    Ok(CompactReport {
        old_bytes,
        new_bytes,
        entries: live.len(),
        blocks,
        bytes_reencrypted: plain_bytes,
        duration_ms: started.elapsed().as_millis(),
        replaced: true,
        dry_run: false,
    })
}

fn temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".into());
    let r = arkps_crypto::random_array::<8>().unwrap_or([0u8; 8]);
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    path.with_file_name(format!(".{name}.compact-{hex}.tmp"))
}

struct PendingBlock {
    path: String,
    block_idx: usize,
    id: [u8; 16],
    flags: u8,
    payload: Vec<u8>,
}

fn rebuild(
    old: &mut Archive,
    temp: &Path,
    live: &[(String, Entry)],
    level: i32,
) -> Result<(u64, usize, u64)> {
    let header = old.header.clone();
    let keys = old.keys.clone();
    let commit_id = old.newest.body.commit_id + 1;

    rebuild_with(old, &header, &keys, commit_id, temp, live, level, None, None)
}

/// Rebuild `live` into a fresh file using `dest_header` / `dest_keys` for the
/// output and the source archive's keys for reading. Used by compaction and by
/// v2 -> v3 migration. `progress` observes plaintext bytes re-encrypted.
#[allow(clippy::too_many_arguments)]
pub(crate) fn rebuild_with(
    old: &mut Archive,
    dest_header: &Header,
    dest_keys: &KeySet,
    commit_id: u64,
    temp: &Path,
    live: &[(String, Entry)],
    level: i32,
    cancel: Option<&CancellationToken>,
    mut progress: Option<&mut dyn FnMut(u64)>,
) -> Result<(u64, usize, u64)> {
    let mut out = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(temp)
        .map_err(|e| CoreError::io(format!("create {}: {e}", temp.display())))?;
    out.write_all(&dest_header.encode())
        .map_err(|e| CoreError::io(format!("write header: {e}")))?;
    sync(&mut out)?;

    let header = old.header.clone();
    let keys = old.keys.clone();
    let keys_ref: &KeySet = &keys;
    let old_len = get_file_len(&old.file)?;
    let window = header.shuffle_window.max(1) as usize;

    let mut map: BTreeMap<String, Entry> = BTreeMap::new();
    for (p, e) in live {
        let mut placeholder = e.clone();
        placeholder.blocks.clear();
        if e.kind == fmt::KIND_FILE && e.size > 0 && e.blocks.is_empty() {
            return Err(CoreError::structure(format!(
                "entry {p} claims {} B but has no blocks",
                e.size
            )));
        }
        map.insert(p.clone(), placeholder);
    }

    let mut pending: Vec<PendingBlock> = Vec::new();
    let mut blocks = 0usize;
    let mut plain_bytes = 0u64;
    for (p, e) in live {
        if e.kind != fmt::KIND_FILE {
            continue;
        }
        for (bi, b) in e.blocks.iter().enumerate() {
            if cancel.is_some_and(|c| c.is_cancelled()) {
                return Err(CoreError::new(
                    ErrorKind::Cancelled,
                    "DEK rotation cancelled before the next data block",
                ));
            }
            let data = read_block(
                &mut old.file,
                &header,
                keys_ref,
                &b.id,
                b.offset,
                b.frame_len,
                old_len,
            )?;
            plain_bytes += data.len() as u64;
            if let Some(cb) = progress.as_deref_mut() {
                cb(plain_bytes);
            }
            let (flags, payload) = arkps_compression::compress_block(&data, level)
                .map_err(|e2| CoreError::io(format!("compress {p}: {e2}")))?;
            let id = arkps_crypto::random_array::<16>()?;
            pending.push(PendingBlock {
                path: p.clone(),
                block_idx: bi,
                id,
                flags,
                payload,
            });
            if pending.len() >= window {
                flush_rebuild(&mut out, dest_header, dest_keys, &mut pending, &mut map, &mut blocks)?;
            }
        }
    }
    flush_rebuild(&mut out, dest_header, dest_keys, &mut pending, &mut map, &mut blocks)?;
    let data_end = {
        use std::io::{Seek, SeekFrom};
        out.seek(SeekFrom::End(0))
            .map_err(|e| CoreError::io(format!("stat temp: {e}")))?
    };

    let entries: Vec<(String, Entry)> = map
        .iter()
        .filter(|(_, e)| e.is_live())
        .map(|(p, e)| (p.clone(), e.clone()))
        .collect();

    let index_payload = IndexPayload {
        commit_id,
        kind: IndexKind::Full,
        entries: entries.clone(),
    };
    let (idx_off, idx_len, idx_tag) = append_record(
        &mut out,
        dest_header,
        dest_keys,
        fmt::R_INDEX_FULL,
        0,
        &[0u8; 16],
        &index_payload.encode(dest_header.archive_id()),
    )?;
    sync(&mut out)?;

    let body = CommitBody {
        commit_id,
        prev_offset: 0,
        prev_tag: [0u8; 16],
        data_start: dest_header.header_len() as u64,
        data_end,
        index_kind: IndexKind::Full,
        segments: vec![Segment {
            offset: idx_off,
            frame_len: idx_len,
            tag: idx_tag,
        }],
        entry_count: entries.len() as u64,
        flags: 0,
        slot_generation: dest_header.slot_generation,
        slot_table_digest: dest_header.table_digest(0),
    };
    let (cmt_off, cmt_len, cmt_tag) = append_record(
        &mut out,
        dest_header,
        dest_keys,
        fmt::R_COMMIT,
        0,
        &[0u8; 16],
        &body.encode(dest_header.archive_id()),
    )?;
    sync(&mut out)?;
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&cmt_tag[0..8]);
    let trailer = fmt::Trailer::encode(cmt_off, prefix, cmt_off + cmt_len + 48, commit_id);
    out.write_all(&trailer)
        .map_err(|e| CoreError::io(format!("write trailer: {e}")))?;
    sync(&mut out)?;
    let new_bytes = get_file_len(&out)?;
    arkps_storage::sync_all(&mut out)
        .map_err(|e| CoreError::io(format!("final fsync: {e}")))?;
    Ok((new_bytes, blocks, plain_bytes))
}

fn flush_rebuild(
    out: &mut File,
    header: &Header,
    keys: &KeySet,
    pending: &mut Vec<PendingBlock>,
    map: &mut BTreeMap<String, Entry>,
    blocks: &mut usize,
) -> Result<()> {
    if pending.is_empty() {
        return Ok(());
    }
    let mut order: Vec<usize> = (0..pending.len()).collect();
    if order.len() > 1 {
        for i in (1..order.len()).rev() {
            let r = arkps_crypto::random_array::<8>()?;
            let j = (u64::from_le_bytes(r) % (i as u64 + 1)) as usize;
            order.swap(i, j);
        }
    }
    let mut refs: Vec<(String, usize, fmt::BlockRef)> = Vec::with_capacity(pending.len());
    for idx in order {
        let p = &pending[idx];
        let (off, len, _tag) =
            append_record(out, header, keys, fmt::R_DATA, p.flags, &p.id, &p.payload)?;
        refs.push((
            p.path.clone(),
            p.block_idx,
            fmt::BlockRef {
                id: p.id,
                offset: off,
                frame_len: len,
            },
        ));
    }
    for (path, bi, r) in refs {
        if let Some(e) = map.get_mut(&path) {
            if e.blocks.len() <= bi {
                e.blocks.resize(
                    bi + 1,
                    fmt::BlockRef {
                        id: [0u8; 16],
                        offset: 0,
                        frame_len: 0,
                    },
                );
            }
            e.blocks[bi] = r;
            *blocks += 1;
        }
    }
    pending.clear();
    sync(out)
}

fn compare_entries(old: &mut Archive, new: &mut Archive) -> Result<()> {
    let old_len = get_file_len(&old.file)?;
    let new_len = get_file_len(&new.file)?;
    if old.entries.len() != new.entries.len() {
        return Err(CoreError::structure(format!(
            "entry count {} != {}",
            old.entries.len(),
            new.entries.len()
        )));
    }
    let keys: Vec<String> = old.entries.keys().cloned().collect();
    for k in keys {
        let oe = old
            .entries
            .get(&k)
            .cloned()
            .ok_or_else(|| CoreError::structure("entry vanished during comparison"))?;
        let ne = new
            .entries
            .get(&k)
            .cloned()
            .ok_or_else(|| CoreError::structure(format!("rebuilt archive lost entry {k}")))?;
        if oe.kind != ne.kind || oe.size != ne.size || oe.blocks.len() != ne.blocks.len() {
            return Err(CoreError::structure(format!(
                "entry {k} differs after rebuild"
            )));
        }
        if oe.kind != fmt::KIND_FILE {
            continue;
        }
        let mut offset_plain = 0u64;
        for i in 0..oe.blocks.len() {
            let a = read_block(
                &mut old.file,
                &old.header,
                &old.keys,
                &oe.blocks[i].id,
                oe.blocks[i].offset,
                oe.blocks[i].frame_len,
                old_len,
            )?;
            let b = read_block(
                &mut new.file,
                &new.header,
                &new.keys,
                &ne.blocks[i].id,
                ne.blocks[i].offset,
                ne.blocks[i].frame_len,
                new_len,
            )?;
            if a != b {
                return Err(CoreError::structure(format!(
                    "content mismatch in {k} block {i}"
                )));
            }
            offset_plain += a.len() as u64;
            if offset_plain > oe.size {
                return Err(CoreError::structure(format!(
                    "block content exceeds declared size for {k}"
                )));
            }
        }
        if offset_plain != oe.size {
            return Err(CoreError::structure(format!(
                "content size {offset_plain} != declared {} for {k}",
                oe.size
            )));
        }
    }
    Ok(())
}

