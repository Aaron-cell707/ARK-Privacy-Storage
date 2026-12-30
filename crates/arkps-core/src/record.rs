//! Record I/O: framing, AAD construction, sealing/opening, block reads.
//!
//! Everything here treats the file as hostile until an AEAD tag verifies.
//! Lengths read from disk are only used to bound reads; they are never trusted
//! as allocation sizes before the structural checks pass.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};

use arkps_crypto;
use arkps_format::{
    self as fmt, Header, RecordHeader, MAX_INDEX_PLAINTEXT, REC_HDR_LEN, REC_OVERHEAD, TAG_LEN,
};

use crate::error::{CoreError, ErrorKind, Result};
use crate::keys::KeySet;

pub(crate) struct RecordView {
    pub record_type: u8,
    pub flags: u8,
    pub plain: Vec<u8>,
    pub tag: [u8; 16],
    pub frame_len: u64,
    pub offset: u64,
}

pub(crate) fn get_file_len(file: &File) -> Result<u64> {
    file.metadata()
        .map(|m| m.len())
        .map_err(|e| CoreError::io(format!("stat archive: {e}")))
}

/// Read and authenticate one record frame. `ctx` is the block id for DATA and
/// zero for index/commit records.
pub(crate) fn read_record(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    pos: u64,
    file_len: u64,
    ctx: &[u8; 16],
) -> Result<RecordView> {
    if pos < header.header_len() as u64 || pos + REC_OVERHEAD as u64 > file_len {
        return Err(CoreError::structure(format!(
            "record offset {pos} out of range (file {file_len} B)"
        )));
    }
    file.seek(SeekFrom::Start(pos))
        .map_err(|e| CoreError::io(format!("seek record: {e}")))?;
    let mut hdr = [0u8; REC_HDR_LEN];
    file.read_exact(&mut hdr)
        .map_err(|e| CoreError::io(format!("read record header: {e}")))?;
    let rh = RecordHeader::parse(&hdr)?;

    // Structural checks first: never allocate from an unverified length.
    if rh.ct_len > file_len {
        return Err(CoreError::structure(format!(
            "record length {} exceeds file size {file_len}",
            rh.ct_len
        )));
    }
    let frame_len = rh
        .frame_len()
        .ok_or_else(|| CoreError::structure("record frame length overflow"))?;
    if pos + frame_len > file_len {
        return Err(CoreError::structure(format!(
            "record at {pos} truncated (needs {frame_len} B)"
        )));
    }
    if rh.ct_len as usize > MAX_INDEX_PLAINTEXT + TAG_LEN {
        return Err(CoreError::structure(format!(
            "record length {} exceeds parser cap",
            rh.ct_len
        )));
    }

    let mut sealed = vec![0u8; rh.ct_len as usize + TAG_LEN];
    file.read_exact(&mut sealed)
        .map_err(|e| CoreError::io(format!("read record body: {e}")))?;

    let aad = arkps_crypto::build_aad(
        header.auth_prefix(),
        rh.record_type,
        rh.flags,
        rh.ct_len,
        ctx,
        pos,
    );
    let plain = arkps_crypto::open(
        keys.for_record_type(rh.record_type),
        &rh.nonce,
        &aad,
        &sealed,
    )
    .map_err(|_| {
        let mut e = CoreError::auth(format!(
            "record authentication failed at offset {pos}"
        ));
        e.ambiguous_password = true;
        e
    })?;

    let tag: [u8; 16] = sealed[sealed.len() - TAG_LEN..]
        .try_into()
        .expect("tag length checked");
    Ok(RecordView {
        record_type: rh.record_type,
        flags: rh.flags,
        plain,
        tag,
        frame_len,
        offset: pos,
    })
}

/// Append a sealed record at EOF and return `(offset, frame_len, tag)`.
/// The caller decides when to `fsync`; ordering is enforced in the writer.
pub(crate) fn append_record(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    record_type: u8,
    flags: u8,
    ctx: &[u8; 16],
    plaintext: &[u8],
) -> Result<(u64, u64, [u8; 16])> {
    let pos = file
        .seek(SeekFrom::End(0))
        .map_err(|e| CoreError::io(format!("seek end: {e}")))?;
    let nonce = arkps_crypto::random_array::<24>()?;
    let aad = arkps_crypto::build_aad(
        header.auth_prefix(),
        record_type,
        flags,
        plaintext.len() as u64,
        ctx,
        pos,
    );
    let sealed = arkps_crypto::seal(
        keys.for_record_type(record_type),
        &nonce,
        &aad,
        plaintext,
    )?;
    debug_assert_eq!(sealed.len(), plaintext.len() + TAG_LEN);
    let ct_len = (sealed.len() - TAG_LEN) as u64;

    let rh = RecordHeader {
        record_type,
        flags,
        ct_len,
        nonce,
    };
    let total = REC_OVERHEAD as u64 + ct_len;
    match crate::fault::plan_write(total) {
        crate::fault::WritePlan::Full => {
            file.write_all(&rh.encode())
                .map_err(|e| CoreError::io(format!("write record header: {e}")))?;
            file.write_all(&sealed)
                .map_err(|e| CoreError::io(format!("write record body: {e}")))?;
            crate::fault::account_write(total);
        }
        crate::fault::WritePlan::DiskFull => return Err(crate::fault::disk_full_error()),
        crate::fault::WritePlan::Short(allowed) => {
            // Write a genuine prefix, then fail. The uncommitted tail must be
            // recoverable/truncated by the next writer.
            let head = rh.encode();
            let head_n = allowed.min(head.len());
            if head_n > 0 {
                file.write_all(&head[..head_n])
                    .map_err(|e| CoreError::io(format!("write short header: {e}")))?;
            }
            let body_n = allowed.saturating_sub(head_n).min(sealed.len());
            if body_n > 0 {
                file.write_all(&sealed[..body_n])
                    .map_err(|e| CoreError::io(format!("write short body: {e}")))?;
            }
            crate::fault::account_write(allowed as u64);
            return Err(crate::fault::short_write_error());
        }
    }

    let tag: [u8; 16] = sealed[sealed.len() - TAG_LEN..]
        .try_into()
        .expect("tag length checked");
    Ok((pos, REC_OVERHEAD as u64 + ct_len, tag))
}

/// Read and authenticate a DATA block, then decompress it.
/// The frame length recorded in the authenticated index must match on disk.
pub(crate) fn read_block(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    block_id: &[u8; 16],
    offset: u64,
    expected_frame_len: u64,
    file_len: u64,
) -> Result<Vec<u8>> {
    let rec = read_record(file, header, keys, offset, file_len, block_id)?;
    if rec.record_type != fmt::R_DATA {
        return Err(CoreError::structure(format!(
            "expected DATA record at {offset}, found type {}",
            rec.record_type
        )));
    }
    if rec.frame_len != expected_frame_len {
        return Err(CoreError::structure(format!(
            "block at {offset} frame length {} != index {expected_frame_len}",
            rec.frame_len
        )));
    }
    let data = arkps_compression::decompress_block(
        rec.flags,
        &rec.plain,
        header.block_size as usize,
    )
    .map_err(|e| {
        CoreError::new(
            ErrorKind::Struct,
            format!("block payload at {offset} rejected: {e}"),
        )
    })?;
    if data.len() > header.block_size as usize {
        return Err(CoreError::structure(format!(
            "block at {offset} decompresses to {} B > block_size",
            data.len()
        )));
    }
    Ok(data)
}

pub(crate) fn sync(file: &mut File) -> Result<()> {
    crate::fault::before_fsync()?;
    arkps_storage::sync_all(file).map_err(|e| CoreError::io(format!("fsync: {e}")))
}

/// Overwrite bytes at an absolute offset. Only used for the fixed header area;
/// callers fsync between the steps of a two-phase key-slot update.
pub(crate) fn write_all_at(file: &mut File, offset: u64, data: &[u8]) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};
    file.seek(SeekFrom::Start(offset))
        .map_err(|e| CoreError::io(format!("seek header offset {offset}: {e}")))?;
    file.write_all(data)
        .map_err(|e| CoreError::io(format!("write header offset {offset}: {e}")))
}
