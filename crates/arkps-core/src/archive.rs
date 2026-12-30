//! Archive open path: header, commit discovery, authenticated chain, index merge.
//!
//! Normal open is bounded by the index checkpoint interval, not by the number
//! of commits ever written: the newest commit is followed back to the nearest
//! `INDEX_FULL` checkpoint (at most `checkpoint_interval` links), then only that
//! snapshot plus the newer delta segments are decrypted. A full historical walk
//! is still available for audit (`verify --chain`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use arkps_crypto;
use arkps_format::{
    self as fmt, CommitBody, Entry, Header, IndexKind, IndexPayload, Trailer, HEADER_V2_LEN,
    HEADER_V3_LEN, MAX_INDEX_ENTRIES, REC_OVERHEAD, TRAILER_LEN,
};
use arkps_storage::PathLock;
use zeroize::Zeroizing;

use crate::error::{CoreError, ErrorKind, Result};
use crate::keys::{unlock, KeySet};
use crate::record::{get_file_len, read_record, write_all_at};

#[derive(Debug, Clone)]
pub struct CommitMeta {
    pub body: CommitBody,
    pub offset: u64,
    pub frame_len: u64,
    pub tag: [u8; 16],
    /// Byte position just past the commit's 48 B trailer (or past the commit
    /// frame itself when the newest trailer was never written).
    pub trailer_end: u64,
}

#[derive(Debug, Clone)]
pub struct RecoveryInfo {
    pub commit_id: u64,
    pub uncommitted_tail_bytes: u64,
    pub via: String,
    pub note: String,
}

#[derive(Debug, Clone, Default)]
pub struct OpenStats {
    pub commits_walked: usize,
    pub index_segments: usize,
    pub index_bytes_read: u64,
    pub checkpoint_used: bool,
    pub archive_bytes: u64,
    pub entries: usize,
}

pub struct Archive {
    pub path: PathBuf,
    pub header: Header,
    pub(crate) keys: KeySet,
    /// v3 DEK, kept only so `change-password` / `rotate-key` can re-wrap or
    /// re-encrypt. v2 has none.
    pub(crate) dek: Option<Zeroizing<[u8; arkps_crypto::DEK_LEN]>>,
    pub(crate) slot_index: Option<usize>,
    /// v4: selected key table (A/B).
    pub(crate) table_index: usize,
    /// v4: the MAC'd header is one generation ahead of the latest commit
    /// (a password change was interrupted after the table write). The next
    /// writer reconciles it; reads are still safe.
    pub key_state_pending: bool,
    pub(crate) file: File,
    pub entries: BTreeMap<String, Entry>,
    /// Newest first, bounded by the nearest full-index checkpoint.
    pub chain: Vec<CommitMeta>,
    pub newest: CommitMeta,
    pub recovery: Option<RecoveryInfo>,
    pub stats: OpenStats,
    pub(crate) index_bytes_since_checkpoint: u64,
    pub(crate) writable: bool,
    _path_lock: Option<PathLock>,
    /// Inputs skipped during the creation call because they are this archive
    /// file itself (case/`..`/junction/hardlink aliases). Reported, never
    /// silent.
    pub self_excluded: Vec<String>,
}

impl Archive {
    pub fn open(path: &Path, password: &[u8]) -> Result<Archive> {
        Self::open_with_scan(path, password, 16)
    }

    pub fn open_with_scan(path: &Path, password: &[u8], scan_mib: u64) -> Result<Archive> {
        let file = arkps_storage::open_reader(path)?;
        Self::from_file(path, file, None, password, scan_mib, false)
    }

    /// Exclusive writer session: path lock + `share_mode(0)` handle.
    pub fn open_for_write(path: &Path, password: &[u8]) -> Result<Archive> {
        let writer = arkps_storage::open_writer(path)?;
        let (file, path_lock) = writer.split();
        let archive = Self::from_file(path, file, Some(path_lock), password, 16, true)?;
        archive.require_v3_mutable()?;
        let mut archive = archive;
        archive.cleanup_stale_key_table()?;
        Ok(archive)
    }

    /// After a writable open, remove any older valid table left behind by an
    /// interrupted password change. Read-only opens leave the bytes untouched
    /// and simply reject the stale credential at unlock time.
    pub(crate) fn cleanup_stale_key_table(&mut self) -> Result<bool> {
        if self.header.version != fmt::FORMAT_VERSION_V4 || !self.writable {
            return Ok(false);
        }
        let cur = self.header.active_table;
        let other = 1 - cur;
        let ot = self.header.tables[other];
        if !ot.is_valid() || ot.generation >= self.header.tables[cur].generation {
            return Ok(false);
        }
        self.header.tables[other] = fmt::SlotTable::empty();
        self.header.select_table(cur);
        self.header.sync_raw();
        let off = (fmt::SLOT_TABLE_A_OFFSET + other * fmt::SLOT_TABLE_LEN) as u64;
        write_all_at(&mut self.file, off, &fmt::SlotTable::empty().encode())?;
        crate::record::sync(&mut self.file)?;
        Ok(true)
    }

    /// Open an archive whose handle is already reserved by the caller (used by
    /// `recover`, which must hold the writer lock while truncating).
    pub fn open_shared_writer(
        path: &Path,
        file: File,
        path_lock: PathLock,
        password: &[u8],
        scan_mib: u64,
    ) -> Result<Archive> {
        Self::from_file(path, file, Some(path_lock), password, scan_mib, true)
    }

    pub(crate) fn from_file(
        path: &Path,
        mut file: File,
        path_lock: Option<PathLock>,
        password: &[u8],
        scan_mib: u64,
        writable: bool,
    ) -> Result<Archive> {
        let mut header = read_header(&mut file)?;
        let file_len = get_file_len(&file)?;
        if file_len < header.header_len() as u64 {
            return Err(CoreError::structure("file shorter than header"));
        }
        // The COMMIT is the authority for v4 key state. Try each key table the
        // password opens and accept only the one whose generation and full-table
        // digest equal the newest authenticated commit. A table written by an
        // interrupted password change therefore cannot displace the committed
        // credential, and a stale table cannot be replayed over a newer commit.
        let candidates = crate::keys::unlock_all(&header, password)?;
        let mut chosen: Option<(
            crate::keys::Unlocked,
            fmt::Header,
            Vec<CommitMeta>,
            BTreeMap<String, Entry>,
            Option<RecoveryInfo>,
            OpenStats,
        )> = None;
        let mut last_error: Option<CoreError> = None;
        let mut mismatch_generation = false;
        for cand in candidates {
            let mut cand_header = header.clone();
            if header.version == fmt::FORMAT_VERSION_V4 {
                cand_header.select_table(cand.table_index.unwrap_or(0));
            }
            match discover(
                &mut file,
                &cand_header,
                &cand.keys,
                file_len,
                scan_mib.clamp(1, 256),
            ) {
                Ok((chain, entries, recovery, stats)) => {
                    let Some(newest) = chain.first() else {
                        last_error = Some(CoreError::new(
                            ErrorKind::NoCommit,
                            "no verifiable commit",
                        ));
                        continue;
                    };
                    if header.version == fmt::FORMAT_VERSION_V4 {
                        let binds = newest.body.slot_generation == cand.generation
                            && cand.table_digest == Some(newest.body.slot_table_digest);
                        if !binds {
                            mismatch_generation = true;
                            continue;
                        }
                    }
                    chosen = Some((cand, cand_header, chain, entries, recovery, stats));
                    break;
                }
                Err(e) => last_error = Some(e),
            }
        }
        let Some((unlocked, header, chain, entries, recovery, stats)) = chosen else {
            if mismatch_generation {
                return Err(CoreError::auth(
                    "this password opens a key table that is not the newest committed key state; \
                     use the previous password or run recovery",
                ));
            }
            return Err(last_error.unwrap_or_else(|| {
                CoreError::auth("no key state could be matched to an authenticated commit")
            }));
        };
        let keys = unlocked.keys;
        let dek = unlocked.dek;
        let slot_index = unlocked.slot_index;
        let table_index = unlocked.table_index;
        let newest = chain
            .first()
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorKind::NoCommit, "no verifiable commit"))?;
        let key_state_pending = check_key_state(&header, &newest)?;
        Ok(Archive {
            path: path.to_path_buf(),
            header,
            keys,
            dek,
            slot_index,
            table_index: table_index.unwrap_or(0),
            key_state_pending,
            file,
            entries,
            chain,
            newest,
            recovery,
            stats,
            index_bytes_since_checkpoint: 0,
            writable,
            _path_lock: path_lock,
            self_excluded: Vec::new(),
        })
    }

    /// Rebuild the in-memory view from the same open handle after an in-place
    /// repair (for example truncating an uncommitted tail). Reusing the handle
    /// keeps the path lock held: reopening the path would try to take the same
    /// lock twice and would also open a race for another writer.
    pub fn refresh(&mut self) -> Result<()> {
        let file_len = get_file_len(&self.file)?;
        if file_len < self.header.header_len() as u64 {
            return Err(CoreError::structure("file shorter than header"));
        }
        let (chain, entries, recovery, stats) =
            discover(&mut self.file, &self.header, &self.keys, file_len, 16)?;
        let newest = chain
            .first()
            .cloned()
            .ok_or_else(|| CoreError::new(ErrorKind::NoCommit, "no verifiable commit"))?;
        self.key_state_pending = check_key_state(&self.header, &newest)?;
        self.entries = entries;
        self.chain = chain;
        self.newest = newest;
        self.recovery = recovery;
        self.stats = stats;
        self.index_bytes_since_checkpoint = 0;
        Ok(())
    }

    pub(crate) fn new_empty(
        path: &Path,
        file: File,
        path_lock: PathLock,
        header: Header,
        keys: KeySet,
        dek: Option<Zeroizing<[u8; arkps_crypto::DEK_LEN]>>,
        slot_index: Option<usize>,
    ) -> Archive {
        let empty = CommitMeta {
            body: CommitBody {
                commit_id: 0,
                prev_offset: 0,
                prev_tag: [0u8; 16],
                data_start: header.header_len() as u64,
                data_end: header.header_len() as u64,
                index_kind: IndexKind::Full,
                segments: Vec::new(),
                entry_count: 0,
                flags: 0,
                slot_generation: header.slot_generation,
                slot_table_digest: header.table_digest(0),
            },
            offset: 0,
            frame_len: 0,
            tag: [0u8; 16],
            trailer_end: header.header_len() as u64,
        };
        Archive {
            path: path.to_path_buf(),
            header,
            keys,
            dek,
            slot_index,
            table_index: 0,
            key_state_pending: false,
            file,
            entries: BTreeMap::new(),
            chain: Vec::new(),
            newest: empty,
            recovery: None,
            stats: OpenStats::default(),
            index_bytes_since_checkpoint: 0,
            writable: true,
            _path_lock: Some(path_lock),
            self_excluded: Vec::new(),
        }
    }

    pub fn file_len(&self) -> Result<u64> {
        get_file_len(&self.file)
    }

    pub fn is_writable(&self) -> bool {
        self.writable
    }

    /// Consume the archive and hand the raw handle to the audit walker.
    pub fn into_file(self) -> File {
        self.file
    }

    pub fn live_entries(&self) -> usize {
        self.entries.values().filter(|e| e.is_live()).count()
    }

    pub fn live_bytes(&self) -> u64 {
        self.entries
            .values()
            .filter(|e| e.kind == fmt::KIND_FILE)
            .map(|e| e.size)
            .sum()
    }

    /// KDF parameters of the slot that opened this archive (v2: header KDF).
    pub fn primary_kdf(&self) -> Option<arkps_crypto::KdfParams> {
        if self.header.version == fmt::FORMAT_VERSION_V2 {
            self.header.v2_kdf().ok()
        } else {
            let idx = self.slot_index.unwrap_or(self.header.active_slot as usize);
            self.header.slots.get(idx).filter(|s| s.is_active()).map(|s| s.kdf)
        }
    }

    pub fn is_v2(&self) -> bool {
        self.header.version == fmt::FORMAT_VERSION_V2
    }

    pub(crate) fn require_v3_mutable(&self) -> Result<()> {
        if self.header.version < fmt::FORMAT_VERSION_V4 {
            return Err(CoreError::unsupported(format!(
                "format v{} is read-only; run `arkps migrate` to create a v4 archive",
                self.header.version
            )));
        }
        Ok(())
    }

    pub(crate) fn truncate_uncommitted_tail(&mut self) -> Result<u64> {
        let Some(rec) = self.recovery.clone() else {
            return Ok(0);
        };
        if rec.uncommitted_tail_bytes == 0 {
            return Ok(0);
        }
        let cut = self.newest.trailer_end;
        self.file
            .set_len(cut)
            .map_err(|e| CoreError::io(format!("discard uncommitted tail: {e}")))?;
        crate::record::sync(&mut self.file)?;
        self.recovery = None;
        Ok(rec.uncommitted_tail_bytes)
    }
}

/// Bind the MAC'd v4 key table to the newest authenticated commit. The commit
/// records the generation and SHA-256 of the selected table, so restoring an
/// old slot table (or an old header) is rejected even though its own MAC is
/// valid. A header one generation ahead is an interrupted password change and
/// is accepted only because its table MAC already proved knowledge of the DEK.
fn check_key_state(header: &Header, newest: &CommitMeta) -> Result<bool> {
    if header.version != fmt::FORMAT_VERSION_V4 {
        return Ok(false);
    }
    let table = header.tables[header.active_table];
    let digest = header.table_digest(header.active_table);
    if table.generation == newest.body.slot_generation {
        if digest != newest.body.slot_table_digest {
            return Err(CoreError::auth(
                "key table does not match the latest authenticated commit",
            ));
        }
        return Ok(false);
    }
    if table.generation < newest.body.slot_generation {
        return Err(CoreError::auth(
            "archive key state is older than the latest commit (possible slot-table rollback)",
        ));
    }
    // Header ahead of commit: password change finished its table write but not
    // its no-op commit. The table MAC is valid, so this is not an attacker.
    Ok(true)
}

pub(crate) fn verify_commit_at(    file: &mut File,
    header: &Header,
    keys: &KeySet,
    pos: u64,
    file_len: u64,
) -> Result<CommitMeta> {
    let rec = read_record(file, header, keys, pos, file_len, &[0u8; 16])?;
    if rec.record_type != fmt::R_COMMIT {
        return Err(CoreError::structure(format!(
            "record at {pos} is type {}, expected COMMIT",
            rec.record_type
        )));
    }
    let body = CommitBody::decode(&rec.plain, header.archive_id())?;
    Ok(CommitMeta {
        body,
        offset: pos,
        frame_len: rec.frame_len,
        tag: rec.tag,
        trailer_end: 0,
    })
}

pub(crate) fn read_index_payload(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    commit: &CommitMeta,
    file_len: u64,
    stats: &mut OpenStats,
) -> Result<IndexPayload> {
    if commit.body.segments.is_empty() {
        return Err(CoreError::structure(format!(
            "commit {} has no index segment",
            commit.body.commit_id
        )));
    }
    let expected_type = match commit.body.index_kind {
        IndexKind::Delta => fmt::R_INDEX_DELTA,
        IndexKind::Full => fmt::R_INDEX_FULL,
    };
    let mut first: Option<IndexPayload> = None;
    for seg in &commit.body.segments {
        if seg.offset < header.header_len() as u64
            || seg.frame_len < REC_OVERHEAD as u64
            || seg.offset + seg.frame_len > commit.offset
        {
            return Err(CoreError::structure(format!(
                "commit {} index segment out of range",
                commit.body.commit_id
            )));
        }
        let rec = read_record(file, header, keys, seg.offset, file_len, &[0u8; 16])?;
        if rec.record_type != expected_type {
            return Err(CoreError::structure(format!(
                "commit {} index type {} != {}",
                commit.body.commit_id, rec.record_type, expected_type
            )));
        }
        if rec.frame_len != seg.frame_len || rec.tag != seg.tag {
            return Err(CoreError::structure(format!(
                "commit {} index segment authentication mismatch",
                commit.body.commit_id
            )));
        }
        stats.index_segments += 1;
        stats.index_bytes_read += rec.frame_len;
        let payload = IndexPayload::decode(
            &rec.plain,
            header.archive_id(),
            commit.body.commit_id,
            commit.body.index_kind,
        )?;
        if let Some(prev) = &first {
            if prev.commit_id != payload.commit_id || prev.kind != payload.kind {
                return Err(CoreError::structure("index segment identity mismatch"));
            }
        }
        // Multiple segments are allowed by the format; for Full they are
        // concatenated in segment order.
        match &mut first {
            Some(acc) => acc.entries.extend(payload.entries),
            None => first = Some(payload),
        }
    }
    first.ok_or_else(|| CoreError::structure("empty index segment list"))
}

fn apply_payload(
    entries: &mut BTreeMap<String, Entry>,
    payload: IndexPayload,
    stats: &mut OpenStats,
) -> Result<()> {
    match payload.kind {
        IndexKind::Full => {
            entries.clear();
            for (p, e) in payload.entries {
                if e.is_live() {
                    entries.insert(p, e);
                }
            }
            stats.checkpoint_used = true;
        }
        IndexKind::Delta => {
            for (p, e) in payload.entries {
                if e.is_live() {
                    entries.insert(p, e);
                } else {
                    entries.remove(&p);
                }
            }
        }
    }
    if entries.len() > MAX_INDEX_ENTRIES as usize {
        return Err(CoreError::structure("live entry count exceeds limit"));
    }
    Ok(())
}

fn load_chain(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    newest: CommitMeta,
    file_len: u64,
    newest_has_trailer: bool,
) -> Result<(Vec<CommitMeta>, BTreeMap<String, Entry>, OpenStats)> {
    let mut stats = OpenStats {
        archive_bytes: file_len,
        ..Default::default()
    };
    let max_walk = (header.checkpoint_interval as usize)
        .saturating_mul(2)
        .saturating_add(16);
    let mut chain: Vec<CommitMeta> = Vec::new();
    let mut cur = newest;

    loop {
        if chain.len() >= max_walk && cur.body.prev_offset != 0 && cur.body.index_kind != IndexKind::Full
        {
            return Err(CoreError::structure(format!(
                "commit chain exceeds checkpoint bound ({max_walk}); index checkpoint missing or corrupt"
            )));
        }
        if cur.body.data_start < header.header_len() as u64
            || cur.body.data_end < cur.body.data_start
            || cur.body.data_end > cur.offset
        {
            return Err(CoreError::structure(format!(
                "commit {} data range inconsistent",
                cur.body.commit_id
            )));
        }
        if cur.offset + cur.frame_len > file_len {
            return Err(CoreError::structure(format!(
                "commit {} frame truncated",
                cur.body.commit_id
            )));
        }
        let end = cur.offset + cur.frame_len;
        let with_trailer = end + TRAILER_LEN as u64;
        cur.trailer_end = if with_trailer <= file_len {
            with_trailer
        } else if chain.is_empty() && !newest_has_trailer && end <= file_len {
            end
        } else {
            return Err(CoreError::structure(format!(
                "commit {} trailer missing",
                cur.body.commit_id
            )));
        };

        if let Some(child) = chain.last() {
            if cur.offset != child.body.prev_offset || cur.tag != child.body.prev_tag {
                return Err(CoreError::auth(format!(
                    "commit chain link broken between {} and {}",
                    cur.body.commit_id, child.body.commit_id
                )));
            }
        }

        let prev_offset = cur.body.prev_offset;
        let at_full = cur.body.index_kind == IndexKind::Full;
        chain.push(cur);

        if prev_offset == 0 || at_full {
            break;
        }
        if prev_offset >= chain.last().unwrap().offset {
            return Err(CoreError::structure("prev commit offset does not go backwards"));
        }
        cur = verify_commit_at(file, header, keys, prev_offset, file_len)?;
    }
    stats.commits_walked = chain.len();

    // Merge oldest -> newest. The oldest is either the genesis commit, a full
    // checkpoint (snapshot), or both.
    let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
    for c in chain.iter().rev() {
        let payload = read_index_payload(file, header, keys, c, file_len, &mut stats)?;
        apply_payload(&mut entries, payload, &mut stats)?;
    }
    stats.entries = entries.len();
    Ok((chain, entries, stats))
}

struct Candidate {
    commit_id: u64,
    offset: u64,
    via_trailer: bool,
}

fn discover(
    file: &mut File,
    header: &Header,
    keys: &KeySet,
    file_len: u64,
    scan_mib: u64,
) -> Result<(
    Vec<CommitMeta>,
    BTreeMap<String, Entry>,
    Option<RecoveryInfo>,
    OpenStats,
)> {
    if file_len < header.header_len() as u64 + TRAILER_LEN as u64 {
        return Err(CoreError::new(
            ErrorKind::NoCommit,
            "archive has no commit (file too short)",
        ));
    }

    // ---- fast path: authenticated trailer at EOF, then bounded chain walk
    let mut t = [0u8; TRAILER_LEN];
    file.seek(SeekFrom::Start(file_len - TRAILER_LEN as u64))
        .map_err(|e| CoreError::io(format!("seek trailer: {e}")))?;
    if file.read_exact(&mut t).is_ok() {
        if let Some(tr) = Trailer::parse(&t, file_len) {
            if let Ok(c) = verify_commit_at(file, header, keys, tr.commit_offset, file_len) {
                if c.tag[0..8] == tr.tag_prefix
                    && c.body.commit_id == tr.commit_id
                    && c.offset + c.frame_len + TRAILER_LEN as u64 == file_len
                {
                    let (chain, entries, stats) =
                        load_chain(file, header, keys, c, file_len, true)?;
                    return Ok((chain, entries, None, stats));
                }
            }
        }
    }

    // ---- recovery: bounded trailer scan + forward record walk
    let mut cands: Vec<Candidate> = Vec::new();
    let mut auth_fail = 0usize;
    let mut newer_auth_fail: Option<u64> = None;

    let window = scan_mib.saturating_mul(1024 * 1024);
    let start = file_len.saturating_sub(window).max(header.header_len() as u64);
    let mut buf = vec![0u8; (file_len - start) as usize];
    file.seek(SeekFrom::Start(start))
        .map_err(|e| CoreError::io(format!("seek scan window: {e}")))?;
    file.read_exact(&mut buf)
        .map_err(|e| CoreError::io(format!("read scan window: {e}")))?;
    let mut i = buf.len().saturating_sub(TRAILER_LEN);
    loop {
        if buf[i..i + 4] == *fmt::TRAILER_MAGIC {
            let end = start + i as u64 + TRAILER_LEN as u64;
            if let Some(tr) = Trailer::parse(&buf[i..i + TRAILER_LEN], end) {
                match verify_commit_at(file, header, keys, tr.commit_offset, file_len) {
                    Ok(c) => {
                        if c.tag[0..8] == tr.tag_prefix && c.body.commit_id == tr.commit_id {
                            cands.push(Candidate {
                                commit_id: c.body.commit_id,
                                offset: c.offset,
                                via_trailer: true,
                            });
                        }
                    }
                    Err(e) if e.kind == ErrorKind::Auth => auth_fail += 1,
                    Err(_) => {}
                }
            }
        }
        if i == 0 {
            break;
        }
        i -= 1;
    }
    drop(buf);

    // Forward walk over frame headers only: cheap, bounded, no decryption except
    // for commit records (which must authenticate to become candidates).
    let mut pos = header.header_len() as u64;
    let mut steps: u64 = 0;
    while pos + REC_OVERHEAD as u64 <= file_len {
        steps += 1;
        if steps > 100_000_000 {
            break;
        }
        // Valid trailers sit between commits. Only skip one if it points at a
        // commit that actually authenticates; otherwise treat it as data.
        let mut probe = [0u8; TRAILER_LEN];
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| CoreError::io(format!("seek walk: {e}")))?;
        if file.read_exact(&mut probe).is_ok() {
            if let Some(tr) = Trailer::parse(&probe, pos + TRAILER_LEN as u64) {
                if let Ok(c) = verify_commit_at(file, header, keys, tr.commit_offset, file_len) {
                    if c.tag[0..8] == tr.tag_prefix && c.body.commit_id == tr.commit_id {
                        pos += TRAILER_LEN as u64;
                        continue;
                    }
                }
            }
        }

        let mut hdr = [0u8; fmt::REC_HDR_LEN];
        file.seek(SeekFrom::Start(pos))
            .map_err(|e| CoreError::io(format!("seek walk header: {e}")))?;
        if file.read_exact(&mut hdr).is_err() {
            break;
        }
        let rh = fmt::RecordHeader::parse(&hdr)?;
        if !matches!(
            rh.record_type,
            fmt::R_DATA | fmt::R_INDEX_DELTA | fmt::R_INDEX_FULL | fmt::R_COMMIT
        ) {
            break;
        }
        if rh.ct_len > file_len {
            break;
        }
        let frame_len = rh
            .frame_len()
            .ok_or_else(|| CoreError::structure("frame length overflow"))?;
        if pos + frame_len > file_len {
            break;
        }
        if rh.record_type == fmt::R_COMMIT {
            match verify_commit_at(file, header, keys, pos, file_len) {
                Ok(c) => cands.push(Candidate {
                    commit_id: c.body.commit_id,
                    offset: pos,
                    via_trailer: false,
                }),
                Err(e) if e.kind == ErrorKind::Auth => {
                    auth_fail += 1;
                    newer_auth_fail = Some(newer_auth_fail.map_or(pos, |p: u64| p.max(pos)));
                }
                Err(_) => {}
            }
        }
        pos += frame_len;
    }

    cands.sort_by(|a, b| {
        b.commit_id
            .cmp(&a.commit_id)
            .then(b.via_trailer.cmp(&a.via_trailer))
    });
    cands.dedup_by(|a, b| a.offset == b.offset);

    let mut last_err: Option<CoreError> = None;
    for cand in cands {
        let c = match verify_commit_at(file, header, keys, cand.offset, file_len) {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        if c.body.commit_id != cand.commit_id {
            continue;
        }
        let end = c.offset + c.frame_len;
        match load_chain(file, header, keys, c.clone(), file_len, false) {
            Ok((chain, entries, stats)) => {
                if let Some(p) = newer_auth_fail {
                    if p > cand.offset {
                        return Err(CoreError::auth(format!(
                            "newer commit record at offset {p} failed authentication; refusing to fall back to commit {} at offset {}",
                            cand.commit_id, cand.offset
                        )));
                    }
                }
                let tail = file_len - end;
                let via = if cand.via_trailer { "trailer hint" } else { "record walk" };
                let note = format!(
                    "recovered commit {} at offset {} ({via}) with {} uncommitted trailing bytes",
                    c.body.commit_id, c.offset, tail
                );
                return Ok((
                    chain,
                    entries,
                    Some(RecoveryInfo {
                        commit_id: c.body.commit_id,
                        uncommitted_tail_bytes: tail,
                        via: via.to_string(),
                        note,
                    }),
                    stats,
                ));
            }
            Err(e) => last_err = Some(e),
        }
    }

    if let Some(e) = last_err {
        return Err(CoreError::new(
            e.kind,
            format!("no verifiable commit: {}", e.message),
        ));
    }
    if auth_fail > 0 {
        return Err(CoreError::auth(format!(
            "no commit could be authenticated ({auth_fail} candidate(s) failed): wrong password, tampered commit record, or foreign archive"
        )));
    }
    Err(CoreError::new(
        ErrorKind::NoCommit,
        format!(
            "no valid commit found within the last {scan_mib} MiB (archive may be truncated, torn, or the password is wrong)"
        ),
    ))
}

/// Audit-only full chain walk: follows `prev_offset` to genesis without using
/// checkpoints, and re-verifies every index segment and data range.
pub fn verify_full_chain(path: &Path, password: &[u8]) -> Result<usize> {
    let file = arkps_storage::open_reader(path)?;
    verify_full_chain_file(file, password)
}

pub fn verify_full_chain_file(mut file: File, password: &[u8]) -> Result<usize> {
    let header = read_header(&mut file)?;
    let unlocked = unlock(&header, password)?;
    let file_len = get_file_len(&file)?;
    let (chain, _entries, _recovery, _stats) =
        discover(&mut file, &header, &unlocked.keys, file_len, 64)?;
    let mut cur = chain
        .into_iter()
        .next()
        .ok_or_else(|| CoreError::new(ErrorKind::NoCommit, "no commit"))?;
    let mut count = 0usize;
    loop {
        count += 1;
        if count > 10_000_000 {
            return Err(CoreError::structure("commit chain too long"));
        }
        let mut stats = OpenStats::default();
        let _ = read_index_payload(
            &mut file,
            &header,
            &unlocked.keys,
            &cur,
            file_len,
            &mut stats,
        )?;
        if cur.body.prev_offset == 0 {
            break;
        }
        let prev = verify_commit_at(
            &mut file,
            &header,
            &unlocked.keys,
            cur.body.prev_offset,
            file_len,
        )?;
        if prev.tag != cur.body.prev_tag {
            return Err(CoreError::auth("commit digest mismatch during full chain walk"));
        }
        cur = prev;
    }
    Ok(count)
}

/// Read a header of either supported version. The magic decides the length, so
/// a v3 archive is never parsed with v2 offsets (and vice versa).
#[derive(Debug, Clone, Default)]
pub struct KdfCostInfo {
    pub format_version: u16,
    pub active_slots: usize,
    pub total_m_kib: u64,
    pub total_t_cost: u64,
    pub max_slot_m_kib: u32,
    pub max_slot_t_cost: u32,
    pub estimated_peak_bytes: u64,
    /// Header-derived only; the caller must not treat this as authenticated
    /// metadata. It is used to warn before spending Argon2 work.
    pub header_authenticated: bool,
    pub expensive: bool,
}

/// Read only the header and estimate the KDF work an unlock may request.
/// This deliberately does not authenticate the header: it is a preflight
/// warning, and a hostile header can lie. The real bounds are enforced again
/// by `Header::validate` and the process KDF governor.
pub fn inspect_kdf_cost(path: &Path) -> Result<KdfCostInfo> {
    let mut file = arkps_storage::open_reader(path)?;
    let header = read_header(&mut file)?;
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    if header.version == 2 {
        let p = header.v2_kdf()?;
        pairs.push((p.m_cost_kib, p.t_cost));
    } else if header.version == 3 {
        for s in header.slots.iter().filter(|s| s.is_active()) {
            pairs.push((s.kdf.m_cost_kib, s.kdf.t_cost));
        }
    } else if header.version >= 4 {
        for t in header.tables.iter().filter(|t| t.is_valid()) {
            for s in t.slots.iter().filter(|s| s.is_active()) {
                pairs.push((s.kdf.m_cost_kib, s.kdf.t_cost));
            }
        }
    }
    let total_m_kib = pairs.iter().map(|(m, _)| *m as u64).sum();
    let total_t_cost = pairs.iter().map(|(_, t)| *t as u64).sum();
    let max_slot_m_kib = pairs.iter().map(|(m, _)| *m).max().unwrap_or(0);
    let max_slot_t_cost = pairs.iter().map(|(_, t)| *t).max().unwrap_or(0);
    Ok(KdfCostInfo {
        format_version: header.version,
        active_slots: pairs.len(),
        total_m_kib,
        total_t_cost,
        max_slot_m_kib,
        max_slot_t_cost,
        estimated_peak_bytes: max_slot_m_kib as u64 * 1024,
        header_authenticated: false,
        expensive: total_m_kib >= 512 * 1024 || total_t_cost >= 8,
    })
}

pub(crate) fn read_header(file: &mut File) -> Result<Header> {
    let mut magic = [0u8; 8];
    file.seek(SeekFrom::Start(0))
        .map_err(|e| CoreError::io(format!("seek header: {e}")))?;
    file.read_exact(&mut magic)
        .map_err(|e| CoreError::io(format!("read header magic: {e}")))?;
    let len = if &magic == fmt::MAGIC_V4 {
        fmt::HEADER_V4_LEN
    } else if &magic == fmt::MAGIC_V3 {
        HEADER_V3_LEN
    } else if &magic == fmt::MAGIC_V2 {
        HEADER_V2_LEN
    } else {
        return Err(CoreError::structure("not an ARK-PS archive (bad magic)"));
    };
    let mut raw = vec![0u8; len];
    raw[..8].copy_from_slice(&magic);
    file.read_exact(&mut raw[8..])
        .map_err(|e| CoreError::io(format!("read header body: {e}")))?;
    Header::parse(&raw).map_err(Into::into)
}

impl Archive {
    /// Newest-first commit metadata, without merging index payloads. Bounded by
    /// `limit` (0 = no limit) and by the 10M commit hard stop.
    pub fn history(&mut self, limit: usize) -> Result<Vec<CommitInfo>> {
        let file_len = get_file_len(&self.file)?;
        let mut out = Vec::new();
        let mut cur = self.newest.clone();
        loop {
            out.push(CommitInfo {
                commit_id: cur.body.commit_id,
                offset: cur.offset,
                frame_len: cur.frame_len,
                index_kind: cur.body.index_kind,
                entries: cur.body.entry_count as usize,
                index_bytes: cur.body.segments.iter().map(|s| s.frame_len).sum(),
            });
            if limit > 0 && out.len() >= limit {
                break;
            }
            if cur.body.prev_offset == 0 {
                break;
            }
            if out.len() > 10_000_000 {
                return Err(CoreError::structure("commit chain too long"));
            }
            cur = verify_commit_at(
                &mut self.file,
                &self.header,
                &self.keys,
                cur.body.prev_offset,
                file_len,
            )?;
        }
        Ok(out)
    }

    /// Rebuild the live entry map as of `commit_id`. Uses the nearest full
    /// checkpoint at or before the target, so the cost is bounded by the
    /// checkpoint interval rather than the whole history.
    pub fn state_at(&mut self, commit_id: u64) -> Result<BTreeMap<String, Entry>> {
        let file_len = get_file_len(&self.file)?;
        let mut chain: Vec<CommitMeta> = Vec::new();
        let mut cur = self.newest.clone();
        loop {
            chain.push(cur.clone());
            if cur.body.commit_id == commit_id {
                break;
            }
            if cur.body.prev_offset == 0 {
                return Err(CoreError::not_found(format!(
                    "commit {commit_id} is not in this archive"
                )));
            }
            if chain.len() > 10_000_000 {
                return Err(CoreError::structure("commit chain too long"));
            }
            cur = verify_commit_at(
                &mut self.file,
                &self.header,
                &self.keys,
                cur.body.prev_offset,
                file_len,
            )?;
        }
        let mut added = 0usize;
        // Keep walking past the target until the nearest full checkpoint (or
        // genesis). The target's state cannot be rebuilt from a mid-chain delta.
        loop {
            let last = chain.last().unwrap();
            if last.body.index_kind == IndexKind::Full || last.body.prev_offset == 0 {
                break;
            }
            if chain.len() > 10_000_000 {
                return Err(CoreError::structure("commit chain too long"));
            }
            let prev = verify_commit_at(
                &mut self.file,
                &self.header,
                &self.keys,
                last.body.prev_offset,
                file_len,
            )?;
            chain.push(prev);
            added += 1;
        }
        let target_idx = chain.len() - 1 - added;
        let start = chain[target_idx..]
            .iter()
            .rposition(|c| c.body.index_kind == IndexKind::Full)
            .map(|p| target_idx + p)
            .unwrap_or(chain.len() - 1);
        let mut state: BTreeMap<String, Entry> = BTreeMap::new();
        let mut stats = OpenStats::default();
        for c in chain[target_idx..=start].iter().rev() {
            let payload = read_index_payload(
                &mut self.file,
                &self.header,
                &self.keys,
                c,
                file_len,
                &mut stats,
            )?;
            apply_payload(&mut state, payload, &mut stats)?;
        }
        Ok(state)
    }
}

#[derive(Debug, Clone)]
pub struct CommitInfo {
    pub commit_id: u64,
    pub offset: u64,
    pub frame_len: u64,
    pub index_kind: IndexKind,
    pub entries: usize,
    pub index_bytes: u64,
}

impl Archive {
    /// Re-read the newest trailer + commit tag; used by compaction to prove the
    /// source did not change between rebuild and replacement.
    pub fn freshness_token(&mut self) -> Result<(u64, [u8; 16], u64)> {
        let len = self.file_len()?;
        let mut t = [0u8; TRAILER_LEN];
        self.file
            .seek(SeekFrom::Start(len - TRAILER_LEN as u64))
            .map_err(|e| CoreError::io(format!("seek trailer: {e}")))?;
        self.file
            .read_exact(&mut t)
            .map_err(|e| CoreError::io(format!("read trailer: {e}")))?;
        let tr = Trailer::parse(&t, len)
            .ok_or_else(|| CoreError::structure("trailer vanished during compaction"))?;
        let c = verify_commit_at(
            &mut self.file,
            &self.header,
            &self.keys,
            tr.commit_offset,
            len,
        )?;
        Ok((len, c.tag, c.body.commit_id))
    }
}

