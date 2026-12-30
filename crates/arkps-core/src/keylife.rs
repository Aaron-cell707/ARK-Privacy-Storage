//! Key lifecycle: password change (re-wrap only) and v2 -> v3 migration.
//!
//! Password change never re-encrypts a data record. It writes a second,
//! independently authenticated key slot, fsyncs, switches the advisory active
//! slot, fsyncs, and only then zeroes the old slot. Every crash point leaves at
//! least one usable slot. The DEK is unchanged, so this is **not** key rotation:
//! an old copy of the archive plus the old password still decrypts that copy.

use std::path::{Path, PathBuf};
use std::time::Instant;

use arkps_crypto::DerivedKeys;
use arkps_format::{
    self as fmt, Header, KeySlot, SlotTable, SLOT_TABLE_A_OFFSET, SLOT_TABLE_LEN,
    TABLE_STATE_VALID,
};

use crate::archive::Archive;
use crate::error::{CoreError, ErrorKind, Result};
use crate::keys::{new_slot, KeySet};
use crate::record::{sync, write_all_at};
use crate::writer::live_index;

pub const MIN_NEW_PASSWORD_LEN: usize = 8;
pub const MAX_PASSWORD_LEN: usize = 1024;

#[derive(Debug, Clone)]
pub struct ChangePasswordOptions {
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    /// Replace every other active slot after the new slot is proven. Default
    /// true. Retained slots are never used for unlock (state=2 is rejected), so
    /// leaving them would only be misleading; we either zero them or refuse.
    pub revoke_old_slots: bool,
}

impl Default for ChangePasswordOptions {
    fn default() -> Self {
        ChangePasswordOptions {
            kdf_m_cost_kib: 65_536,
            kdf_t_cost: 3,
            kdf_p_cost: 1,
            revoke_old_slots: true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChangePasswordReport {
    pub old_slot: usize,
    pub new_slot: usize,
    pub revoked_slots: Vec<usize>,
    pub slot_generation: u64,
    pub dek_rotated: bool,
    /// Honest scope statement for the CLI / GUI to display.
    pub old_password_scope: String,
}

/// Validate a candidate password before touching the archive.
pub fn validate_new_password(password: &[u8], old_password: &[u8]) -> Result<()> {
    let n = password.len();
    if n < MIN_NEW_PASSWORD_LEN {
        return Err(CoreError::usage(format!(
            "new password must be at least {MIN_NEW_PASSWORD_LEN} bytes"
        )));
    }
    if n > MAX_PASSWORD_LEN {
        return Err(CoreError::usage(format!(
            "new password must be at most {MAX_PASSWORD_LEN} bytes"
        )));
    }
    if password == old_password {
        return Err(CoreError::usage("new password must differ from the old one"));
    }
    if password.iter().all(|&b| b == 0) {
        return Err(CoreError::usage("new password must not be all NUL bytes"));
    }
    Ok(())
}

pub fn change_password(
    archive: &mut Archive,
    old_password: &[u8],
    new_password: &[u8],
    opts: &ChangePasswordOptions,
) -> Result<ChangePasswordReport> {
    archive.require_v3_mutable()?;
    if archive.header.version != fmt::FORMAT_VERSION_V4 {
        return Err(CoreError::unsupported(
            "password change requires format v4; migrate this archive first",
        ));
    }
    validate_new_password(new_password, old_password)?;
    if !opts.revoke_old_slots {
        return Err(CoreError::usage(
            "v4 password change always revokes the old slot; retaining it is not supported",
        ));
    }
    if !archive.writable {
        return Err(CoreError::usage("archive is not open for writing"));
    }
    let dek = archive
        .dek
        .as_ref()
        .ok_or_else(|| CoreError::structure("v4 archive has no DEK in memory"))?
        .clone();
    let old_slot = archive
        .slot_index
        .ok_or_else(|| CoreError::structure("v4 archive has no active slot index"))?;
    let old_table = archive.table_index;
    // Re-derive from the *old* password so a stale in-memory handle cannot
    // change the password of an archive it did not actually unlock.
    let check = crate::keys::unlock(&archive.header, old_password)?;
    if check.table_index != Some(old_table) || check.slot_index != Some(old_slot) {
        return Err(CoreError::auth("old password no longer matches the active key state"));
    }

    let new_idx = (0..fmt::SLOT_COUNT)
        .map(|i| (old_slot + 1 + i) % fmt::SLOT_COUNT)
        .find(|&i| !archive.header.tables[old_table].slots[i].is_active())
        .ok_or_else(|| {
            CoreError::new(
                ErrorKind::KeySlotsFull,
                "all four slots in the current key table are in use",
            )
        })?;

    let slot = new_slot(
        new_password,
        &dek,
        archive.header.archive_id(),
        new_idx as u8,
        opts.kdf_m_cost_kib,
        opts.kdf_t_cost,
        opts.kdf_p_cost,
        fmt::FORMAT_VERSION_V4,
    )?;

    let generation = archive.header.tables[old_table]
        .generation
        .checked_add(1)
        .ok_or_else(|| CoreError::structure("slot generation overflow"))?;
    let mut new_slots = [KeySlot::empty(); fmt::SLOT_COUNT];
    new_slots[new_idx] = slot;
    let mut new_table = SlotTable {
        state: TABLE_STATE_VALID,
        active_slot: new_idx as u8,
        generation,
        mac: [0u8; 32],
        slots: new_slots,
    };
    new_table.mac = arkps_crypto::slot_table_mac(
        &dek,
        archive.header.archive_id(),
        (1 - old_table) as u8,
        &new_table.mac_body(),
    );

    // ---- phase 1: write the complete new table to the other slot, fsync
    let target = 1 - old_table;
    let off = (SLOT_TABLE_A_OFFSET + target * SLOT_TABLE_LEN) as u64;
    write_all_at(&mut archive.file, off, &new_table.encode())?;
    sync(&mut archive.file)?;

    // Prove the fresh table actually unwraps and its MAC verifies before the
    // old table is retired.
    let mut probe_header = archive.header.clone();
    probe_header.tables[target] = new_table;
    probe_header.select_table(target);
    let probe = crate::keys::unlock(&probe_header, new_password)?;
    match &probe.dek {
        Some(d) if &**d == &*dek && probe.table_index == Some(target) => {}
        _ => {
            return Err(CoreError::structure(
                "new key table did not unwrap to the archive DEK; old table left untouched",
            ))
        }
    }

    // ---- phase 2: commit the new generation/digest (no data rewrite)
    let revoked_slots: Vec<usize> = (0..fmt::SLOT_COUNT)
        .filter(|&i| {
            i != new_idx && archive.header.tables[old_table].slots[i].is_active()
        })
        .collect();
    let mut pending_header = archive.header.clone();
    pending_header.tables[target] = new_table;
    pending_header.select_table(target);
    let saved_header = std::mem::replace(&mut archive.header, pending_header);
    if let Err(e) = archive.append_key_state_commit() {
        archive.header = saved_header;
        return Err(e);
    }

    // ---- phase 3: revoke the old table in place (only 496 B), fsync
    let mut final_header = archive.header.clone();
    final_header.tables[old_table] = SlotTable::empty();
    final_header.select_table(target);
    final_header.sync_raw();
    let old_off = (SLOT_TABLE_A_OFFSET + old_table * SLOT_TABLE_LEN) as u64;
    write_all_at(&mut archive.file, old_off, &SlotTable::empty().encode())?;
    sync(&mut archive.file)?;

    archive.header = final_header;
    archive.table_index = target;
    archive.slot_index = Some(new_idx);
    archive.keys = KeySet::V3(DerivedKeys::derive(
        &dek,
        archive.header.archive_id(),
        fmt::FORMAT_VERSION_V4,
    ));
    archive.key_state_pending = false;

    Ok(ChangePasswordReport {
        old_slot,
        new_slot: new_idx,
        revoked_slots,
        slot_generation: generation,
        dek_rotated: false,
        old_password_scope: "old password is rejected for THIS file; old copies of the \
archive remain decryptable with the old password, and the DEK is unchanged until a \
separate re-encrypting key rotation"
            .into(),
    })
}

#[derive(Debug, Clone)]
pub struct RotateDekOptions {
    pub compression_level: i32,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
}

impl Default for RotateDekOptions {
    fn default() -> Self {
        RotateDekOptions {
            compression_level: 3,
            kdf_m_cost_kib: 65_536,
            kdf_t_cost: 3,
            kdf_p_cost: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RotateDekReport {
    pub old_bytes: u64,
    pub new_bytes: u64,
    pub entries: usize,
    pub blocks: usize,
    pub bytes_reencrypted: u64,
    pub duration_ms: u128,
    pub old_password_still_opens_old_copies: bool,
}

/// Re-encrypt every live record under a fresh archive id and DEK.
///
/// This is deliberately a rebuild, not an in-place header edit: every DATA
/// block's AAD binds its physical offset, so relocation requires fresh
/// ciphertext. The original is untouched until the new file has been fully
/// authenticated, SHA-256-compared against the source, and fsynced. The temp
/// file lives beside the archive so the final rename stays on one volume.
pub fn rotate_dek(
    path: &Path,
    old_password: &[u8],
    new_password: &[u8],
    opts: &RotateDekOptions,
) -> Result<RotateDekReport> {
    rotate_dek_with(path, old_password, new_password, opts, None, None)
}

/// Productized rotation entry point with cooperative cancellation and
/// plaintext-byte progress. Cancellation is checked between data blocks; a
/// single Argon2/AEAD call is not preempted. The original archive is untouched
/// until the rebuilt file has been fully verified and atomically replaced.
pub fn rotate_dek_with(
    path: &Path,
    old_password: &[u8],
    new_password: &[u8],
    opts: &RotateDekOptions,
    cancel: Option<&crate::api::CancellationToken>,
    progress: Option<&mut dyn FnMut(u64)>,
) -> Result<RotateDekReport> {
    let started = Instant::now();
    if new_password.len() < MIN_NEW_PASSWORD_LEN || new_password.len() > MAX_PASSWORD_LEN {
        return Err(CoreError::usage(format!(
            "new password must be {MIN_NEW_PASSWORD_LEN}..={MAX_PASSWORD_LEN} bytes"
        )));
    }
    if new_password.iter().all(|&b| b == 0) {
        return Err(CoreError::usage("new password must not be all NUL bytes"));
    }
    let lock = arkps_storage::PathLock::acquire(path)?;
    // A previous rotation that crashed before replace can leave a temp file.
    // The per-archive path lock proves no other rotation is active, and the
    // random suffix makes accidental matches implausible.
    remove_stale_rotate_temps(path);
    let file = arkps_storage::open_rw_shared(path)?;
    let mut old = Archive::from_file(path, file, Some(lock), old_password, 16, true)?;
    old.require_v3_mutable()?;
    if old.header.version != fmt::FORMAT_VERSION_V4 {
        return Err(CoreError::unsupported(
            "DEK rotation requires a v4 archive; migrate this archive first",
        ));
    }
    let old_bytes = old.file_len()?;
    let needed = old_bytes
        .saturating_mul(11)
        .saturating_div(10)
        .saturating_add(64 * 1024 * 1024);
    if let Some(free) = arkps_storage::free_space(path.parent().unwrap_or_else(|| Path::new("."))) {
        if free < needed {
            return Err(CoreError::new(
                ErrorKind::DiskFull,
                format!(
                    "DEK rotation needs about {needed} bytes free for the rebuilt archive; only {free} bytes are available"
                ),
            ));
        }
    }
    let token = old.freshness_token()?;
    let live = live_index(&old.entries);

    let archive_id = arkps_crypto::random_array::<16>()?;
    let dek = arkps_crypto::random_array::<32>()?;
    let slot = new_slot(
        new_password,
        &dek,
        &archive_id,
        0,
        opts.kdf_m_cost_kib,
        opts.kdf_t_cost,
        opts.kdf_p_cost,
        fmt::FORMAT_VERSION_V4,
    )?;
    let mut slots = [KeySlot::empty(); fmt::SLOT_COUNT];
    slots[0] = slot;
    let mut header = Header::new_v4(
        old.header.block_size,
        archive_id,
        slots,
        0,
        old.header.shuffle_window,
        old.header.checkpoint_interval,
    )?;
    header.tables[0].mac =
        arkps_crypto::slot_table_mac(&dek, &archive_id, 0, &header.tables[0].mac_body());
    header.select_table(0);
    header.sync_raw();
    let keys = KeySet::V3(DerivedKeys::derive(&dek, &archive_id, fmt::FORMAT_VERSION_V4));

    let temp = rotate_temp_path(path);
    let rebuilt = crate::compact::rebuild_with(
        &mut old,
        &header,
        &keys,
        1,
        &temp,
        &live,
        opts.compression_level,
        cancel,
        progress,
    );
    let (new_bytes, blocks, plain_bytes) = match rebuilt {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
    };

    let verify = (|| -> Result<usize> {
        let mut new = Archive::open(&temp, new_password)?;
        if new.header.version != fmt::FORMAT_VERSION_V4 {
            return Err(CoreError::structure("rotated output is not v4"));
        }
        compare_archives(&mut old, &mut new)?;
        let v = new.verify(true)?;
        if v.blocks_checked != blocks {
            return Err(CoreError::structure(
                "rotated archive verified block count mismatch",
            ));
        }
        Ok(v.entries)
    })();
    let entries = match verify {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::structure(format!(
                "DEK rotation verification failed, original untouched: {e}"
            )));
        }
    };

    let now_token = old.freshness_token()?;
    if now_token != token {
        let _ = std::fs::remove_file(&temp);
        return Err(CoreError::new(
            ErrorKind::Busy,
            "archive changed during DEK rotation; rotated file discarded",
        ));
    }
    drop(old);
    // Fault-injection points for the R1 failure matrix. They abort the process
    // exactly where a crash would, without touching the original file.
    arkps_storage::fault("rotate-before-replace");
    if let Err(e) = arkps_storage::replace_file(&temp, path) {
        let _ = std::fs::remove_file(&temp);
        return Err(CoreError::io(format!(
            "atomic replace failed, original intact: {e}"
        )));
    }
    arkps_storage::fault("rotate-after-replace");
    arkps_storage::sync_parent_dir(path)?;

    // Post-replacement: the new password must open it, the old password must
    // not, and the live entry count must match.
    let check = Archive::open(path, new_password)?;
    if check.newest.body.commit_id != 1 || check.entries.len() != entries {
        return Err(CoreError::structure(
            "rotation replaced the archive but post-check identity differs",
        ));
    }
    if new_password != old_password {
        if Archive::open(path, old_password).is_ok() {
            return Err(CoreError::structure(
                "rotation replaced the archive but the old password still opens it",
            ));
        }
    }

    Ok(RotateDekReport {
        old_bytes,
        new_bytes,
        entries,
        blocks,
        bytes_reencrypted: plain_bytes,
        duration_ms: started.elapsed().as_millis(),
        old_password_still_opens_old_copies: new_password != old_password,
    })
}

fn rotate_temp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".into());
    let r = arkps_crypto::random_array::<8>().unwrap_or([0u8; 8]);
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    path.with_file_name(format!(".{name}.rotate-{hex}.tmp"))
}

/// Best-effort cleanup of rotation temps left by a crashed process. Only the
/// exact prefix derived from this archive's file name is touched, and only
/// while holding the archive path lock.
fn remove_stale_rotate_temps(path: &Path) {
    let Some(name) = path.file_name().map(|s| s.to_string_lossy().to_string()) else {
        return;
    };
    let prefix = format!(".{name}.rotate-");
    let Some(dir) = path.parent() else { return };
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for ent in rd.flatten() {
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with(&prefix) && fname.ends_with(".tmp") {
            let _ = std::fs::remove_file(ent.path());
        }
    }
}

#[derive(Debug, Clone)]
pub struct MigrateOptions {
    pub compression_level: i32,
    pub kdf_m_cost_kib: u32,
    pub kdf_t_cost: u32,
    pub kdf_p_cost: u32,
    pub replace_original: bool,
}

impl Default for MigrateOptions {
    fn default() -> Self {
        MigrateOptions {
            compression_level: 3,
            kdf_m_cost_kib: 65_536,
            kdf_t_cost: 3,
            kdf_p_cost: 1,
            replace_original: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MigrateReport {
    pub output: PathBuf,
    pub entries: usize,
    pub blocks: usize,
    pub bytes: u64,
    pub files_sha256_verified: usize,
    pub replaced: bool,
    pub backup: Option<PathBuf>,
    pub duration_ms: u128,
}

/// v2 -> v3 migration. The v2 archive is opened read-only. A new v3 file is
/// written with a fresh archive id and DEK; every live block is re-encrypted
/// and every file's plaintext SHA-256 is compared block-by-block. The original
/// is never modified unless `replace_original` is set, and then it is renamed
/// to `<name>.v2.bak` (never deleted).
pub fn migrate(
    path: &Path,
    password: &[u8],
    output: &Path,
    opts: &MigrateOptions,
) -> Result<MigrateReport> {
    let started = Instant::now();
    if path == output {
        return Err(CoreError::usage("migration output must differ from the source"));
    }
    if output.exists() {
        return Err(CoreError::usage(format!(
            "migration output already exists: {}",
            output.display()
        )));
    }
    let _lock = arkps_storage::PathLock::acquire(path)?;
    let file = arkps_storage::open_reader(path)?;
    let mut old = Archive::from_file(path, file, None, password, 16, false)?;
    if old.header.version >= fmt::FORMAT_VERSION_V4 {
        return Err(CoreError::usage(
            "migrate only accepts a v2 or v3 archive; this archive is already v4",
        ));
    }

    let archive_id = arkps_crypto::random_array::<16>()?;
    let dek = arkps_crypto::random_array::<32>()?;
    let slot = new_slot(
        password,
        &dek,
        &archive_id,
        0,
        opts.kdf_m_cost_kib,
        opts.kdf_t_cost,
        opts.kdf_p_cost,
        fmt::FORMAT_VERSION_V4,
    )?;
    let mut slots = [KeySlot::empty(); fmt::SLOT_COUNT];
    slots[0] = slot;
    let mut header = Header::new_v4(
        old.header.block_size,
        archive_id,
        slots,
        0,
        old.header.shuffle_window,
        old.header.checkpoint_interval,
    )?;
    let mac = arkps_crypto::slot_table_mac(&dek, &archive_id, 0, &header.tables[0].mac_body());
    header.tables[0].mac = mac;
    header.select_table(0);
    header.sync_raw();
    let keys = KeySet::V3(DerivedKeys::derive(&dek, &archive_id, fmt::FORMAT_VERSION_V4));
    let live = live_index(&old.entries);

    let temp = temp_output(output);
    let (bytes, blocks, _plain) = match crate::compact::rebuild_with(
        &mut old,
        &header,
        &keys,
        1,
        &temp,
        &live,
        opts.compression_level,
        None,
        None,
    ) {
        Ok(v) => v,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(e);
        }
    };

    let verify = (|| -> Result<usize> {
        let mut new = Archive::open(&temp, password)?;
        if new.header.version != fmt::FORMAT_VERSION_V4 {
            return Err(CoreError::structure("migration output is not v4"));
        }
        compare_archives(&mut old, &mut new)?;
        let v = new.verify(true)?;
        if v.blocks_checked != blocks {
            return Err(CoreError::structure("migrated block count mismatch"));
        }
        Ok(v.entries)
    })();
    let files = match verify {
        Ok(n) => n,
        Err(e) => {
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::structure(format!(
                "migration verification failed, original untouched: {e}"
            )));
        }
    };

    let mut backup = None;
    let mut replaced = false;
    if opts.replace_original {
        let bak = backup_path(path);
        if bak.exists() {
            let _ = std::fs::remove_file(&temp);
            return Err(CoreError::usage(format!(
                "backup path already exists: {}",
                bak.display()
            )));
        }
        drop(old);
        std::fs::rename(path, &bak)
            .map_err(|e| CoreError::io(format!("rename original to backup: {e}")))?;
        if let Err(e) = std::fs::rename(&temp, path) {
            let _ = std::fs::rename(&bak, path);
            return Err(CoreError::io(format!(
                "replace failed, original restored: {e}"
            )));
        }
        arkps_storage::sync_parent_dir(path)?;
        let check = Archive::open(path, password)?;
        if check.entries.len() != live.len() {
            return Err(CoreError::structure(
                "migration replaced the original but post-check entry count differs",
            ));
        }
        backup = Some(bak);
        replaced = true;
    } else {
        std::fs::rename(&temp, output)
            .map_err(|e| CoreError::io(format!("publish migration output: {e}")))?;
        arkps_storage::sync_parent_dir(output)?;
    }

    Ok(MigrateReport {
        output: if replaced { path.to_path_buf() } else { output.to_path_buf() },
        entries: live.len(),
        blocks,
        bytes,
        files_sha256_verified: files,
        replaced,
        backup,
        duration_ms: started.elapsed().as_millis(),
    })
}

fn temp_output(output: &Path) -> PathBuf {
    let name = output
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".into());
    let r = arkps_crypto::random_array::<8>().unwrap_or([0u8; 8]);
    let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
    output.with_file_name(format!(".{name}.migrate-{hex}.tmp"))
}

fn backup_path(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".v2.bak");
    PathBuf::from(s)
}

fn compare_archives(old: &mut Archive, new: &mut Archive) -> Result<()> {
    if old.entries.len() != new.entries.len() {
        return Err(CoreError::structure("migration entry count mismatch"));
    }
    for (p, oe) in old.entries.iter() {
        let ne = new
            .entries
            .get(p)
            .ok_or_else(|| CoreError::structure(format!("migration lost entry {p}")))?;
        if oe.kind != ne.kind || oe.size != ne.size {
            return Err(CoreError::structure(format!(
                "migration entry metadata differs for {p}"
            )));
        }
        if oe.kind != fmt::KIND_FILE || oe.size == 0 {
            continue;
        }
        if oe.blocks.len() != ne.blocks.len() {
            return Err(CoreError::structure(format!(
                "migration block count differs for {p}"
            )));
        }
        let old_len = old.file_len()?;
        let new_len = new.file_len()?;
        for (a, b) in oe.blocks.iter().zip(ne.blocks.iter()) {
            let da = crate::record::read_block(
                &mut old.file,
                &old.header,
                &old.keys,
                &a.id,
                a.offset,
                a.frame_len,
                old_len,
            )?;
            let db = crate::record::read_block(
                &mut new.file,
                &new.header,
                &new.keys,
                &b.id,
                b.offset,
                b.frame_len,
                new_len,
            )?;
            if arkps_crypto::sha256(&da) != arkps_crypto::sha256(&db) {
                return Err(CoreError::structure(format!(
                    "migration SHA-256 mismatch in {p}"
                )));
            }
        }
    }
    Ok(())
}


