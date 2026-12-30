//! Key material for an opened archive.
//!
//! v2 derives one key from the password and uses it for every record.
//! v3 unwraps a random DEK from a password slot and expands it into
//! purpose-separated subkeys (data / index / commit). Both variants are kept
//! behind [`KeySet`] so the record layer never branches on format version.

use arkps_crypto::{self, DerivedKeys, KdfParams, KEY_LEN};
use arkps_format::{
    Header, KeySlot, FORMAT_VERSION_V2, FORMAT_VERSION_V3, FORMAT_VERSION_V4, KDF_ID_ARGON2ID,
    SLOT_STATE_ACTIVE, TABLE_STATE_VALID,
};
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

#[derive(Clone)]
pub(crate) enum KeySet {
    V2(Zeroizing<[u8; KEY_LEN]>),
    V3(DerivedKeys),
}

impl KeySet {
    pub(crate) fn for_record_type(&self, record_type: u8) -> &[u8; KEY_LEN] {
        match self {
            KeySet::V2(k) => k,
            KeySet::V3(k) => k.for_record_type(record_type),
        }
    }
}

/// Result of a successful unlock.
pub(crate) struct Unlocked {
    pub keys: KeySet,
    /// Present for v3/v4 only. Needed to re-wrap on password change, never logged.
    pub dek: Option<Zeroizing<[u8; arkps_crypto::DEK_LEN]>>,
    pub slot_index: Option<usize>,
    /// v4: which of the two key tables was selected.
    pub table_index: Option<usize>,
    /// v4: table generation and full-table SHA-256. The caller must match these
    /// against the newest authenticated COMMIT before trusting the table.
    pub generation: u64,
    pub table_digest: Option<[u8; 32]>,
}

/// Derive/decrypt the archive keys.
///
/// v3 tries every active slot, starting with the header's active-slot hint.
/// Each slot is independently authenticated, so a corrupted slot simply fails
/// and the next one is tried. If every slot fails we report the ambiguous
/// authentication state: the caller must not claim "wrong password" or
/// "tampered slot" with certainty.
pub(crate) fn unlock(header: &Header, password: &[u8]) -> Result<Unlocked> {
    let mut all = unlock_all(header, password)?;
    if all.is_empty() {
        return Err(CoreError::auth("no key state could be unlocked"));
    }
    Ok(all.remove(0))
}

/// Every key state the password can open, highest generation first. For v4 the
/// caller must still match the selected table against the newest authenticated
/// COMMIT; a higher-generation table written by an interrupted password change
/// is not authoritative on its own.
pub(crate) fn unlock_all(header: &Header, password: &[u8]) -> Result<Vec<Unlocked>> {
    match header.version {
        FORMAT_VERSION_V2 => {
            let kdf = header.v2_kdf()?;
            let key = arkps_crypto::derive_key(password, &kdf)?;
            Ok(vec![Unlocked {
                keys: KeySet::V2(key),
                dek: None,
                slot_index: None,
                table_index: None,
                generation: 0,
                table_digest: None,
            }])
        }
        FORMAT_VERSION_V3 => {
            let mut order: Vec<usize> = header
                .slots
                .iter()
                .enumerate()
                .filter(|(_, s)| s.is_active())
                .map(|(i, _)| i)
                .collect();
            if (header.active_slot as usize) < header.slots.len() {
                order.sort_by_key(|&i| if i == header.active_slot as usize { 0 } else { 1 });
            }
            let mut tried = 0usize;
            for i in order {
                let slot: KeySlot = header.slots[i];
                if slot.kdf_id != KDF_ID_ARGON2ID {
                    continue;
                }
                tried += 1;
                let kek = match arkps_crypto::derive_kek(password, &slot.kdf) {
                    Ok(k) => k,
                    Err(_) => continue,
                };
                match arkps_crypto::unwrap_dek(
                    &kek,
                    header.archive_id(),
                    i as u8,
                    slot.kdf_id,
                    &slot.kdf,
                    &slot.nonce,
                    &slot.wrapped_dek,
                    FORMAT_VERSION_V3,
                ) {
                    Ok(dek) => {
                        let keys = DerivedKeys::derive(&dek, header.archive_id(), FORMAT_VERSION_V3);
                        return Ok(vec![Unlocked {
                            keys: KeySet::V3(keys),
                            dek: Some(dek),
                            slot_index: Some(i),
                            table_index: None,
                            generation: 0,
                            table_digest: None,
                        }]);
                    }
                    Err(arkps_crypto::CryptoError::Open) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            if tried == 0 {
                return Err(CoreError::structure(
                    "v3 archive has no usable key slot (all slots rejected structurally)",
                ));
            }
            Err(CoreError::auth(
                "key slot authentication failed: wrong password or damaged key slot",
            ))
        }
        FORMAT_VERSION_V4 => unlock_v4_all(header, password),
        other => Err(CoreError::unsupported(format!(
            "unsupported archive format version {other}"
        ))),
    }
}

/// v4 tries both MAC-protected tables, highest generation first. A table only
/// becomes a candidate after its slot unwraps *and* its MAC verifies under the
/// recovered DEK. Authority is decided later by matching the candidate's
/// generation/digest against the newest authenticated COMMIT.
fn unlock_v4_all(header: &Header, password: &[u8]) -> Result<Vec<Unlocked>> {
    let mut order: Vec<usize> = (0..header.tables.len())
        .filter(|&i| header.tables[i].state == TABLE_STATE_VALID)
        .collect();
    order.sort_by_key(|&i| std::cmp::Reverse(header.tables[i].generation));

    let mut out: Vec<Unlocked> = Vec::new();
    let mut unwrapped_but_mac_bad = false;
    let mut tried = 0usize;

    for ti in order {
        let table = header.tables[ti];
        let mut slot_order: Vec<usize> = table
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.state == SLOT_STATE_ACTIVE)
            .map(|(i, _)| i)
            .collect();
        slot_order.sort_by_key(|&i| if i == table.active_slot as usize { 0 } else { 1 });
        for si in slot_order {
            let slot = table.slots[si];
            if slot.kdf_id != KDF_ID_ARGON2ID {
                continue;
            }
            tried += 1;
            let kek = match arkps_crypto::derive_kek(password, &slot.kdf) {
                Ok(k) => k,
                Err(_) => continue,
            };
            let dek = match arkps_crypto::unwrap_dek(
                &kek,
                header.archive_id(),
                si as u8,
                slot.kdf_id,
                &slot.kdf,
                &slot.nonce,
                &slot.wrapped_dek,
                FORMAT_VERSION_V4,
            ) {
                Ok(d) => d,
                Err(arkps_crypto::CryptoError::Open) => continue,
                Err(e) => return Err(e.into()),
            };
            let want = table.mac;
            let got = arkps_crypto::slot_table_mac(&dek, header.archive_id(), ti as u8, &table.mac_body());
            if got != want {
                unwrapped_but_mac_bad = true;
                continue;
            }
            let keys = DerivedKeys::derive(&dek, header.archive_id(), FORMAT_VERSION_V4);
            out.push(Unlocked {
                keys: KeySet::V3(keys),
                dek: Some(dek),
                slot_index: Some(si),
                table_index: Some(ti),
                generation: table.generation,
                table_digest: Some(header.table_digest(ti)),
            });
            break;
        }
    }

    if out.is_empty() {
        if tried == 0 {
            return Err(CoreError::structure(
                "v4 archive has no usable key table (all tables rejected structurally)",
            ));
        }
        if unwrapped_but_mac_bad {
            return Err(CoreError::auth(
                "key table authentication failed: the slot table was modified or is damaged",
            ));
        }
        return Err(CoreError::auth(
            "key slot authentication failed: wrong password or damaged key slot",
        ));
    }

    Ok(out)
}

/// Default KDF parameters for a new password slot.
pub(crate) fn new_slot(
    password: &[u8],
    dek: &[u8; arkps_crypto::DEK_LEN],
    archive_id: &[u8; 16],
    slot_index: u8,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    format_version: u16,
) -> Result<KeySlot> {
    let salt: [u8; arkps_crypto::SALT_LEN] = arkps_crypto::random_array()?;
    let params = KdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
        salt,
    };
    params.validate()?;
    let kek = arkps_crypto::derive_kek(password, &params)?;
    let (nonce, wrapped_dek) = arkps_crypto::wrap_dek(
        &kek,
        archive_id,
        slot_index,
        KDF_ID_ARGON2ID,
        &params,
        dek,
        format_version,
    )?;
    Ok(KeySlot {
        state: arkps_format::SLOT_STATE_ACTIVE,
        kdf_id: KDF_ID_ARGON2ID,
        kdf: params,
        nonce,
        wrapped_dek,
        flags: 0,
    })
}
