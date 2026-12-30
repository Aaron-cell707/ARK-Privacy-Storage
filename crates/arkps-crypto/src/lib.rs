//! Cryptographic primitives for ARK-PS.
//!
//! Policy (P1): do not invent cryptography. This crate is a thin, auditable
//! adapter over reviewed crates:
//!   * Argon2id (argon2 0.6) for password-based key derivation
//!   * XChaCha20-Poly1305 (chacha20poly1305 0.11) for authenticated encryption
//!   * getrandom for OS CSPRNG
//!
//! Key material is wrapped in `Zeroizing` and never formatted or logged.

use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

/// v3 data master key and wrapped-key sizes.
pub const DEK_LEN: usize = 32;
pub const WRAPPED_DEK_LEN: usize = DEK_LEN + TAG_LEN;

/// ASCII domain separators. They are part of the wrap AAD / HKDF info, so a
/// wrapped DEK can never be replayed as a record or as another slot type.
pub const WRAP_AAD_MAGIC_V3: &[u8; 8] = b"ARKPSKW3";
pub const WRAP_AAD_MAGIC_V4: &[u8; 8] = b"ARKPSKW4";
pub const HKDF_INFO_WRAP_V3: &[u8] = b"ARKPS-v3 key-wrap";
pub const HKDF_INFO_WRAP_V4: &[u8] = b"ARKPS-v4 key-wrap";
pub const HKDF_INFO_DATA_V3: &[u8] = b"ARKPS-v3 data";
pub const HKDF_INFO_INDEX_V3: &[u8] = b"ARKPS-v3 index";
pub const HKDF_INFO_COMMIT_V3: &[u8] = b"ARKPS-v3 commit";
pub const HKDF_INFO_DATA_V4: &[u8] = b"ARKPS-v4 data";
pub const HKDF_INFO_INDEX_V4: &[u8] = b"ARKPS-v4 index";
pub const HKDF_INFO_COMMIT_V4: &[u8] = b"ARKPS-v4 commit";
pub const HKDF_INFO_SLOT_TABLE_V4: &[u8] = b"ARKPS-v4 slot-table";
pub const SLOT_TABLE_MAC_MAGIC_V4: &[u8; 16] = b"ARKPS-SLOT-MAC4\0";

/// Total KDF work a single unlock attempt may spend across all key slots.
/// A hostile header with four maximum-cost slots must not turn one `open` into
/// minutes of Argon2 and 4 GiB of RAM.
pub const KDF_TOTAL_M_MAX_KIB: u64 = 2 * 1024 * 1024;
pub const KDF_TOTAL_T_MAX: u64 = 32;

/// Hard resource ceilings for KDF parameters read from an archive header.
/// A hostile archive must not be able to make us burn unbounded CPU/RAM
/// before any authentication has happened.
pub const KDF_M_MIN_KIB: u32 = 8 * 1024;
pub const KDF_M_MAX_KIB: u32 = 1024 * 1024; // 1 GiB
pub const KDF_T_MAX: u32 = 16;
pub const KDF_P_MAX: u32 = 8;

/// Process-wide KDF work budget, in `m_cost_kib * t_cost` units, per rolling
/// 60-second window. The default 196,608 units for a 64 MiB / t=3 slot allows
/// hundreds of ordinary unlock attempts per minute, while a hostile archive
/// asking for the 2 GiB / 32-pass ceiling (67,108,864 units) is admitted at
/// most once per window. This is a local availability control; it is not a
/// password-strength reduction and does not change any on-disk parameter.
pub const KDF_PROCESS_BUDGET_UNITS: u64 = 96 * 1024 * 1024;
pub const KDF_PROCESS_BUDGET_WINDOW: Duration = Duration::from_secs(60);

struct KdfGovernor {
    window_start: Instant,
    spent_units: u64,
}

fn kdf_governor() -> &'static Mutex<KdfGovernor> {
    static GOVERNOR: OnceLock<Mutex<KdfGovernor>> = OnceLock::new();
    GOVERNOR.get_or_init(|| {
        Mutex::new(KdfGovernor {
            window_start: Instant::now(),
            spent_units: 0,
        })
    })
}

/// Serializes Argon2 executions in this process. A second unlock request waits
/// here instead of allocating a second multi-hundred-MiB arena concurrently.
static KDF_GATE: Mutex<()> = Mutex::new(());

/// Cost of one KDF invocation in the process budget's units.
pub fn kdf_cost_units(params: &KdfParams) -> u64 {
    (params.m_cost_kib as u64).saturating_mul(params.t_cost as u64)
}

fn charge_kdf(params: &KdfParams) -> Result<(), CryptoError> {
    let cost = kdf_cost_units(params);
    if cost > KDF_PROCESS_BUDGET_UNITS {
        return Err(CryptoError::Kdf(format!(
            "single KDF request ({cost} units) exceeds process budget"
        )));
    }
    let now = Instant::now();
    let mut g = kdf_governor()
        .lock()
        .map_err(|_| CryptoError::Kdf("KDF governor unavailable".into()))?;
    if now.duration_since(g.window_start) >= KDF_PROCESS_BUDGET_WINDOW {
        g.window_start = now;
        g.spent_units = 0;
    }
    if g.spent_units.saturating_add(cost) > KDF_PROCESS_BUDGET_UNITS {
        let retry = KDF_PROCESS_BUDGET_WINDOW
            .saturating_sub(now.duration_since(g.window_start))
            .as_secs();
        return Err(CryptoError::Kdf(format!(
            "process KDF budget exhausted; retry in about {retry}s"
        )));
    }
    g.spent_units += cost;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    Kdf(String),
    Random(String),
    Seal,
    Open,
    BadParams(String),
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CryptoError::Kdf(s) => write!(f, "kdf: {s}"),
            CryptoError::Random(s) => write!(f, "csprng: {s}"),
            CryptoError::Seal => write!(f, "AEAD seal failed"),
            CryptoError::Open => write!(f, "AEAD open failed"),
            CryptoError::BadParams(s) => write!(f, "kdf parameters rejected: {s}"),
        }
    }
}

impl std::error::Error for CryptoError {}

/// KDF parameters as stored in the archive header (all authenticated).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub salt: [u8; SALT_LEN],
}

impl KdfParams {
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.m_cost_kib < KDF_M_MIN_KIB || self.m_cost_kib > KDF_M_MAX_KIB {
            return Err(CryptoError::BadParams(format!(
                "m_cost {} KiB outside [{}, {}]",
                self.m_cost_kib, KDF_M_MIN_KIB, KDF_M_MAX_KIB
            )));
        }
        if self.t_cost == 0 || self.t_cost > KDF_T_MAX {
            return Err(CryptoError::BadParams(format!("t_cost {}", self.t_cost)));
        }
        if self.p_cost == 0 || self.p_cost > KDF_P_MAX {
            return Err(CryptoError::BadParams(format!("p_cost {}", self.p_cost)));
        }
        Ok(())
    }

    pub fn default_with_salt(salt: [u8; SALT_LEN]) -> Self {
        KdfParams {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
            salt,
        }
    }
}

pub fn derive_key(password: &[u8], params: &KdfParams) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    params.validate()?;
    let _gate = KDF_GATE
        .lock()
        .map_err(|_| CryptoError::Kdf("KDF gate unavailable".into()))?;
    charge_kdf(params)?;
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(KEY_LEN))
        .map_err(|e| CryptoError::Kdf(format!("{e}")))?;
    let a2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    a2.hash_password_into(password, &params.salt, key.as_mut())
        .map_err(|e| CryptoError::Kdf(format!("{e}")))?;
    Ok(key)
}

pub fn random_array<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut out = [0u8; N];
    getrandom::getrandom(&mut out).map_err(|e| CryptoError::Random(format!("{e}")))?;
    Ok(out)
}

// ---------------------------------------------------------------- v3 keys

/// Purpose-separated keys derived from the archive's data encryption key (DEK).
///
/// P1 used one Argon2 output for every record. v3 keeps a random DEK and
/// expands it with HKDF-SHA256 into three independent subkeys, so a DATA
/// ciphertext can never be opened as an INDEX/COMMIT record even if an
/// implementation mistake ever drops the record-type check.
#[derive(Clone)]
pub struct DerivedKeys {
    data: Zeroizing<[u8; KEY_LEN]>,
    index: Zeroizing<[u8; KEY_LEN]>,
    commit: Zeroizing<[u8; KEY_LEN]>,
}

impl DerivedKeys {
    pub fn derive(dek: &[u8; DEK_LEN], archive_id: &[u8; 16], format_version: u16) -> DerivedKeys {
        let (d, i, c) = if format_version >= 4 {
            (HKDF_INFO_DATA_V4, HKDF_INFO_INDEX_V4, HKDF_INFO_COMMIT_V4)
        } else {
            (HKDF_INFO_DATA_V3, HKDF_INFO_INDEX_V3, HKDF_INFO_COMMIT_V3)
        };
        DerivedKeys {
            data: hkdf32(dek, archive_id, d),
            index: hkdf32(dek, archive_id, i),
            commit: hkdf32(dek, archive_id, c),
        }
    }

    /// Record type -> subkey. Unknown types are mapped to the commit key so the
    /// caller still performs a real authentication attempt (and fails) instead
    /// of skipping crypto.
    pub fn for_record_type(&self, record_type: u8) -> &[u8; KEY_LEN] {
        match record_type {
            1 => &self.data,
            2 | 4 => &self.index,
            _ => &self.commit,
        }
    }
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// SHA-256 of a buffer. Used only for migration / restore verification, never
/// as a key derivation step.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

/// Key-encryption key (KEK): the only thing Argon2id output is used for in v3.
pub fn derive_kek(
    password: &[u8],
    params: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, CryptoError> {
    derive_key(password, params)
}

fn wrap_key(
    kek: &[u8; KEY_LEN],
    archive_id: &[u8; 16],
    slot_index: u8,
    format_version: u16,
) -> Zeroizing<[u8; KEY_LEN]> {
    let base = if format_version >= 4 {
        HKDF_INFO_WRAP_V4
    } else {
        HKDF_INFO_WRAP_V3
    };
    let mut info = Vec::with_capacity(base.len() + 1);
    info.extend_from_slice(base);
    info.push(slot_index);
    hkdf32(kek, archive_id, &info)
}

/// AAD for a wrapped DEK. It binds the archive identity, the on-disk format
/// version, the slot index and every KDF parameter that influenced the KEK, so
/// editing any of them turns the unwrap into a clean authentication failure.
pub fn wrap_aad(
    format_version: u16,
    archive_id: &[u8; 16],
    slot_index: u8,
    kdf_id: u16,
    params: &KdfParams,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(8 + 2 + 16 + 1 + 2 + 16 + 16);
    v.extend_from_slice(if format_version >= 4 {
        WRAP_AAD_MAGIC_V4
    } else {
        WRAP_AAD_MAGIC_V3
    });
    v.extend_from_slice(&format_version.to_le_bytes());
    v.extend_from_slice(archive_id);
    v.push(slot_index);
    v.extend_from_slice(&kdf_id.to_le_bytes());
    v.extend_from_slice(&params.m_cost_kib.to_le_bytes());
    v.extend_from_slice(&params.t_cost.to_le_bytes());
    v.extend_from_slice(&params.p_cost.to_le_bytes());
    v.extend_from_slice(&params.salt);
    v
}

/// Wrap a freshly generated DEK under `kek`.
pub fn wrap_dek(
    kek: &[u8; KEY_LEN],
    archive_id: &[u8; 16],
    slot_index: u8,
    kdf_id: u16,
    params: &KdfParams,
    dek: &[u8; DEK_LEN],
    format_version: u16,
) -> Result<([u8; NONCE_LEN], [u8; WRAPPED_DEK_LEN]), CryptoError> {
    let nonce = random_array::<NONCE_LEN>()?;
    let key = wrap_key(kek, archive_id, slot_index, format_version);
    let aad = wrap_aad(format_version, archive_id, slot_index, kdf_id, params);
    let sealed = seal(&key, &nonce, &aad, dek)?;
    debug_assert_eq!(sealed.len(), WRAPPED_DEK_LEN);
    let mut wrapped = [0u8; WRAPPED_DEK_LEN];
    wrapped.copy_from_slice(&sealed);
    Ok((nonce, wrapped))
}

/// Unwrap a DEK. Returns `Open` on any authentication failure; the caller must
/// report the ambiguous "wrong password or damaged key slot" state rather than
/// guessing which one it was.
pub fn unwrap_dek(
    kek: &[u8; KEY_LEN],
    archive_id: &[u8; 16],
    slot_index: u8,
    kdf_id: u16,
    params: &KdfParams,
    nonce: &[u8; NONCE_LEN],
    wrapped: &[u8; WRAPPED_DEK_LEN],
    format_version: u16,
) -> Result<Zeroizing<[u8; DEK_LEN]>, CryptoError> {
    let key = wrap_key(kek, archive_id, slot_index, format_version);
    let aad = wrap_aad(format_version, archive_id, slot_index, kdf_id, params);
    let plain = Zeroizing::new(open(&key, nonce, &aad, wrapped)?);
    if plain.len() != DEK_LEN {
        return Err(CryptoError::Open);
    }
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    dek.copy_from_slice(&plain);
    Ok(dek)
}

/// v4 slot-table MAC. `body` is the 464-byte table body excluding the MAC field
/// (state/reserved/generation/slots). It binds the archive id, table slot
/// (A/B), and the complete table contents under a DEK-derived key. Without the
/// DEK an attacker cannot produce a table that unlocks, and a transplanted
/// table from another archive or the other table slot fails.
pub fn slot_table_mac(
    dek: &[u8; DEK_LEN],
    archive_id: &[u8; 16],
    table_index: u8,
    body: &[u8],
) -> [u8; 32] {
    let key = hkdf32(dek, archive_id, HKDF_INFO_SLOT_TABLE_V4);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref())
        .expect("HMAC-SHA256 accepts any key length");
    mac.update(SLOT_TABLE_MAC_MAGIC_V4);
    mac.update(&archive_id[..]);
    mac.update(&[table_index]);
    mac.update(body);
    mac.finalize().into_bytes().into()
}

/// Canonical additional authenticated data.
///
/// ```text
/// header_prefix (96 B, the authenticated v4 header prefix) || record_type (1) || flags (1) ||
/// ciphertext_len (8, LE) || context (16) || frame_offset (8, LE)
/// ```
///
/// `context` is the random block id for DATA records and all-zero for
/// INDEX/COMMIT records. Binding the physical frame offset makes relocation
/// detectable; binding the block id makes block swaps detectable; binding the
/// header prefix makes any header edit detectable.
pub fn build_aad(
    header_prefix: &[u8],
    record_type: u8,
    flags: u8,
    ciphertext_len: u64,
    context: &[u8; 16],
    frame_offset: u64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(header_prefix.len() + 34);
    v.extend_from_slice(header_prefix);
    v.push(record_type);
    v.push(flags);
    v.extend_from_slice(&ciphertext_len.to_le_bytes());
    v.extend_from_slice(context);
    v.extend_from_slice(&frame_offset.to_le_bytes());
    v
}

pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Seal)
}

pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < TAG_LEN {
        return Err(CryptoError::Open);
    }
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    cipher
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad,
            },
        )
        .map_err(|_| CryptoError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aad_layout_is_stable() {
        let hdr = [7u8; 104];
        let aad = build_aad(&hdr, 1, 2, 3, &[9u8; 16], 4);
        assert_eq!(aad.len(), 104 + 34);
        assert_eq!(&aad[104..105], &[1]);
        assert_eq!(&aad[105..106], &[2]);
        assert_eq!(&aad[106..114], &3u64.to_le_bytes());
    }

    #[test]
    fn seal_open_roundtrip_and_tamper() {
        let key = [5u8; 32];
        let nonce = [6u8; 24];
        let aad = b"aad";
        let ct = seal(&key, &nonce, aad, b"hello").unwrap();
        assert_eq!(open(&key, &nonce, aad, &ct).unwrap(), b"hello");
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(open(&key, &nonce, aad, &bad).is_err());
        assert!(open(&key, &nonce, b"other", &ct).is_err());
    }

    #[test]
    fn kdf_rejects_hostile_params() {
        let p = KdfParams {
            m_cost_kib: 4 * 1024 * 1024,
            t_cost: 3,
            p_cost: 1,
            salt: [0u8; 16],
        };
        assert!(p.validate().is_err());
    }

    fn small_kdf() -> KdfParams {
        KdfParams {
            m_cost_kib: 8 * 1024,
            t_cost: 1,
            p_cost: 1,
            salt: [3u8; 16],
        }
    }

    fn kdf_test_guard() -> std::sync::MutexGuard<'static, ()> {
        static L: Mutex<()> = Mutex::new(());
        L.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn dek_wrap_roundtrip_and_bindings() {
        let _g = kdf_test_guard();
        {
            let mut g = kdf_governor().lock().unwrap();
            g.window_start = Instant::now();
            g.spent_units = 0;
        }
        let pw = b"correct horse battery staple";
        let params = small_kdf();
        let kek = derive_kek(pw, &params).unwrap();
        let aid = [9u8; 16];
        let dek = [7u8; DEK_LEN];
        let (nonce, wrapped) = wrap_dek(&kek, &aid, 1, 1, &params, &dek, 4).unwrap();
        let got = unwrap_dek(&kek, &aid, 1, 1, &params, &nonce, &wrapped, 4).unwrap();
        assert_eq!(&*got, &dek);

        // wrong slot index, archive id, KDF parameter and password all fail
        assert!(unwrap_dek(&kek, &aid, 2, 1, &params, &nonce, &wrapped, 4).is_err());
        assert!(unwrap_dek(&kek, &[8u8; 16], 1, 1, &params, &nonce, &wrapped, 4).is_err());
        let mut p2 = params;
        p2.t_cost = 2;
        assert!(unwrap_dek(&kek, &aid, 1, 1, &p2, &nonce, &wrapped, 4).is_err());
        let wrong = derive_kek(b"wrong", &params).unwrap();
        assert!(unwrap_dek(&wrong, &aid, 1, 1, &params, &nonce, &wrapped, 4).is_err());
        assert!(unwrap_dek(&kek, &aid, 1, 1, &params, &nonce, &wrapped, 3).is_err());

        let mut flipped = wrapped;
        flipped[0] ^= 1;
        assert!(unwrap_dek(&kek, &aid, 1, 1, &params, &nonce, &flipped, 4).is_err());
    }

    #[test]
    fn kdf_cost_units_are_memory_times_passes() {
        let p = KdfParams {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
            salt: [0u8; 16],
        };
        assert_eq!(kdf_cost_units(&p), 196_608);
        // One full 2 GiB / 32-pass aggregate unlock fits the window; a second
        // identical unlock inside the same minute does not.
        let max_unlock = KDF_TOTAL_M_MAX_KIB * KDF_TOTAL_T_MAX;
        assert!(max_unlock <= KDF_PROCESS_BUDGET_UNITS);
        assert!(max_unlock * 2 > KDF_PROCESS_BUDGET_UNITS);
    }

    #[test]
    fn process_budget_rejects_repeated_full_cost_unlocks() {
        let _g = kdf_test_guard();
        {
            let mut g = kdf_governor().lock().unwrap();
            g.window_start = Instant::now();
            g.spent_units = 0;
        }
        let p = KdfParams {
            m_cost_kib: KDF_M_MAX_KIB,
            t_cost: KDF_T_MAX,
            p_cost: 1,
            salt: [0u8; 16],
        };
        assert_eq!(kdf_cost_units(&p), 16 * 1024 * 1024);
        for i in 0..6 {
            assert!(charge_kdf(&p).is_ok(), "attempt {i} should fit");
        }
        assert!(charge_kdf(&p).is_err(), "seventh full-cost attempt must be refused");
    }

    #[test]
    fn purpose_keys_are_independent() {
        let dek = [4u8; DEK_LEN];
        let k = DerivedKeys::derive(&dek, &[1u8; 16], 4);
        assert_ne!(k.for_record_type(1), k.for_record_type(2));
        assert_ne!(k.for_record_type(2), k.for_record_type(3));
        let ct = seal(k.for_record_type(1), &[0u8; 24], b"a", b"data").unwrap();
        assert!(open(k.for_record_type(2), &[0u8; 24], b"a", &ct).is_err());
    }
}
