//! ARK-PS archive format (candidate ARK-PS 1.x, on-disk `format_version = 2`).
//!
//! This crate owns *layout only*: field encoding, bounds checks and path rules.
//! It never touches a key or a file handle, which keeps the parser testable in
//! isolation and keeps crypto policy in `arkps-crypto`.
//!
//! Layout summary
//! ```text
//! [Header 128 B]                      plaintext, first 104 B authenticated
//! [Record]*                           DATA(1) / INDEX_DELTA(2) / COMMIT(3) / INDEX_FULL(4)
//! [CommitTrailer 48 B]                plaintext discovery hint, CRC-32
//! ```
//! A commit unit is `[data...][index][commit][trailer]`. Appends only ever add
//! bytes at EOF. The trailer is a hint, never a trust root.

use arkps_crypto::KdfParams;

pub const MAGIC_V2: &[u8; 8] = b"ARKPS2\0\0";
pub const MAGIC_V3: &[u8; 8] = b"ARKPS3\0\0";
pub const MAGIC_V4: &[u8; 8] = b"ARKPS4\0\0";
pub const MAGIC: &[u8; 8] = MAGIC_V4;
pub const FORMAT_VERSION_V2: u16 = 2;
pub const FORMAT_VERSION_V3: u16 = 3;
pub const FORMAT_VERSION_V4: u16 = 4;
pub const FORMAT_VERSION: u16 = FORMAT_VERSION_V4;
pub const SUITE_XCHACHA_ARGON2_ZSTD: u16 = 1;

pub const HEADER_V2_LEN: usize = 128;
pub const HEADER_V3_LEN: usize = 576;
pub const HEADER_V4_LEN: usize = 1088;
pub const HEADER_LEN: usize = HEADER_V4_LEN;
/// Bytes of the v2 header covered by every record's AAD.
pub const AUTH_HEADER_V2_LEN: usize = 104;
/// Bytes of the v3/v4 core header covered by every record's AAD. The key-slot
/// tables start at this offset, so changing a password never touches a byte
/// that any DATA / INDEX / COMMIT record authenticates.
pub const AUTH_HEADER_V3_LEN: usize = 96;
pub const AUTH_HEADER_V4_LEN: usize = 96;
pub const AUTH_HEADER_LEN: usize = AUTH_HEADER_V4_LEN;
pub const REC_HDR_LEN: usize = 34;
pub const TAG_LEN: usize = 16;
pub const TRAILER_LEN: usize = 48;
pub const REC_OVERHEAD: usize = REC_HDR_LEN + TAG_LEN;

pub const SLOT_COUNT: usize = 4;
pub const SLOT_LEN: usize = 112;
pub const SLOT_TABLE_COUNT: usize = 2;
/// v4 slot table: state/active header (8) + generation (8) + MAC (32) +
/// four 112-byte slots. A/B tables live at 96 and 592; the header is 1088 B.
pub const SLOT_TABLE_LEN: usize = 496;
pub const SLOT_TABLE_A_OFFSET: usize = AUTH_HEADER_V4_LEN;
pub const SLOT_TABLE_B_OFFSET: usize = SLOT_TABLE_A_OFFSET + SLOT_TABLE_LEN;
pub const SLOT_TABLE_ACTIVE_OFFSET: usize = 1;
pub const SLOT_TABLE_GENERATION_OFFSET: usize = 8;
pub const SLOT_TABLE_MAC_OFFSET: usize = 16;
pub const SLOT_TABLE_SLOTS_OFFSET: usize = 48;
pub const SLOT_TABLE_BODY_LEN: usize = SLOT_TABLE_LEN - 32;

/// v3 single-table offsets, retained for read-only v3 parsing.
pub const SLOT_META_OFFSET: usize = AUTH_HEADER_V3_LEN;
pub const ACTIVE_SLOT_OFFSET: usize = SLOT_META_OFFSET;
pub const SLOT_GENERATION_OFFSET: usize = SLOT_META_OFFSET + 8;
pub const SLOT_TABLE_OFFSET: usize = SLOT_META_OFFSET + 16;
pub const SLOT_TABLE_LEN_V3: usize = SLOT_COUNT * SLOT_LEN;
pub const KDF_ID_ARGON2ID: u16 = 1;
pub const SLOT_STATE_EMPTY: u8 = 0;
pub const SLOT_STATE_ACTIVE: u8 = 1;
pub const TABLE_STATE_EMPTY: u8 = 0;
pub const TABLE_STATE_VALID: u8 = 1;

pub const TRAILER_MAGIC: &[u8; 4] = b"CMT4";
pub const TRAILER_MAGIC_V3: &[u8; 4] = b"CMT3";
pub const TRAILER_MAGIC_V2: &[u8; 4] = b"CMT2";
pub const COMMIT_MAGIC: &[u8; 8] = b"CMT4\0\0\0\0";
pub const COMMIT_MAGIC_V3: &[u8; 8] = b"CMT3\0\0\0\0";
pub const COMMIT_MAGIC_V2: &[u8; 8] = b"CMT2\0\0\0\0";
pub const INDEX_MAGIC: &[u8; 4] = b"IDX4";
pub const INDEX_MAGIC_V3: &[u8; 4] = b"IDX3";
pub const INDEX_MAGIC_V2: &[u8; 4] = b"IDX2";

pub const R_DATA: u8 = 1;
pub const R_INDEX_DELTA: u8 = 2;
pub const R_COMMIT: u8 = 3;
pub const R_INDEX_FULL: u8 = 4;

pub const FLAG_ZSTD: u8 = 0x01;

pub const KIND_FILE: u8 = 0;
pub const KIND_DIR: u8 = 1;
pub const KIND_TOMBSTONE: u8 = 2;

pub const MIN_BLOCK_SIZE: u32 = 4 * 1024;
pub const MAX_BLOCK_SIZE: u32 = 64 * 1024 * 1024;
pub const MAX_SHUFFLE_WINDOW: u32 = 4096;
pub const MAX_CHECKPOINT_INTERVAL: u32 = 4096;

/// Parser resource ceilings. Every one of these is enforced before allocation.
pub const MAX_INDEX_ENTRIES: u32 = 5_000_000;
pub const MAX_PATH_LEN: usize = 4096;
pub const MAX_BLOCKS_PER_ENTRY: u32 = 1_000_000;
pub const MAX_TOTAL_BLOCKS: u64 = 50_000_000;
pub const MAX_INDEX_SEGMENTS: u32 = 65_536;
pub const MAX_INDEX_PLAINTEXT: usize = 512 * 1024 * 1024;
pub const MAX_COMMIT_PLAINTEXT: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormatError {
    BadMagic,
    UnsupportedVersion(u16),
    UnsupportedSuite(u16),
    OutOfRange(String),
    Truncated(&'static str),
    BadUtf8,
    BadPath(String),
    BadMagicInPayload(&'static str),
    Checksum,
}

impl std::fmt::Display for FormatError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FormatError::BadMagic => write!(f, "not an ARK-PS archive (bad magic)"),
            FormatError::UnsupportedVersion(v) => write!(f, "unsupported format version {v}"),
            FormatError::UnsupportedSuite(s) => write!(f, "unsupported crypto suite {s}"),
            FormatError::OutOfRange(s) => write!(f, "field out of range: {s}"),
            FormatError::Truncated(s) => write!(f, "truncated: {s}"),
            FormatError::BadUtf8 => write!(f, "string is not valid UTF-8"),
            FormatError::BadPath(s) => write!(f, "unsafe archive path: {s}"),
            FormatError::BadMagicInPayload(s) => write!(f, "bad payload magic: {s}"),
            FormatError::Checksum => write!(f, "checksum mismatch"),
        }
    }
}

impl std::error::Error for FormatError {}

pub fn rd_u16(b: &[u8], o: usize) -> Result<u16, FormatError> {
    b.get(o..o + 2)
        .map(|s| u16::from_le_bytes(s.try_into().unwrap()))
        .ok_or(FormatError::Truncated("u16"))
}
pub fn rd_u32(b: &[u8], o: usize) -> Result<u32, FormatError> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes(s.try_into().unwrap()))
        .ok_or(FormatError::Truncated("u32"))
}
pub fn rd_u64(b: &[u8], o: usize) -> Result<u64, FormatError> {
    b.get(o..o + 8)
        .map(|s| u64::from_le_bytes(s.try_into().unwrap()))
        .ok_or(FormatError::Truncated("u64"))
}

pub fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// ------------------------------------------------------------------ header

/// One password slot. A slot holds everything needed to derive a KEK and
/// unwrap the archive's DEK, but never the DEK itself in plaintext.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeySlot {
    pub state: u8,
    pub kdf_id: u16,
    pub kdf: KdfParams,
    pub nonce: [u8; 24],
    pub wrapped_dek: [u8; 48],
    pub flags: u32,
}

impl std::fmt::Debug for KeySlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeySlot")
            .field("state", &self.state)
            .field("kdf_id", &self.kdf_id)
            .field("m_cost_kib", &self.kdf.m_cost_kib)
            .field("t_cost", &self.kdf.t_cost)
            .field("p_cost", &self.kdf.p_cost)
            .finish_non_exhaustive()
    }
}

impl KeySlot {
    pub fn empty() -> KeySlot {
        KeySlot {
            state: SLOT_STATE_EMPTY,
            kdf_id: KDF_ID_ARGON2ID,
            kdf: KdfParams {
                m_cost_kib: 65_536,
                t_cost: 3,
                p_cost: 1,
                salt: [0u8; 16],
            },
            nonce: [0u8; 24],
            wrapped_dek: [0u8; 48],
            flags: 0,
        }
    }

    pub fn is_active(&self) -> bool {
        self.state == SLOT_STATE_ACTIVE
    }

    pub fn encode(&self) -> [u8; SLOT_LEN] {
        if self.state == SLOT_STATE_EMPTY {
            return [0u8; SLOT_LEN];
        }
        let mut b = [0u8; SLOT_LEN];
        b[0] = 1; // slot format
        b[1] = self.state;
        b[2..4].copy_from_slice(&self.kdf_id.to_le_bytes());
        b[4..8].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        b[8..12].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        b[12..16].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        b[16..32].copy_from_slice(&self.kdf.salt);
        b[32..56].copy_from_slice(&self.nonce);
        b[56..104].copy_from_slice(&self.wrapped_dek);
        b[104..108].copy_from_slice(&self.flags.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Result<KeySlot, FormatError> {
        if b.len() != SLOT_LEN {
            return Err(FormatError::Truncated("key slot"));
        }
        if b.iter().all(|&x| x == 0) {
            return Ok(KeySlot::empty());
        }
        if b[0] != 1 {
            return Err(FormatError::OutOfRange(format!(
                "key slot format {}",
                b[0]
            )));
        }
        let state = b[1];
        if state != SLOT_STATE_ACTIVE {
            return Err(FormatError::OutOfRange(format!("key slot state {state}")));
        }
        let kdf_id = rd_u16(b, 2)?;
        if kdf_id != KDF_ID_ARGON2ID {
            return Err(FormatError::UnsupportedSuite(kdf_id));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&b[16..32]);
        let kdf = KdfParams {
            m_cost_kib: rd_u32(b, 4)?,
            t_cost: rd_u32(b, 8)?,
            p_cost: rd_u32(b, 12)?,
            salt,
        };
        kdf.validate()
            .map_err(|e| FormatError::OutOfRange(e.to_string()))?;
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&b[32..56]);
        let mut wrapped_dek = [0u8; 48];
        wrapped_dek.copy_from_slice(&b[56..104]);
        if wrapped_dek.iter().all(|&x| x == 0) {
            return Err(FormatError::OutOfRange("empty wrapped DEK".into()));
        }
        let flags = rd_u32(b, 104)?;
        if flags != 0 || rd_u32(b, 108)? != 0 {
            return Err(FormatError::OutOfRange(
                "key slot flags/reserved must be 0".into(),
            ));
        }
        Ok(KeySlot {
            state,
            kdf_id,
            kdf,
            nonce,
            wrapped_dek,
            flags,
        })
    }
}

/// One v4 key table. Two independent tables (A/B) allow a password change to
/// stage a complete, MAC'd table while the other table remains a valid rollback
/// point. Open picks the highest generation whose MAC verifies under the DEK.
#[derive(Clone, Copy)]
pub struct SlotTable {
    pub state: u8,
    pub active_slot: u8,
    pub generation: u64,
    pub mac: [u8; 32],
    pub slots: [KeySlot; SLOT_COUNT],
}

impl std::fmt::Debug for SlotTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlotTable")
            .field("state", &self.state)
            .field("active_slot", &self.active_slot)
            .field("generation", &self.generation)
            .field("active_slots", &self.slots.iter().filter(|s| s.is_active()).count())
            .finish_non_exhaustive()
    }
}

impl SlotTable {
    pub fn empty() -> SlotTable {
        SlotTable {
            state: TABLE_STATE_EMPTY,
            active_slot: 0,
            generation: 0,
            mac: [0u8; 32],
            slots: [KeySlot::empty(); SLOT_COUNT],
        }
    }

    pub fn is_valid(&self) -> bool {
        self.state == TABLE_STATE_VALID
    }

    /// Table bytes excluding the 32-byte MAC field. This is the exact input to
    /// the v4 slot-table MAC.
    pub fn mac_body(&self) -> [u8; SLOT_TABLE_BODY_LEN] {
        let mut b = [0u8; SLOT_TABLE_BODY_LEN];
        b[0] = self.state;
        b[SLOT_TABLE_ACTIVE_OFFSET] = self.active_slot;
        b[SLOT_TABLE_GENERATION_OFFSET..SLOT_TABLE_GENERATION_OFFSET + 8]
            .copy_from_slice(&self.generation.to_le_bytes());
        let slot_base = SLOT_TABLE_SLOTS_OFFSET - 32;
        for (i, s) in self.slots.iter().enumerate() {
            let o = slot_base + i * SLOT_LEN;
            b[o..o + SLOT_LEN].copy_from_slice(&s.encode());
        }
        b
    }

    pub fn encode(&self) -> [u8; SLOT_TABLE_LEN] {
        let mut b = [0u8; SLOT_TABLE_LEN];
        if self.state == TABLE_STATE_EMPTY {
            return b;
        }
        b[0] = self.state;
        b[SLOT_TABLE_ACTIVE_OFFSET] = self.active_slot;
        b[SLOT_TABLE_GENERATION_OFFSET..SLOT_TABLE_GENERATION_OFFSET + 8]
            .copy_from_slice(&self.generation.to_le_bytes());
        b[SLOT_TABLE_MAC_OFFSET..SLOT_TABLE_MAC_OFFSET + 32].copy_from_slice(&self.mac);
        for (i, s) in self.slots.iter().enumerate() {
            let o = SLOT_TABLE_SLOTS_OFFSET + i * SLOT_LEN;
            b[o..o + SLOT_LEN].copy_from_slice(&s.encode());
        }
        b
    }

    pub fn decode(b: &[u8]) -> Result<SlotTable, FormatError> {
        if b.len() != SLOT_TABLE_LEN {
            return Err(FormatError::Truncated("slot table"));
        }
        if b.iter().all(|&x| x == 0) {
            return Ok(SlotTable::empty());
        }
        if b[0] != TABLE_STATE_VALID {
            return Err(FormatError::OutOfRange(format!("slot table state {}", b[0])));
        }
        if b[2..8].iter().any(|&x| x != 0) {
            return Err(FormatError::OutOfRange("slot table reserved bytes".into()));
        }
        let active_slot = b[SLOT_TABLE_ACTIVE_OFFSET];
        if (active_slot as usize) >= SLOT_COUNT {
            return Err(FormatError::OutOfRange(format!("table active_slot {active_slot}")));
        }
        let mut slots = [KeySlot::empty(); SLOT_COUNT];
        for (i, s) in slots.iter_mut().enumerate() {
            let o = SLOT_TABLE_SLOTS_OFFSET + i * SLOT_LEN;
            *s = KeySlot::decode(&b[o..o + SLOT_LEN])?;
        }
        if !slots.iter().any(|s| s.is_active()) {
            return Err(FormatError::OutOfRange("slot table has no active slot".into()));
        }
        if !slots[active_slot as usize].is_active() {
            return Err(FormatError::OutOfRange(
                "slot table active_slot does not point at an active slot".into(),
            ));
        }
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&b[SLOT_TABLE_MAC_OFFSET..SLOT_TABLE_MAC_OFFSET + 32]);
        let t = SlotTable {
            state: TABLE_STATE_VALID,
            active_slot,
            generation: rd_u64(b, SLOT_TABLE_GENERATION_OFFSET)?,
            mac,
            slots,
        };
        t.validate()?;
        Ok(t)
    }

    fn validate(&self) -> Result<(), FormatError> {
        if self.state == TABLE_STATE_EMPTY {
            return Ok(());
        }
        if self.state != TABLE_STATE_VALID {
            return Err(FormatError::OutOfRange(format!("slot table state {}", self.state)));
        }
        if (self.active_slot as usize) >= SLOT_COUNT {
            return Err(FormatError::OutOfRange("table active_slot".into()));
        }
        if !self.slots[self.active_slot as usize].is_active() {
            return Err(FormatError::OutOfRange("table active slot missing".into()));
        }
        let mut total_m = 0u64;
        let mut total_t = 0u64;
        for s in self.slots.iter().filter(|s| s.is_active()) {
            s.kdf
                .validate()
                .map_err(|e| FormatError::OutOfRange(e.to_string()))?;
            if s.wrapped_dek.iter().all(|&x| x == 0) {
                return Err(FormatError::OutOfRange("active slot without wrap".into()));
            }
            total_m += s.kdf.m_cost_kib as u64;
            total_t += s.kdf.t_cost as u64;
        }
        if total_m > arkps_crypto::KDF_TOTAL_M_MAX_KIB
            || total_t > arkps_crypto::KDF_TOTAL_T_MAX
        {
            return Err(FormatError::OutOfRange(
                "aggregate KDF cost of slot table is too high".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Header {
    pub version: u16,
    pub suite: u16,
    pub block_size: u32,
    pub archive_id: [u8; 16],
    pub shuffle_window: u32,
    pub checkpoint_interval: u32,
    pub header_flags: u32,
    /// Selected table's slots (v3: the single table).
    pub slots: [KeySlot; SLOT_COUNT],
    pub active_slot: u8,
    pub slot_generation: u64,
    /// v4 only: both key tables plus the selected index.
    pub tables: [SlotTable; SLOT_TABLE_COUNT],
    pub active_table: usize,
    /// v2 only: the Argon2 parameters stored at 32..60.
    v2_kdf_params: Option<KdfParams>,
    raw: Vec<u8>,
}

impl std::fmt::Debug for Header {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Header")
            .field("version", &self.version)
            .field("suite", &self.suite)
            .field("block_size", &self.block_size)
            .field("archive_id", &hex16(&self.archive_id))
            .field("shuffle_window", &self.shuffle_window)
            .field("checkpoint_interval", &self.checkpoint_interval)
            .field("header_flags", &self.header_flags)
            .field("active_slots", &self.slots.iter().filter(|s| s.is_active()).count())
            .field("slot_generation", &self.slot_generation)
            .field("active_table", &self.active_table)
            .finish_non_exhaustive()
    }
}

impl Header {
    #[allow(clippy::too_many_arguments)]
    pub fn new_v2(
        block_size: u32,
        archive_id: [u8; 16],
        salt: [u8; 16],
        shuffle_window: u32,
        checkpoint_interval: u32,
        m_cost_kib: u32,
        t_cost: u32,
        p_cost: u32,
    ) -> Result<Header, FormatError> {
        let h = Header {
            version: FORMAT_VERSION_V2,
            suite: SUITE_XCHACHA_ARGON2_ZSTD,
            block_size,
            archive_id,
            shuffle_window,
            checkpoint_interval,
            header_flags: 0,
            slots: [KeySlot::empty(); SLOT_COUNT],
            active_slot: 0,
            slot_generation: 0,
            tables: [SlotTable::empty(); SLOT_TABLE_COUNT],
            active_table: 0,
            v2_kdf_params: Some(KdfParams {
                m_cost_kib,
                t_cost,
                p_cost,
                salt,
            }),
            raw: Vec::new(),
        };
        h.validate()?;
        let mut h = h;
        h.raw = h.encode();
        // v2 keeps its KDF parameters at 32..60; encode_v2 is the only writer.
        Ok(h)
    }

    pub fn new_v3(
        block_size: u32,
        archive_id: [u8; 16],
        slots: [KeySlot; SLOT_COUNT],
        active_slot: u8,
        shuffle_window: u32,
        checkpoint_interval: u32,
    ) -> Result<Header, FormatError> {
        let h = Header {
            version: FORMAT_VERSION_V3,
            suite: SUITE_XCHACHA_ARGON2_ZSTD,
            block_size,
            archive_id,
            shuffle_window,
            checkpoint_interval,
            header_flags: 0,
            slots,
            active_slot,
            slot_generation: 1,
            tables: [SlotTable::empty(); SLOT_TABLE_COUNT],
            active_table: 0,
            v2_kdf_params: None,
            raw: Vec::new(),
        };
        h.validate()?;
        let mut h = h;
        h.raw = h.encode();
        Ok(h)
    }

    /// v4 header with table A populated (generation 1) and table B empty.
    pub fn new_v4(
        block_size: u32,
        archive_id: [u8; 16],
        slots: [KeySlot; SLOT_COUNT],
        active_slot: u8,
        shuffle_window: u32,
        checkpoint_interval: u32,
    ) -> Result<Header, FormatError> {
        let mut tables = [SlotTable::empty(); SLOT_TABLE_COUNT];
        tables[0] = SlotTable {
            state: TABLE_STATE_VALID,
            active_slot,
            generation: 1,
            mac: [0u8; 32],
            slots,
        };
        let h = Header {
            version: FORMAT_VERSION_V4,
            suite: SUITE_XCHACHA_ARGON2_ZSTD,
            block_size,
            archive_id,
            shuffle_window,
            checkpoint_interval,
            header_flags: 0,
            slots,
            active_slot,
            slot_generation: 1,
            tables,
            active_table: 0,
            v2_kdf_params: None,
            raw: Vec::new(),
        };
        h.validate()?;
        let mut h = h;
        h.raw = h.encode();
        Ok(h)
    }

    /// Replace one table (already MAC'd by the caller) and select it.
    pub fn set_table(&mut self, index: usize, table: SlotTable) {
        self.tables[index] = table;
        self.select_table(index);
        self.sync_raw();
    }

    /// Point the convenience accessors at a parsed table.
    pub fn select_table(&mut self, index: usize) {
        if let Some(t) = self.tables.get(index) {
            self.active_table = index;
            self.slots = t.slots;
            self.active_slot = t.active_slot;
            self.slot_generation = t.generation;
        }
    }

    pub fn table_raw(&self, index: usize) -> [u8; SLOT_TABLE_LEN] {
        self.tables
            .get(index)
            .copied()
            .unwrap_or_else(SlotTable::empty)
            .encode()
    }

    pub fn table_digest(&self, index: usize) -> [u8; 32] {
        arkps_crypto::sha256(&self.table_raw(index))
    }

    fn validate(&self) -> Result<(), FormatError> {
        if self.suite != SUITE_XCHACHA_ARGON2_ZSTD {
            return Err(FormatError::UnsupportedSuite(self.suite));
        }
        if self.block_size < MIN_BLOCK_SIZE || self.block_size > MAX_BLOCK_SIZE {
            return Err(FormatError::OutOfRange(format!(
                "block_size {}",
                self.block_size
            )));
        }
        if self.shuffle_window == 0 || self.shuffle_window > MAX_SHUFFLE_WINDOW {
            return Err(FormatError::OutOfRange(format!(
                "shuffle_window {}",
                self.shuffle_window
            )));
        }
        if self.checkpoint_interval == 0 || self.checkpoint_interval > MAX_CHECKPOINT_INTERVAL {
            return Err(FormatError::OutOfRange(format!(
                "checkpoint_interval {}",
                self.checkpoint_interval
            )));
        }
        if self.header_flags != 0 {
            return Err(FormatError::OutOfRange("header_flags must be 0".into()));
        }
        match self.version {
            FORMAT_VERSION_V2 => {
                if !self.slots.iter().all(|s| !s.is_active()) {
                    return Err(FormatError::OutOfRange(
                        "v2 header must not contain key slots".into(),
                    ));
                }
                self.v2_kdf()?.validate()
                    .map_err(|e| FormatError::OutOfRange(e.to_string()))?;
            }
            FORMAT_VERSION_V3 => {
                if (self.active_slot as usize) >= SLOT_COUNT {
                    return Err(FormatError::OutOfRange(format!(
                        "active_slot {}",
                        self.active_slot
                    )));
                }
                let active = self.slots.iter().filter(|s| s.is_active()).count();
                if active == 0 {
                    return Err(FormatError::OutOfRange("no active key slot".into()));
                }
                let mut total_m = 0u64;
                let mut total_t = 0u64;
                for s in self.slots.iter().filter(|s| s.is_active()) {
                    s.kdf.validate()
                        .map_err(|e| FormatError::OutOfRange(e.to_string()))?;
                    total_m += s.kdf.m_cost_kib as u64;
                    total_t += s.kdf.t_cost as u64;
                }
                if total_m > arkps_crypto::KDF_TOTAL_M_MAX_KIB
                    || total_t > arkps_crypto::KDF_TOTAL_T_MAX
                {
                    return Err(FormatError::OutOfRange(
                        "aggregate KDF cost of key slots is too high".into(),
                    ));
                }
                // Encoding requires every active slot to have a real wrap.
                for s in self.slots.iter().filter(|s| s.is_active()) {
                    if s.wrapped_dek.iter().all(|&x| x == 0) {
                        return Err(FormatError::OutOfRange("active slot without wrap".into()));
                    }
                }
            }
            FORMAT_VERSION_V4 => {
                if self.active_table >= SLOT_TABLE_COUNT {
                    return Err(FormatError::OutOfRange("active_table".into()));
                }
                let mut valid = 0usize;
                for t in self.tables.iter().filter(|t| t.is_valid()) {
                    t.validate()?;
                    valid += 1;
                }
                if valid == 0 {
                    return Err(FormatError::OutOfRange("no valid v4 key table".into()));
                }
                if !self.tables[self.active_table].is_valid() {
                    return Err(FormatError::OutOfRange("active table is empty".into()));
                }
                // P5: the per-table aggregate in SlotTable::validate is not
                // enough. A hostile header can present two valid tables, each
                // individually within the 2 GiB / 32-pass budget, and make one
                // unlock attempt spend twice that before any MAC is checked.
                // Enforce the budget over both tables here.
                let mut total_m = 0u64;
                let mut total_t = 0u64;
                for t in self.tables.iter().filter(|t| t.is_valid()) {
                    for s in t.slots.iter().filter(|s| s.is_active()) {
                        total_m += s.kdf.m_cost_kib as u64;
                        total_t += s.kdf.t_cost as u64;
                    }
                }
                if total_m > arkps_crypto::KDF_TOTAL_M_MAX_KIB
                    || total_t > arkps_crypto::KDF_TOTAL_T_MAX
                {
                    return Err(FormatError::OutOfRange(
                        "aggregate KDF cost of both v4 key tables is too high".into(),
                    ));
                }
            }
            other => return Err(FormatError::UnsupportedVersion(other)),
        }
        Ok(())
    }

    pub fn parse(raw: &[u8]) -> Result<Header, FormatError> {
        if raw.len() < 8 {
            return Err(FormatError::Truncated("header magic"));
        }
        if &raw[0..8] == MAGIC_V2 {
            if raw.len() < HEADER_V2_LEN {
                return Err(FormatError::Truncated("v2 header"));
            }
            Self::parse_v2(&raw[..HEADER_V2_LEN])
        } else if &raw[0..8] == MAGIC_V3 {
            if raw.len() < HEADER_V3_LEN {
                return Err(FormatError::Truncated("v3 header"));
            }
            Self::parse_v3(&raw[..HEADER_V3_LEN])
        } else if &raw[0..8] == MAGIC_V4 {
            if raw.len() < HEADER_V4_LEN {
                return Err(FormatError::Truncated("v4 header"));
            }
            Self::parse_v4(&raw[..HEADER_V4_LEN])
        } else {
            Err(FormatError::BadMagic)
        }
    }

    fn parse_v2(raw: &[u8]) -> Result<Header, FormatError> {
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&raw[32..48]);
        let mut archive_id = [0u8; 16];
        archive_id.copy_from_slice(&raw[16..32]);
        let h = Header {
            version: rd_u16(raw, 8)?,
            suite: rd_u16(raw, 10)?,
            block_size: rd_u32(raw, 12)?,
            archive_id,
            shuffle_window: rd_u32(raw, 60)?,
            checkpoint_interval: rd_u32(raw, 64)?,
            header_flags: rd_u32(raw, 68)?,
            slots: [KeySlot::empty(); SLOT_COUNT],
            active_slot: 0,
            slot_generation: 0,
            tables: [SlotTable::empty(); SLOT_TABLE_COUNT],
            active_table: 0,
            v2_kdf_params: None,
            raw: raw.to_vec(),
        };
        if h.version != FORMAT_VERSION_V2 {
            return Err(FormatError::UnsupportedVersion(h.version));
        }
        h.validate()?;
        if raw[72..HEADER_V2_LEN].iter().any(|&b| b != 0) {
            return Err(FormatError::OutOfRange(
                "reserved header bytes must be zero".into(),
            ));
        }
        Ok(h)
    }

    fn parse_v3(raw: &[u8]) -> Result<Header, FormatError> {
        let mut archive_id = [0u8; 16];
        archive_id.copy_from_slice(&raw[16..32]);
        let mut slots = [KeySlot::empty(); SLOT_COUNT];
        for (i, s) in slots.iter_mut().enumerate() {
            let o = SLOT_TABLE_OFFSET + i * SLOT_LEN;
            *s = KeySlot::decode(&raw[o..o + SLOT_LEN])?;
        }
        let h = Header {
            version: rd_u16(raw, 8)?,
            suite: rd_u16(raw, 10)?,
            block_size: rd_u32(raw, 12)?,
            archive_id,
            shuffle_window: rd_u32(raw, 32)?,
            checkpoint_interval: rd_u32(raw, 36)?,
            header_flags: rd_u32(raw, 40)?,
            slots,
            active_slot: raw[ACTIVE_SLOT_OFFSET],
            slot_generation: rd_u64(raw, SLOT_GENERATION_OFFSET)?,
            tables: [SlotTable::empty(); SLOT_TABLE_COUNT],
            active_table: 0,
            v2_kdf_params: None,
            raw: raw.to_vec(),
        };
        if h.version != FORMAT_VERSION_V3 {
            return Err(FormatError::UnsupportedVersion(h.version));
        }
        if rd_u32(raw, 44)? != SLOT_COUNT as u32 {
            return Err(FormatError::OutOfRange("slot_count must be 4".into()));
        }
        if raw[48..SLOT_META_OFFSET].iter().any(|&b| b != 0)
            || raw[SLOT_META_OFFSET + 1..SLOT_GENERATION_OFFSET]
                .iter()
                .any(|&b| b != 0)
            || raw[SLOT_TABLE_OFFSET + SLOT_TABLE_LEN_V3..HEADER_V3_LEN]
                .iter()
                .any(|&b| b != 0)
        {
            return Err(FormatError::OutOfRange(
                "reserved v3 header bytes must be zero".into(),
            ));
        }
        h.validate()?;
        Ok(h)
    }

    fn parse_v4(raw: &[u8]) -> Result<Header, FormatError> {
        let mut archive_id = [0u8; 16];
        archive_id.copy_from_slice(&raw[16..32]);
        let mut tables = [SlotTable::empty(); SLOT_TABLE_COUNT];
        for (i, t) in tables.iter_mut().enumerate() {
            let o = SLOT_TABLE_A_OFFSET + i * SLOT_TABLE_LEN;
            // A torn table write must not make the other, intact table
            // unreadable. Structurally invalid tables are ignored here; the
            // commit-level generation/digest check still rejects stale state.
            *t = SlotTable::decode(&raw[o..o + SLOT_TABLE_LEN])
                .unwrap_or_else(|_| SlotTable::empty());
        }
        let active_table = if tables[1].is_valid()
            && (!tables[0].is_valid() || tables[1].generation > tables[0].generation)
        {
            1
        } else {
            0
        };
        let selected = tables[active_table];
        let h = Header {
            version: rd_u16(raw, 8)?,
            suite: rd_u16(raw, 10)?,
            block_size: rd_u32(raw, 12)?,
            archive_id,
            shuffle_window: rd_u32(raw, 32)?,
            checkpoint_interval: rd_u32(raw, 36)?,
            header_flags: rd_u32(raw, 40)?,
            slots: selected.slots,
            active_slot: selected.active_slot,
            slot_generation: selected.generation,
            tables,
            active_table,
            v2_kdf_params: None,
            raw: raw.to_vec(),
        };
        if h.version != FORMAT_VERSION_V4 {
            return Err(FormatError::UnsupportedVersion(h.version));
        }
        if rd_u32(raw, 44)? != SLOT_COUNT as u32 {
            return Err(FormatError::OutOfRange("slot_count must be 4".into()));
        }
        if raw[48..AUTH_HEADER_V4_LEN].iter().any(|&b| b != 0) {
            return Err(FormatError::OutOfRange(
                "reserved v4 header bytes must be zero".into(),
            ));
        }
        h.validate()?;
        Ok(h)
    }

    pub fn encode(&self) -> Vec<u8> {
        if self.version == FORMAT_VERSION_V2 {
            self.encode_v2()
        } else if self.version == FORMAT_VERSION_V3 {
            self.encode_v3()
        } else {
            self.encode_v4()
        }
    }

    fn encode_v2(&self) -> Vec<u8> {
        let kdf = self.v2_kdf().unwrap_or(KdfParams {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
            salt: [0u8; 16],
        });
        let mut raw = vec![0u8; HEADER_V2_LEN];
        raw[0..8].copy_from_slice(MAGIC_V2);
        raw[8..10].copy_from_slice(&FORMAT_VERSION_V2.to_le_bytes());
        raw[10..12].copy_from_slice(&self.suite.to_le_bytes());
        raw[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        raw[16..32].copy_from_slice(&self.archive_id);
        raw[32..48].copy_from_slice(&kdf.salt);
        raw[48..52].copy_from_slice(&kdf.m_cost_kib.to_le_bytes());
        raw[52..56].copy_from_slice(&kdf.t_cost.to_le_bytes());
        raw[56..60].copy_from_slice(&kdf.p_cost.to_le_bytes());
        raw[60..64].copy_from_slice(&self.shuffle_window.to_le_bytes());
        raw[64..68].copy_from_slice(&self.checkpoint_interval.to_le_bytes());
        raw[68..72].copy_from_slice(&self.header_flags.to_le_bytes());
        raw
    }

    fn encode_v3(&self) -> Vec<u8> {
        let mut raw = vec![0u8; HEADER_V3_LEN];
        raw[0..8].copy_from_slice(MAGIC_V3);
        raw[8..10].copy_from_slice(&FORMAT_VERSION_V3.to_le_bytes());
        raw[10..12].copy_from_slice(&self.suite.to_le_bytes());
        raw[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        raw[16..32].copy_from_slice(&self.archive_id);
        raw[32..36].copy_from_slice(&self.shuffle_window.to_le_bytes());
        raw[36..40].copy_from_slice(&self.checkpoint_interval.to_le_bytes());
        raw[40..44].copy_from_slice(&self.header_flags.to_le_bytes());
        raw[44..48].copy_from_slice(&(SLOT_COUNT as u32).to_le_bytes());
        raw[ACTIVE_SLOT_OFFSET] = self.active_slot;
        raw[SLOT_GENERATION_OFFSET..SLOT_GENERATION_OFFSET + 8]
            .copy_from_slice(&self.slot_generation.to_le_bytes());
        for (i, s) in self.slots.iter().enumerate() {
            let o = SLOT_TABLE_OFFSET + i * SLOT_LEN;
            raw[o..o + SLOT_LEN].copy_from_slice(&s.encode());
        }
        raw
    }

    fn encode_v4(&self) -> Vec<u8> {
        let mut raw = vec![0u8; HEADER_V4_LEN];
        raw[0..8].copy_from_slice(MAGIC_V4);
        raw[8..10].copy_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        raw[10..12].copy_from_slice(&self.suite.to_le_bytes());
        raw[12..16].copy_from_slice(&self.block_size.to_le_bytes());
        raw[16..32].copy_from_slice(&self.archive_id);
        raw[32..36].copy_from_slice(&self.shuffle_window.to_le_bytes());
        raw[36..40].copy_from_slice(&self.checkpoint_interval.to_le_bytes());
        raw[40..44].copy_from_slice(&self.header_flags.to_le_bytes());
        raw[44..48].copy_from_slice(&(SLOT_COUNT as u32).to_le_bytes());
        for (i, t) in self.tables.iter().enumerate() {
            let o = SLOT_TABLE_A_OFFSET + i * SLOT_TABLE_LEN;
            raw[o..o + SLOT_TABLE_LEN].copy_from_slice(&t.encode());
        }
        raw
    }

    /// Re-encode after mutating a slot / the active-slot hint.
    pub fn sync_raw(&mut self) {
        self.raw = self.encode();
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    pub fn header_len(&self) -> usize {
        self.raw.len()
    }

    pub fn auth_prefix(&self) -> &[u8] {
        let n = if self.version == FORMAT_VERSION_V2 {
            AUTH_HEADER_V2_LEN
        } else {
            AUTH_HEADER_V3_LEN
        };        &self.raw[..n]
    }

    pub fn archive_id(&self) -> &[u8; 16] {
        &self.archive_id
    }

    /// v2 stores its Argon2 parameters directly in the header.
    pub fn v2_kdf(&self) -> Result<KdfParams, FormatError> {
        if let Some(p) = self.v2_kdf_params {
            return Ok(p);
        }
        if self.raw.len() < HEADER_V2_LEN {
            return Err(FormatError::Truncated("v2 kdf"));
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&self.raw[32..48]);
        Ok(KdfParams {
            m_cost_kib: rd_u32(&self.raw, 48)?,
            t_cost: rd_u32(&self.raw, 52)?,
            p_cost: rd_u32(&self.raw, 56)?,
            salt,
        })
    }

    pub fn active_slots(&self) -> Vec<(usize, KeySlot)> {
        self.slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_active())
            .map(|(i, s)| (i, *s))
            .collect()
    }
}

// ------------------------------------------------------------------ records

#[derive(Debug, Clone, Copy)]
pub struct RecordHeader {
    pub record_type: u8,
    pub flags: u8,
    pub ct_len: u64,
    pub nonce: [u8; 24],
}

impl RecordHeader {
    pub fn parse(b: &[u8]) -> Result<RecordHeader, FormatError> {
        if b.len() < REC_HDR_LEN {
            return Err(FormatError::Truncated("record header"));
        }
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&b[10..34]);
        Ok(RecordHeader {
            record_type: b[0],
            flags: b[1],
            ct_len: rd_u64(b, 2)?,
            nonce,
        })
    }

    pub fn frame_len(&self) -> Option<u64> {
        self.ct_len.checked_add(REC_OVERHEAD as u64)
    }

    pub fn encode(&self) -> [u8; REC_HDR_LEN] {
        let mut b = [0u8; REC_HDR_LEN];
        b[0] = self.record_type;
        b[1] = self.flags;
        b[2..10].copy_from_slice(&self.ct_len.to_le_bytes());
        b[10..34].copy_from_slice(&self.nonce);
        b
    }
}

// ------------------------------------------------------------------ entries

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockRef {
    pub id: [u8; 16],
    pub offset: u64,
    pub frame_len: u64,
}

impl BlockRef {
    pub const ENCODED_LEN: usize = 32;
    pub fn encode_into(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.id);
        v.extend_from_slice(&self.offset.to_le_bytes());
        v.extend_from_slice(&self.frame_len.to_le_bytes());
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: u8,
    pub size: u64,
    pub blocks: Vec<BlockRef>,
}

impl Entry {
    pub fn file(size: u64, blocks: Vec<BlockRef>) -> Self {
        Entry {
            kind: KIND_FILE,
            size,
            blocks,
        }
    }
    pub fn dir() -> Self {
        Entry {
            kind: KIND_DIR,
            size: 0,
            blocks: Vec::new(),
        }
    }
    pub fn tombstone() -> Self {
        Entry {
            kind: KIND_TOMBSTONE,
            size: 0,
            blocks: Vec::new(),
        }
    }
    pub fn is_live(&self) -> bool {
        self.kind != KIND_TOMBSTONE
    }
}

/// Validate an archive-relative path. The writer stores `/`-separated UTF-8.
/// Anything that could escape the extraction root or that Windows would
/// reinterpret is rejected at parse time, before it can reach the filesystem.
pub fn validate_path(p: &str) -> Result<(), FormatError> {
    if p.is_empty() || p.len() > MAX_PATH_LEN {
        return Err(FormatError::BadPath(format!("length {}", p.len())));
    }
    if p.contains('\0') {
        return Err(FormatError::BadPath("NUL byte".into()));
    }
    if p.starts_with('/') || p.starts_with('\\') {
        return Err(FormatError::BadPath("absolute path".into()));
    }
    if p.contains('\\') {
        return Err(FormatError::BadPath("backslash separator".into()));
    }
    if p.as_bytes().get(1) == Some(&b':') {
        return Err(FormatError::BadPath("drive prefix".into()));
    }
    for comp in p.split('/') {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(FormatError::BadPath(format!("component {comp:?}")));
        }
        if comp.ends_with(' ') || comp.ends_with('.') {
            return Err(FormatError::BadPath(format!("trailing dot/space {comp:?}")));
        }
        // Windows device names (CON, NUL, COM1...) are handled with a prefix at
        // extraction time; rejecting them here would break legitimate archives
        // created on other systems, so we only block traversal and separators.
    }
    Ok(())
}

// ------------------------------------------------------------------ index payload

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexKind {
    Delta,
    Full,
}

#[derive(Debug, Clone)]
pub struct IndexPayload {
    pub commit_id: u64,
    pub kind: IndexKind,
    pub entries: Vec<(String, Entry)>,
}

impl IndexPayload {
    pub fn encode(&self, archive_id: &[u8; 16]) -> Vec<u8> {
        let mut v = Vec::with_capacity(64 + self.entries.len() * 64);
        v.extend_from_slice(INDEX_MAGIC);
        v.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        v.extend_from_slice(&SUITE_XCHACHA_ARGON2_ZSTD.to_le_bytes());
        v.extend_from_slice(archive_id);
        v.extend_from_slice(&self.commit_id.to_le_bytes());
        v.push(match self.kind {
            IndexKind::Delta => 0,
            IndexKind::Full => 1,
        });
        v.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for (path, e) in &self.entries {
            v.push(e.kind);
            v.extend_from_slice(&(path.len() as u16).to_le_bytes());
            v.extend_from_slice(path.as_bytes());
            v.extend_from_slice(&e.size.to_le_bytes());
            v.extend_from_slice(&(e.blocks.len() as u32).to_le_bytes());
            for b in &e.blocks {
                b.encode_into(&mut v);
            }
        }
        v
    }

    pub fn decode(
        plain: &[u8],
        archive_id: &[u8; 16],
        expect_commit: u64,
        expect_kind: IndexKind,
    ) -> Result<IndexPayload, FormatError> {
        if plain.len() > MAX_INDEX_PLAINTEXT {
            return Err(FormatError::OutOfRange("index payload too large".into()));
        }
        if plain.len() < 37 {
            return Err(FormatError::Truncated("index header"));
        }
        let payload_version = if &plain[0..4] == INDEX_MAGIC {
            FORMAT_VERSION_V4
        } else if &plain[0..4] == INDEX_MAGIC_V3 {
            FORMAT_VERSION_V3
        } else if &plain[0..4] == INDEX_MAGIC_V2 {
            FORMAT_VERSION_V2
        } else {
            return Err(FormatError::BadMagicInPayload("index"));
        };
        if rd_u16(plain, 4)? != payload_version
            || rd_u16(plain, 6)? != SUITE_XCHACHA_ARGON2_ZSTD
        {
            return Err(FormatError::UnsupportedVersion(rd_u16(plain, 4)?));
        }
        if &plain[8..24] != archive_id {
            return Err(FormatError::BadPath("index archive id mismatch".into()));
        }
        let commit_id = rd_u64(plain, 24)?;
        if commit_id != expect_commit {
            return Err(FormatError::OutOfRange(format!(
                "index commit id {commit_id} != {expect_commit}"
            )));
        }
        let kind = match plain[32] {
            0 => IndexKind::Delta,
            1 => IndexKind::Full,
            other => return Err(FormatError::OutOfRange(format!("index kind {other}"))),
        };
        if kind != expect_kind {
            return Err(FormatError::OutOfRange("index kind mismatch".into()));
        }
        let count = rd_u32(plain, 33)?;
        if count > MAX_INDEX_ENTRIES {
            return Err(FormatError::OutOfRange(format!("entry count {count}")));
        }
        let mut o = 37usize;
        let mut out = Vec::with_capacity(count.min(65_536) as usize);
        let mut total_blocks: u64 = 0;
        for _ in 0..count {
            if o + 1 > plain.len() {
                return Err(FormatError::Truncated("entry kind"));
            }
            let ekind = plain[o];
            if ekind > KIND_TOMBSTONE {
                return Err(FormatError::OutOfRange(format!("entry kind {ekind}")));
            }
            let plen = rd_u16(plain, o + 1)? as usize;
            o += 3;
            if plen == 0 || plen > MAX_PATH_LEN {
                return Err(FormatError::BadPath(format!("path length {plen}")));
            }
            let pbytes = plain
                .get(o..o + plen)
                .ok_or(FormatError::Truncated("path"))?;
            let path = std::str::from_utf8(pbytes).map_err(|_| FormatError::BadUtf8)?;
            validate_path(path)?;
            o += plen;
            let size = rd_u64(plain, o)?;
            let nblocks = rd_u32(plain, o + 8)?;
            o += 12;
            if nblocks > MAX_BLOCKS_PER_ENTRY {
                return Err(FormatError::OutOfRange(format!("block count {nblocks}")));
            }
            let need = (nblocks as usize)
                .checked_mul(BlockRef::ENCODED_LEN)
                .ok_or(FormatError::OutOfRange("block table overflow".into()))?;
            if o + need > plain.len() {
                return Err(FormatError::Truncated("block table"));
            }
            total_blocks += nblocks as u64;
            if total_blocks > MAX_TOTAL_BLOCKS {
                return Err(FormatError::OutOfRange("total blocks".into()));
            }
            let mut blocks = Vec::with_capacity(nblocks as usize);
            for _ in 0..nblocks {
                let mut id = [0u8; 16];
                id.copy_from_slice(&plain[o..o + 16]);
                let offset = rd_u64(plain, o + 16)?;
                let frame_len = rd_u64(plain, o + 24)?;
                if frame_len < REC_OVERHEAD as u64 {
                    return Err(FormatError::OutOfRange("block frame_len".into()));
                }
                blocks.push(BlockRef {
                    id,
                    offset,
                    frame_len,
                });
                o += BlockRef::ENCODED_LEN;
            }
            out.push((
                path.to_string(),
                Entry {
                    kind: ekind,
                    size,
                    blocks,
                },
            ));
        }
        Ok(IndexPayload {
            commit_id,
            kind,
            entries: out,
        })
    }
}

// ------------------------------------------------------------------ commit payload

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Segment {
    pub offset: u64,
    pub frame_len: u64,
    pub tag: [u8; 16],
}

#[derive(Debug, Clone)]
pub struct CommitBody {
    pub commit_id: u64,
    pub prev_offset: u64,
    pub prev_tag: [u8; 16],
    pub data_start: u64,
    pub data_end: u64,
    pub index_kind: IndexKind,
    pub segments: Vec<Segment>,
    pub entry_count: u64,
    pub flags: u32,
    /// v4 only: the key-table generation and SHA-256 of the selected table.
    pub slot_generation: u64,
    pub slot_table_digest: [u8; 32],
}

impl CommitBody {
    pub fn encode(&self, archive_id: &[u8; 16]) -> Vec<u8> {
        let mut v = Vec::with_capacity(137 + self.segments.len() * 32);
        v.extend_from_slice(COMMIT_MAGIC);
        v.extend_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        v.extend_from_slice(&SUITE_XCHACHA_ARGON2_ZSTD.to_le_bytes());
        v.extend_from_slice(archive_id);
        v.extend_from_slice(&self.commit_id.to_le_bytes());
        v.extend_from_slice(&self.prev_offset.to_le_bytes());
        v.extend_from_slice(&self.prev_tag);
        v.extend_from_slice(&self.data_start.to_le_bytes());
        v.extend_from_slice(&self.data_end.to_le_bytes());
        v.push(match self.index_kind {
            IndexKind::Delta => 0,
            IndexKind::Full => 1,
        });
        v.extend_from_slice(&(self.segments.len() as u32).to_le_bytes());
        for s in &self.segments {
            v.extend_from_slice(&s.offset.to_le_bytes());
            v.extend_from_slice(&s.frame_len.to_le_bytes());
            v.extend_from_slice(&s.tag);
        }
        v.extend_from_slice(&self.entry_count.to_le_bytes());
        v.extend_from_slice(&self.flags.to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&self.slot_generation.to_le_bytes());
        v.extend_from_slice(&self.slot_table_digest);
        v
    }

    pub fn decode(plain: &[u8], archive_id: &[u8; 16]) -> Result<CommitBody, FormatError> {
        if plain.len() > MAX_COMMIT_PLAINTEXT {
            return Err(FormatError::OutOfRange("commit payload too large".into()));
        }
        if plain.len() < 97 {
            return Err(FormatError::Truncated("commit payload"));
        }
        let payload_version = if &plain[0..8] == COMMIT_MAGIC {
            FORMAT_VERSION_V4
        } else if &plain[0..8] == COMMIT_MAGIC_V3 {
            FORMAT_VERSION_V3
        } else if &plain[0..8] == COMMIT_MAGIC_V2 {
            FORMAT_VERSION_V2
        } else {
            return Err(FormatError::BadMagicInPayload("commit"));
        };
        if payload_version == FORMAT_VERSION_V4 && plain.len() < 137 {
            return Err(FormatError::Truncated("v4 commit payload"));
        };
        if rd_u16(plain, 8)? != payload_version
            || rd_u16(plain, 10)? != SUITE_XCHACHA_ARGON2_ZSTD
        {
            return Err(FormatError::UnsupportedVersion(rd_u16(plain, 8)?));
        }
        if &plain[12..28] != archive_id {
            return Err(FormatError::BadPath("commit archive id mismatch".into()));
        }
        let commit_id = rd_u64(plain, 28)?;
        let prev_offset = rd_u64(plain, 36)?;
        let mut prev_tag = [0u8; 16];
        prev_tag.copy_from_slice(&plain[44..60]);
        let data_start = rd_u64(plain, 60)?;
        let data_end = rd_u64(plain, 68)?;
        let index_kind = match plain[76] {
            0 => IndexKind::Delta,
            1 => IndexKind::Full,
            other => return Err(FormatError::OutOfRange(format!("index kind {other}"))),
        };
        let n = rd_u32(plain, 77)?;
        if n > MAX_INDEX_SEGMENTS {
            return Err(FormatError::OutOfRange(format!("segment count {n}")));
        }
        let mut o = 81usize;
        let need = (n as usize)
            .checked_mul(32)
            .ok_or(FormatError::OutOfRange("segment table overflow".into()))?;
        if o + need + 16 > plain.len() {
            return Err(FormatError::Truncated("segment table"));
        }
        let mut segments = Vec::with_capacity(n as usize);
        for _ in 0..n {
            let mut tag = [0u8; 16];
            tag.copy_from_slice(&plain[o + 16..o + 32]);
            segments.push(Segment {
                offset: rd_u64(plain, o)?,
                frame_len: rd_u64(plain, o + 8)?,
                tag,
            });
            o += 32;
        }
        let entry_count = rd_u64(plain, o)?;
        let flags = rd_u32(plain, o + 8)?;
        let reserved = rd_u32(plain, o + 12)?;
        if reserved != 0 {
            return Err(FormatError::OutOfRange("commit reserved != 0".into()));
        }
        let (slot_generation, slot_table_digest) = if payload_version == FORMAT_VERSION_V4 {
            if o + 56 > plain.len() {
                return Err(FormatError::Truncated("v4 commit key state"));
            }
            let mut d = [0u8; 32];
            d.copy_from_slice(&plain[o + 24..o + 56]);
            (rd_u64(plain, o + 16)?, d)
        } else {
            (0, [0u8; 32])
        };
        Ok(CommitBody {
            commit_id,
            prev_offset,
            prev_tag,
            data_start,
            data_end,
            index_kind,
            segments,
            entry_count,
            flags,
            slot_generation,
            slot_table_digest,
        })
    }
}

// ------------------------------------------------------------------ trailer

#[derive(Debug, Clone, Copy)]
pub struct Trailer {
    pub commit_offset: u64,
    pub tag_prefix: [u8; 8],
    pub file_len: u64,
    pub commit_id: u64,
}

impl Trailer {
    pub fn encode(
        commit_offset: u64,
        tag_prefix: [u8; 8],
        file_len: u64,
        commit_id: u64,
    ) -> [u8; TRAILER_LEN] {
        let mut t = [0u8; TRAILER_LEN];
        t[0..4].copy_from_slice(TRAILER_MAGIC);
        t[4..6].copy_from_slice(&FORMAT_VERSION_V4.to_le_bytes());
        t[8..16].copy_from_slice(&commit_offset.to_le_bytes());
        t[16..24].copy_from_slice(&tag_prefix);
        t[24..32].copy_from_slice(&file_len.to_le_bytes());
        t[32..40].copy_from_slice(&commit_id.to_le_bytes());
        let crc = crc32(&t[0..40]);
        t[40..44].copy_from_slice(&crc.to_le_bytes());
        t
    }

    /// Parse a trailer found at absolute offset `end - 48`, where `end` is the
    /// byte position just past it. All fields are treated as hints only.
    pub fn parse(t: &[u8], end: u64) -> Option<Trailer> {
        if t.len() != TRAILER_LEN {
            return None;
        }
        let expect_version = if &t[0..4] == TRAILER_MAGIC {
            FORMAT_VERSION_V4
        } else if &t[0..4] == TRAILER_MAGIC_V3 {
            FORMAT_VERSION_V3
        } else if &t[0..4] == TRAILER_MAGIC_V2 {
            FORMAT_VERSION_V2
        } else {
            return None;
        };
        if u16::from_le_bytes([t[4], t[5]]) != expect_version {
            return None;
        }
        let crc = u32::from_le_bytes([t[40], t[41], t[42], t[43]]);
        if crc != crc32(&t[0..40]) {
            return None;
        }
        let tr = Trailer {
            commit_offset: u64::from_le_bytes(t[8..16].try_into().ok()?),
            tag_prefix: t[16..24].try_into().ok()?,
            file_len: u64::from_le_bytes(t[24..32].try_into().ok()?),
            commit_id: u64::from_le_bytes(t[32..40].try_into().ok()?),
        };
        let min_header = match expect_version {
            FORMAT_VERSION_V2 => HEADER_V2_LEN as u64,
            FORMAT_VERSION_V3 => HEADER_V3_LEN as u64,
            _ => HEADER_V4_LEN as u64,
        };
        if tr.commit_offset < min_header || tr.commit_offset + 50 > end {
            return None;
        }
        if tr.file_len != end {
            return None;
        }
        Some(tr)
    }
}

pub fn hex16(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(32);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> Header {
        let mut slot = KeySlot::empty();
        slot.state = SLOT_STATE_ACTIVE;
        slot.kdf = KdfParams {
            m_cost_kib: 8192,
            t_cost: 1,
            p_cost: 1,
            salt: [2u8; 16],
        };
        slot.wrapped_dek = [5u8; 48];
        let mut slots = [KeySlot::empty(); SLOT_COUNT];
        slots[0] = slot;
        Header::new_v3(1024 * 1024, [1u8; 16], slots, 0, 8, 64).unwrap()
    }

    #[test]
    fn header_roundtrip_and_tamper() {
        let h = header();
        let raw = h.encode();
        assert_eq!(raw.len(), HEADER_V3_LEN);
        let p = Header::parse(&raw).unwrap();
        assert_eq!(p.block_size, h.block_size);
        assert_eq!(p.checkpoint_interval, 64);
        assert_eq!(p.slots[0].state, SLOT_STATE_ACTIVE);
        assert_eq!(p.auth_prefix().len(), AUTH_HEADER_V3_LEN);
        let mut bad = raw.clone();
        bad[8] = 9;
        assert!(Header::parse(&bad).is_err());
        let mut bad2 = raw;
        bad2[SLOT_TABLE_OFFSET + 56 + 10] ^= 1; // inside wrapped DEK
        assert!(Header::parse(&bad2).is_ok(), "slot bytes are not header-validated");
    }

    #[test]
    fn v4_rejects_cross_table_kdf_budget_bypass() {
        let mut slot = KeySlot::empty();
        slot.state = SLOT_STATE_ACTIVE;
        slot.kdf = KdfParams {
            m_cost_kib: 512 * 1024,
            t_cost: 8,
            p_cost: 1,
            salt: [4u8; 16],
        };
        slot.wrapped_dek = [6u8; 48];
        let mut slots = [KeySlot::empty(); SLOT_COUNT];
        for s in slots.iter_mut() {
            *s = slot;
        }
        // Each table is exactly at the 2 GiB / 32-pass per-table ceiling and is
        // accepted on its own; presenting both must fail the whole-header check.
        let mut h = Header::new_v4(1024 * 1024, [1u8; 16], slots, 0, 8, 64).unwrap();
        h.tables[1] = h.tables[0];
        h.tables[1].generation = 2;
        h.tables[1].mac = [9u8; 32];
        h.active_table = 1;
        h.select_table(1);
        h.sync_raw();
        let err = h.validate().unwrap_err().to_string();
        assert!(err.contains("both v4 key tables"), "{err}");
    }

    #[test]
    fn v2_header_still_parses() {
        let h = Header::new_v2(1 << 20, [1u8; 16], [2u8; 16], 8, 64, 8192, 1, 1).unwrap();
        let raw = h.encode();
        assert_eq!(raw.len(), HEADER_V2_LEN);
        let p = Header::parse(&raw).unwrap();
        assert_eq!(p.version, FORMAT_VERSION_V2);
        assert_eq!(p.auth_prefix().len(), AUTH_HEADER_V2_LEN);
        assert!(p.active_slots().is_empty());
        assert_eq!(p.v2_kdf().unwrap().m_cost_kib, 8192);
    }

    #[test]
    fn active_slot_switching_does_not_touch_auth_prefix() {
        let mut h = header();
        let before = h.auth_prefix().to_vec();
        h.active_slot = 1;
        h.slots[1] = h.slots[0];
        h.slots[0] = KeySlot::empty();
        h.slot_generation += 1;
        h.sync_raw();
        assert_eq!(h.auth_prefix(), &before[..]);
    }

    #[test]
    fn index_roundtrip() {
        let blocks = vec![BlockRef {
            id: [3u8; 16],
            offset: 128,
            frame_len: 100,
        }];
        let p = IndexPayload {
            commit_id: 5,
            kind: IndexKind::Full,
            entries: vec![("中文/文件.txt".into(), Entry::file(10, blocks))],
        };
        let raw = p.encode(&[1u8; 16]);
        let d = IndexPayload::decode(&raw, &[1u8; 16], 5, IndexKind::Full).unwrap();
        assert_eq!(d.entries[0].0, "中文/文件.txt");
        assert_eq!(d.entries[0].1.blocks.len(), 1);
    }

    #[test]
    fn commit_roundtrip() {
        let c = CommitBody {
            commit_id: 9,
            prev_offset: 128,
            prev_tag: [4u8; 16],
            data_start: 256,
            data_end: 512,
            index_kind: IndexKind::Delta,
            segments: vec![Segment {
                offset: 512,
                frame_len: 80,
                tag: [5u8; 16],
            }],
            entry_count: 1,
            flags: 0,
            slot_generation: 1,
            slot_table_digest: [6u8; 32],
        };
        let raw = c.encode(&[7u8; 16]);
        let d = CommitBody::decode(&raw, &[7u8; 16]).unwrap();
        assert_eq!(d.commit_id, 9);
        assert_eq!(d.segments.len(), 1);
    }

    #[test]
    fn path_traversal_rejected() {
        assert!(validate_path("../etc/passwd").is_err());
        assert!(validate_path("a/../../b").is_err());
        assert!(validate_path("/abs").is_err());
        assert!(validate_path("C:/x").is_err());
        assert!(validate_path("a\\b").is_err());
        assert!(validate_path("ok/中文.txt").is_ok());
    }

    #[test]
    fn trailer_checksum() {
        let t = Trailer::encode(1200, [1u8; 8], 1300, 3);
        assert!(Trailer::parse(&t, 1300).is_some());
        let mut bad = t;
        bad[9] ^= 1;
        assert!(Trailer::parse(&bad, 1300).is_none());
    }
}

