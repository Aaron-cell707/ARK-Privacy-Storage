//! Independent per-block compression.
//!
//! Blocks are compressed *before* encryption, each on its own. There is no
//! cross-block dictionary and no shared state, so a block can be decrypted and
//! decompressed in isolation (random access).
//!
//! The 8-byte plaintext length prefix lives *inside* the AEAD envelope, so the
//! decompressor can allocate exactly once and reject a lying length.

use std::io::Read;

#[derive(Debug)]
pub enum CompressError {
    Compress(String),
    Decompress(String),
    Limit(String),
}

impl std::fmt::Display for CompressError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompressError::Compress(s) => write!(f, "zstd compress: {s}"),
            CompressError::Decompress(s) => write!(f, "zstd decompress: {s}"),
            CompressError::Limit(s) => write!(f, "decompression limit: {s}"),
        }
    }
}

impl std::error::Error for CompressError {}

pub const MAX_DECOMPRESSED_BLOCK: usize = 64 * 1024 * 1024;

/// Returns `(flags, payload)` where flags bit0 says zstd was used and payload is
/// `orig_len(u64 LE) || body`. Compression is skipped when it does not pay off.
pub fn compress_block(raw: &[u8], level: i32) -> Result<(u8, Vec<u8>), CompressError> {
    let comp = zstd::bulk::compress(raw, level)
        .map_err(|e| CompressError::Compress(e.to_string()))?;
    let mut out = Vec::with_capacity(8 + comp.len().min(raw.len()));
    out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
    if comp.len() < raw.len() {
        out.extend_from_slice(&comp);
        Ok((1, out))
    } else {
        out.extend_from_slice(raw);
        Ok((0, out))
    }
}

pub fn decompress_block(flags: u8, plain: &[u8], max_out: usize) -> Result<Vec<u8>, CompressError> {
    if plain.len() < 8 {
        return Err(CompressError::Decompress("payload shorter than length prefix".into()));
    }
    let orig = u64::from_le_bytes(plain[0..8].try_into().unwrap());
    if orig > max_out as u64 || orig > MAX_DECOMPRESSED_BLOCK as u64 {
        return Err(CompressError::Limit(format!(
            "declared {orig} B exceeds cap {max_out} B"
        )));
    }
    let body = &plain[8..];
    if flags & 1 == 1 {
        let mut decoder = zstd::stream::read::Decoder::new(body)
            .map_err(|e| CompressError::Decompress(e.to_string()))?;
        let mut out = Vec::with_capacity(orig as usize);
        let mut limited = (&mut decoder).take(orig as u64 + 1);
        limited
            .read_to_end(&mut out)
            .map_err(|e| CompressError::Decompress(e.to_string()))?;
        if out.len() as u64 != orig {
            return Err(CompressError::Decompress(format!(
                "size mismatch: got {} expected {orig}",
                out.len()
            )));
        }
        Ok(out)
    } else {
        if body.len() as u64 != orig {
            return Err(CompressError::Decompress(format!(
                "raw block size {} != {orig}",
                body.len()
            )));
        }
        Ok(body.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_compressible() {
        let raw = vec![b'a'; 100_000];
        let (flags, payload) = compress_block(&raw, 3).unwrap();
        assert_eq!(flags, 1);
        assert_eq!(decompress_block(flags, &payload, 1 << 20).unwrap(), raw);
    }

    #[test]
    fn roundtrip_incompressible() {
        let raw: Vec<u8> = (0..4096).map(|i| (i * 37 % 251) as u8).collect();
        let (flags, payload) = compress_block(&raw, 3).unwrap();
        assert_eq!(decompress_block(flags, &payload, 1 << 20).unwrap(), raw);
    }

    #[test]
    fn rejects_declared_bomb() {
        let (flags, mut payload) = compress_block(b"abc", 3).unwrap();
        payload[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(decompress_block(flags, &payload, 1024).is_err());
    }
}
