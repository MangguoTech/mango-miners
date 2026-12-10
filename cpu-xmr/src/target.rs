//! Monero CryptoNote compact target math, difficulty calculation, nonce encoding, and hex helpers.

/// Parsed Monero share target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxTarget {
    /// Approximate pool difficulty displayed in telemetry and logs.
    pub difficulty: u64,
    /// Little-endian 256-bit target limbs `[lsw, ..., msw]`.
    pub target_le: [u64; 4],
}

impl RxTarget {
    /// Parses a CryptoNote Stratum `target` hex string (4-byte/8-hex LE `u32`, 8-byte/16-hex LE `u64`,
    /// or 32-byte/64-hex LE 256-bit target).
    pub fn from_hex(hex_str: &str) -> Result<Self, String> {
        let trimmed = hex_str.trim();
        match trimmed.len() {
            8 => {
                let mut b = [0u8; 4];
                hex_decode_into(trimmed, &mut b)?;
                let t32 = u32::from_le_bytes(b);
                if t32 == 0 {
                    return Err("zero 32-bit CryptoNote target".to_string());
                }
                let t64 = (t32 as u64) << 32;
                let difficulty = u64::MAX / t64;
                Ok(Self {
                    difficulty,
                    target_le: [0, 0, 0, t64],
                })
            }
            16 => {
                let mut b = [0u8; 8];
                hex_decode_into(trimmed, &mut b)?;
                let t64 = u64::from_le_bytes(b);
                if t64 == 0 {
                    return Err("zero 64-bit CryptoNote target".to_string());
                }
                let difficulty = u64::MAX / t64;
                Ok(Self {
                    difficulty,
                    target_le: [0, 0, 0, t64],
                })
            }
            64 => {
                let mut b = [0u8; 32];
                hex_decode_into(trimmed, &mut b)?;
                let target_le = [
                    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]),
                    u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]),
                    u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]),
                    u64::from_le_bytes([b[24], b[25], b[26], b[27], b[28], b[29], b[30], b[31]]),
                ];
                let difficulty = if target_le[3] > 0 {
                    u64::MAX / target_le[3]
                } else {
                    u64::MAX
                };
                Ok(Self {
                    difficulty,
                    target_le,
                })
            }
            other => Err(format!(
                "unsupported CryptoNote target hex length {other} (expected 8, 16, or 64)"
            )),
        }
    }

    /// Checks whether a 32-byte little-endian RandomX hash satisfies `hash_le <= target_le`.
    #[inline(always)]
    pub fn matches_hash(&self, hash_le: &[u8; 32]) -> bool {
        let h3 = u64::from_le_bytes([
            hash_le[24], hash_le[25], hash_le[26], hash_le[27], hash_le[28], hash_le[29],
            hash_le[30], hash_le[31],
        ]);
        if h3 != self.target_le[3] {
            return h3 < self.target_le[3];
        }
        let h2 = u64::from_le_bytes([
            hash_le[16], hash_le[17], hash_le[18], hash_le[19], hash_le[20], hash_le[21],
            hash_le[22], hash_le[23],
        ]);
        if h2 != self.target_le[2] {
            return h2 < self.target_le[2];
        }
        let h1 = u64::from_le_bytes([
            hash_le[8], hash_le[9], hash_le[10], hash_le[11], hash_le[12], hash_le[13],
            hash_le[14], hash_le[15],
        ]);
        if h1 != self.target_le[1] {
            return h1 < self.target_le[1];
        }
        let h0 = u64::from_le_bytes([
            hash_le[0], hash_le[1], hash_le[2], hash_le[3], hash_le[4], hash_le[5], hash_le[6],
            hash_le[7],
        ]);
        h0 <= self.target_le[0]
    }
}

/// Monero CryptoNote block hashing blob nonce byte offset.
pub const CRYPTONOTE_NONCE_OFFSET: usize = 39;
/// Minimum CryptoNote block hashing blob length (standard Monero template is 76 bytes).
pub const CRYPTONOTE_MIN_BLOB_LEN: usize = 43;

/// Encodes per-thread 32-bit CryptoNote nonce:
/// - When `total_threads <= 256`, top 8 bits encode `(tid_idx & 0xFF)` and low 24 bits hold counter
///   (so worker threads never collide during any single job lifetime on CPU hash rates).
#[inline(always)]
pub fn encode_nonce32(counter: u32, thread_idx: usize, total_threads: usize) -> u32 {
    if total_threads <= 256 {
        ((thread_idx as u32) << 24) | (counter & 0x00FF_FFFF)
    } else {
        (counter.wrapping_mul(total_threads as u32)).wrapping_add(thread_idx as u32)
    }
}

/// Writes a 32-bit little-endian nonce into `blob[39..43]`.
#[inline(always)]
pub fn write_nonce_at_39(blob: &mut [u8], nonce: u32) {
    blob[CRYPTONOTE_NONCE_OFFSET..CRYPTONOTE_NONCE_OFFSET + 4]
        .copy_from_slice(&nonce.to_le_bytes());
}

/// Formats a 32-bit CryptoNote nonce as 8 lowercase hex chars matching `blob[39..43]`.
#[inline]
pub fn format_nonce32_hex(nonce: u32) -> String {
    hex_encode_lower(&nonce.to_le_bytes())
}

pub fn hex_encode_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0F) as usize] as char);
    }
    s
}

pub fn hex_decode_vec(hex: &str) -> Result<Vec<u8>, String> {
    if hex.len() % 2 != 0 {
        return Err(format!("odd hex length {}", hex.len()));
    }
    let mut out = vec![0u8; hex.len() / 2];
    hex_decode_into(hex, &mut out)?;
    Ok(out)
}

pub fn hex_decode_into(hex: &str, out: &mut [u8]) -> Result<(), String> {
    if hex.len() != out.len() * 2 {
        return Err(format!(
            "hex length mismatch: got {} chars, expected {}",
            hex.len(),
            out.len() * 2
        ));
    }
    let bytes = hex.as_bytes();
    for i in 0..out.len() {
        let hi = nibble(bytes[i * 2])?;
        let lo = nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(())
}

#[inline]
fn nibble(c: u8) -> Result<u8, String> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        b'A'..=b'F' => Ok(c - b'A' + 10),
        _ => Err(format!("invalid hex char '{}'", c as char)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kryptex_compact_32bit_target_exact() {
        // Real Kryptex response observed: "f1290000" -> LE u32 0x000029f1 = 10737 -> diff ~400015
        let t = RxTarget::from_hex("f1290000").unwrap();
        assert_eq!(t.target_le, [0, 0, 0, 0x0000_29f1_0000_0000]);
        assert_eq!(t.difficulty, 400_015);

        let mut pass_hash = [0xFFu8; 32];
        pass_hash[28..32].copy_from_slice(&0x0000_29f0u32.to_le_bytes());
        assert!(t.matches_hash(&pass_hash));

        let mut eq_top32 = [0u8; 32];
        eq_top32[28..32].copy_from_slice(&0x0000_29f1u32.to_le_bytes());
        // With target_le = [0, 0, 0, t64], eq_top32 matches only if low 224 bits == 0 (conservative)
        assert!(t.matches_hash(&eq_top32));

        let mut fail_hash = [0u8; 32];
        fail_hash[28..32].copy_from_slice(&0x0000_29f2u32.to_le_bytes());
        assert!(!t.matches_hash(&fail_hash));
    }

    #[test]
    fn parses_64bit_and_256bit_targets() {
        let t64 = RxTarget::from_hex("ffffffffffffffff").unwrap();
        assert_eq!(t64.difficulty, 1);

        let mut t256_hex = "00".repeat(30);
        t256_hex.push_str("ff7f");
        let t256 = RxTarget::from_hex(&t256_hex).unwrap();
        assert_eq!(t256.target_le[3], 0x7fff_0000_0000_0000);
        assert_eq!(t256.difficulty, 2);
    }

    #[test]
    fn nonce_slot_39_and_disjoint_thread_partitioning() {
        let mut blob = [0u8; 76];
        let n0 = encode_nonce32(0x123456, 0, 8);
        let n1 = encode_nonce32(0x123456, 1, 8);
        assert_eq!(n0, 0x0012_3456);
        assert_eq!(n1, 0x0112_3456);
        assert_ne!(n0, n1);

        write_nonce_at_39(&mut blob, n1);
        assert_eq!(&blob[39..43], &[0x56, 0x34, 0x12, 0x01]);
        assert_eq!(format_nonce32_hex(n1), "56341201");
    }
}
