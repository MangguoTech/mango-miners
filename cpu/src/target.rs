//! Exact Xelis target math, nonce encoding, and hex utilities matching `tnn-miner-mango`.

/// Computes `target = (2^256 - 1) / diff` as 4 little-endian `u64` limbs (`target[0]` = LSW,
/// `target[3]` = MSW), matching `xelisTargetFromDiff` / `cpp_int_to_byte_array` in `tnn-miner-mango`.
///
/// When `diff == 0`, returns `[u64::MAX; 4]`.
#[inline]
pub fn target_from_difficulty(diff: u64) -> [u64; 4] {
    if diff == 0 {
        return [u64::MAX; 4];
    }
    let d = diff as u128;
    let mut rem: u128 = 0;
    let mut out = [0u64; 4];
    for i in (0..4).rev() {
        let cur = (rem << 64) | (u64::MAX as u128);
        out[i] = (cur / d) as u64;
        rem = cur % d;
    }
    out
}

/// Checks `hash_be <= target_le`, where `hash_be` is the 32-byte canonical big-endian Xelis hash
/// and `target_le` is the 4-limb little-endian `u64` target from [`target_from_difficulty`].
///
/// Matches `hashMeetsTarget_be_hash_le_target` in `tnn-miner-mango/src/coins/miners.hpp`.
#[inline(always)]
pub fn hash_meets_target(hash_be: &[u8; 32], target_le: &[u64; 4]) -> bool {
    let h3 = u64::from_be_bytes([
        hash_be[0], hash_be[1], hash_be[2], hash_be[3], hash_be[4], hash_be[5], hash_be[6],
        hash_be[7],
    ]);
    if h3 != target_le[3] {
        return h3 < target_le[3];
    }
    let h2 = u64::from_be_bytes([
        hash_be[8], hash_be[9], hash_be[10], hash_be[11], hash_be[12], hash_be[13], hash_be[14],
        hash_be[15],
    ]);
    if h2 != target_le[2] {
        return h2 < target_le[2];
    }
    let h1 = u64::from_be_bytes([
        hash_be[16], hash_be[17], hash_be[18], hash_be[19], hash_be[20], hash_be[21], hash_be[22],
        hash_be[23],
    ]);
    if h1 != target_le[1] {
        return h1 < target_le[1];
    }
    let h0 = u64::from_be_bytes([
        hash_be[24], hash_be[25], hash_be[26], hash_be[27], hash_be[28], hash_be[29], hash_be[30],
        hash_be[31],
    ]);
    h0 <= target_le[0]
}

/// Encodes thread id (1-based) and monotonic counter into a 64-bit nonce matching
/// `encode_nonce` in `tnn-miner-mango/src/tnn_cpu/common/cpu_algo.hpp`.
///
/// Layout: bits `0..16` = `(thread_id - 1) & 0xFFFF`, bits `16..24` = `epoch_or_counter & 0xFF`,
/// bits `24..64` = `counter << 24`.
#[inline(always)]
pub fn encode_nonce(base_nonce: u64, thread_id: usize) -> u64 {
    let tid_part = (thread_id.saturating_sub(1) & 0xFFFF) as u64;
    tid_part | ((base_nonce & 0xFF) << 16) | (base_nonce << 24)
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

#[inline]
pub fn format_nonce_le_hex(nonce: u64) -> String {
    hex_encode_lower(&nonce.to_le_bytes())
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
    fn target_diff_1_and_2_and_u64_max() {
        assert_eq!(target_from_difficulty(0), [u64::MAX; 4]);
        assert_eq!(target_from_difficulty(1), [u64::MAX; 4]);
        assert_eq!(
            target_from_difficulty(2),
            [u64::MAX, u64::MAX, u64::MAX, 0x7FFF_FFFF_FFFF_FFFF]
        );
        // (2^256 - 1) / (2^64 - 1) = 2^192 + 2^128 + 2^64 + 1
        assert_eq!(target_from_difficulty(u64::MAX), [1, 1, 1, 1]);
    }

    #[test]
    fn target_diff_kryptex_reference() {
        // Verify (2^256 - 1) / 10_000_000 == 1157920892373161954235709850086879078532699846656405640394575840079131 * 10^?
        // Exact arithmetic check: target * diff + rem == 2^256 - 1 with 0 <= rem < diff.
        for diff in [3u64, 17, 1024, 65537, 10_000_000, 1_234_567_890_123] {
            let t = target_from_difficulty(diff);
            let mut carry: u128 = 0;
            let mut prod = [0u64; 4];
            for i in 0..4 {
                let p = (t[i] as u128) * (diff as u128) + carry;
                prod[i] = p as u64;
                carry = p >> 64;
            }
            assert_eq!(carry, 0, "product overflowed 256 bits for diff={diff}");
            // 2^256 - 1 - prod must be < diff
            let mut borrow: u128 = 0;
            let mut rem = [0u64; 4];
            for i in 0..4 {
                let rhs = (prod[i] as u128) + borrow;
                if (u64::MAX as u128) >= rhs {
                    rem[i] = (u64::MAX as u128 - rhs) as u64;
                    borrow = 0;
                } else {
                    rem[i] = ((1u128 << 64) + (u64::MAX as u128) - rhs) as u64;
                    borrow = 1;
                }
            }
            assert_eq!(borrow, 0);
            assert_eq!(rem[1], 0);
            assert_eq!(rem[2], 0);
            assert_eq!(rem[3], 0);
            assert!(rem[0] < diff);
        }
    }

    #[test]
    fn hash_meets_target_be_hash_le_target_exact() {
        let target = target_from_difficulty(2);
        // Hash == target exactly (0x7FFF...FFFF in BE) => must pass (<=)
        let mut exact_hash = [0xFFu8; 32];
        exact_hash[0] = 0x7F;
        assert!(hash_meets_target(&exact_hash, &target));

        // Hash == target + 1 (0x8000...0000 in BE) => must fail
        let mut too_high = [0x00u8; 32];
        too_high[0] = 0x80;
        assert!(!hash_meets_target(&too_high, &target));

        // Test lowest limb tie-breaker
        let t_low = [0x10u64, 0, 0, 0];
        let mut h_eq = [0u8; 32];
        h_eq[31] = 0x10;
        assert!(hash_meets_target(&h_eq, &t_low));
        h_eq[31] = 0x11;
        assert!(!hash_meets_target(&h_eq, &t_low));
    }

    #[test]
    fn nonce_encoding_and_le_hex() {
        let n1 = encode_nonce(0x010203, 1);
        let n2 = encode_nonce(0x010203, 2);
        assert_ne!(n1, n2);
        assert_eq!(n1 & 0xFFFF, 0);
        assert_eq!(n2 & 0xFFFF, 1);
        assert_eq!((n1 >> 16) & 0xFF, 0x03);
        assert_eq!(format_nonce_le_hex(0x0102030405060708), "0807060504030201");
    }
}
