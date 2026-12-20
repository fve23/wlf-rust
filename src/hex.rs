//! Byte-string helpers (no external deps).

/// Lowercase hex of a byte slice, e.g. `[0x0d, 0x11] -> "0d11"`.
pub fn hex_bytes(d: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(d.len() * 2);
    for &b in d {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 0xF) as usize] as char);
    }
    s
}

/// FNV-1a 64-bit hash of a byte slice (fixture payload fingerprint).
pub fn fnv1a64(d: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in d {
        h = h.wrapping_mul(0x100_0000_01b3);
        h ^= b as u64;
    }
    h
}
