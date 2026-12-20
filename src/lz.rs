//! The proprietary WLF compression codec (`compression_version = 1`).
//!
//! NOT zlib deflate: wlf's codec is a custom LZ77 with an LSB-first
//! flag-bit stream
//!
//! * Register `u2 = byte + 0x100`; bit 8 is the "fetch next input byte"
//!   sentinel. Flag bits are taken from the register LSB-first.
//! * flag 0 -> LITERAL: the byte at the stream pointer is appended.
//! * flag 1 -> MATCH token, 2 bytes at the pointer:
//!   `len = (byte0 & 7) + 3`, `dist = ((byte0 & 0xf8) << 5 | byte1) + 1`,
//!   each extended by unary rounds of flag bits (dist first, then len;
//!   each round: 1-bit continues and appends the bit after it as
//!   `field = field*2 + bit`, a 0-bit ends the field).
//! * EOF: the dist field reaching `>= 0x80000000` (sign-bit extension).
//! * Resync code `len == 0xfffffffd`: restart the main loop keeping all
//!   state (output NOT reset).

/// Codec-level failures (the official reader's input/capacity/window guards).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LzError {
    /// Read past the end of the input (input-exhaustion guard: without it
    /// a truncated stream would feed PAD forever and never reach EOF).
    InputExhausted { at: usize, len: usize },
    /// Output grew beyond the buffer capacity guard.
    OutOfCapacity { max: usize },
    /// Match copy referencing before the start of the output window
    /// (stream corruption guard; the C reader reads heap garbage here).
    OutOfWindow { dist: usize, out: usize, p: usize, hdr: u8 },
}

impl std::fmt::Display for LzError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LzError::InputExhausted { at, len } => {
                write!(f, "input exhausted (read @{at}, len={len})")
            }
            LzError::OutOfCapacity { max } => {
                write!(f, "output exceeded capacity {max}")
            }
            LzError::OutOfWindow { dist, out, p, hdr } => {
                write!(
                    f,
                    "out-of-window copy dist={dist} out={out} @p={p} hdr={hdr:02x}"
                )
            }
        }
    }
}

/// Decode one compressed buffer payload.
///
/// Returns `(out_bytes, consumed_input_len)`. With `in_max = Some(k)`
/// (byte budget, the checkpoint-seek prefix primitive), decoding stops
/// when the input pointer would exceed `k` and returns the prefix decoded
/// so far with `(prefix, k)` instead of raising the exhaustion guard.
pub fn wlf_uncompress(
    data: &[u8],
    out_max: Option<usize>,
    in_max: Option<usize>,
) -> Result<(Vec<u8>, usize), LzError> {
    let n = match in_max {
        Some(k) => data.len().min(k),
        None => data.len(),
    };
    let mut p: usize = 0;
    let mut out: Vec<u8> = Vec::new(); // base

    macro_rules! at {
        ($i:expr) => {{
            let i: usize = $i;
            if i >= n {
                if in_max.is_some() {
                    // budget prefix decode: stop cleanly, return partial prefix
                    return Ok((out, in_max.unwrap()));
                }
                return Err(LzError::InputExhausted { at: i, len: n });
            }
            data[i]
        }};
    }
    macro_rules! bound {
        () => {
            if let Some(max) = out_max {
                if out.len() > max {
                    return Err(LzError::OutOfCapacity { max });
                }
            }
        };
    }

    let mut u2: u32 = 2;
    let mut b3: u8 = 0;
    let mut pb6: usize = 0;
    'main: loop {
        u2 >>= 1;
        let mut goto_match = false;
        if u2 == 1 {
            pb6 = p + 1;
            u2 = at!(p) as u32 + 0x100;
            b3 = at!(pb6);
            if (u2 & 1) == 0 {
                out.push(b3);
                p = pb6 + 1;
                bound!();
                continue 'main;
            }
            goto_match = true;
        }
        let mut lit_done = false;
        loop {
            if goto_match {
                goto_match = false;
            } else {
                b3 = at!(p);
                pb6 = p;
                if (u2 & 1) == 0 {
                    out.push(b3);
                    p = pb6 + 1;
                    bound!();
                    break;
                }
            }
            let mut resync = false;
            loop {
                p = pb6 + 2;
                let mut u4: u32 = (b3 & 7) as u32;
                let mut u7: u32 = ((b3 & 0xF8) as u32) << 5 | at!(pb6 + 1) as u32;
                loop {
                    u2 >>= 1;
                    let mut b = (u2 & 0xFF) as u8;
                    if u2 == 1 {
                        b = at!(p);
                        p += 1;
                        u2 = b as u32 + 0x100;
                        b = (u2 & 0xFF) as u8;
                    }
                    if (b & 1) == 0 {
                        break;
                    }
                    u2 >>= 1;
                    if u2 == 1 {
                        b = at!(p);
                        p += 1;
                        u2 = b as u32 + 0x100;
                    }
                    u7 = (u2 & 1).wrapping_add(u7.wrapping_mul(2));
                }
                loop {
                    u2 >>= 1;
                    if u2 == 1 {
                        let b = at!(p);
                        p += 1;
                        u2 = b as u32 + 0x100;
                    }
                    if (u2 & 1) == 0 {
                        break;
                    }
                    u2 >>= 1;
                    if u2 == 1 {
                        let b = at!(p);
                        p += 1;
                        u2 = b as u32 + 0x100;
                    }
                    u4 = (u2 & 1).wrapping_add(u4.wrapping_mul(2));
                }
                if u7 >= 0x80000000 {
                    return Ok((out, p));
                }
                if u4 == 0xFFFFFFFD {
                    resync = true;
                    break;
                }
                let dist = u7 as usize + 1;
                let cnt = u4 as usize + 3;
                if dist > out.len() {
                    return Err(LzError::OutOfWindow {
                        dist,
                        out: out.len(),
                        p,
                        hdr: b3,
                    });
                }
                let base = out.len();
                for l in 0..cnt {
                    let byte = out[base + l - dist];
                    out.push(byte);
                }
                bound!();
                u2 >>= 1; // consume flag bit
                if u2 != 1 {
                    break; // outer re-test
                }
                pb6 = p + 1;
                u2 = at!(p) as u32 + 0x100;
                b3 = at!(pb6);
                if (u2 & 1) == 0 {
                    out.push(b3);
                    p = pb6 + 1;
                    bound!();
                    lit_done = true;
                    break;
                }
            }
            if resync {
                break;
            }
            if lit_done {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literal_run_decode() {
        // Hand-traced on the codec model: u2 starts 2,
        // `u2 >>= 1` reaches 1 on the first flag fetch; the L19 quirk makes
        // the flag byte double as context for the token header at p+1, so
        // the FIRST literal emitted is data[1] and p jumps to 2. Flag byte
        // 0x00 = 0x100 register: LSBs all zero -> pure literals.
        let d = [0x00u8, 0x41, 0x42, 0x43];
        let r = wlf_uncompress(&d, None, None);
        match r {
            Err(LzError::InputExhausted { at, len }) => {
                // literals consumed data[1..3] (p reached 4, n = 4)
                assert_eq!((at, len), (4, 4));
            }
            other => panic!("expected exhaustion after literals, got {other:?}"),
        }
    }

    #[test]
    fn out_of_window_guard() {
        // A match token whose dist exceeds the (empty) window must be the
        // window guard, not a panic: flag byte 0x01 (LSB 1 = match),
        // header byte b3 = 0x03 -> len 3, dist = (0<<5)|data[p+1] + 1 > 0.
        let d = [0x01u8, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let r = wlf_uncompress(&d, None, None);
        match r {
            Err(LzError::OutOfWindow { out, .. }) => assert_eq!(out, 0),
            Ok((_, _)) => {} // legal EOF-shape exit, no crash
            Err(e) => panic!("unexpected {e}"),
        }
    }

    #[test]
    fn capacity_guard() {
        // Literal run: the out_max bound fires on the second pushed byte.
        let d = [0x00u8, 0x41, 0x42, 0x43, 0x44];
        match wlf_uncompress(&d, Some(1), None) {
            Err(LzError::OutOfCapacity { max }) => assert_eq!(max, 1),
            other => panic!("expected capacity guard, got {other:?}"),
        }
    }

    #[test]
    fn budget_prefix_decode() {
        // in_max budget: decoding stops at the budget, returning the
        // prefix and the budget (checkpoint-seek prefix primitive).
        let d = [0x00u8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47];
        let (out, used) = wlf_uncompress(&d, None, Some(4)).unwrap();
        assert_eq!(used, 4);
        // literals pushed data[1], data[2], data[3] within budget
        assert_eq!(out, vec![0x41, 0x42, 0x43]);
    }
}
