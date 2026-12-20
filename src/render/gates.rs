//! Gate flags: mti release window, live-checkpoint presence, full-byte
//! family + legacy-VHDL design detection.

use super::layout::Row;
use crate::events::{parse_stream, Event, StreamState};
use crate::header::Header;

// ---------------------------------------------------------------------------
// Gate flags (mti release window + live-checkpoint pair-path cross)
// ---------------------------------------------------------------------------

/// mti string parses to a "newest" release: unparseable, major >= 2024, or
/// an empty/malformed minor part.
pub fn mti_new(s: &str) -> bool {
    let dot = match s.find('.') {
        Some(0) | None => return true, // no dot / leading dot: unparseable -> newest
        Some(i) => i,
    };
    let major_new = s[..dot].parse::<i32>().map(|v| v >= 2024).unwrap_or(true);
    // minor after the dot must start with a digit: '2024.' / '2023. ' are
    // malformed -> newest, even when major < 2024
    let minor = &s[dot + 1..];
    if !minor.starts_with(|c: char| c.is_ascii_digit()) {
        return true;
    }
    major_new
}

/// Canonical releases of the seed-silent window {10.7[a-c], 2023.x}
/// (anchored match, no trimming: ' 10.7c' / '10.7c ' are NOT silent
/// releases).
pub fn mti_silent_release(s: &str) -> bool {
    // the official matcher tolerates exactly one trailing newline
    let s = s.strip_suffix('\n').unwrap_or(s);
    // strip a trailing `_N` release suffix (only digits, one underscore)
    let core = match s.split_once('_') {
        Some((c, n)) if !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()) => c,
        Some((_, _)) => return false,
        None => s,
    };
    match core.split('.').collect::<Vec<_>>().as_slice() {
        // `10.7[a-c]`: the minor field is the whole `7x`
        ["10", v] => v.len() == 2 && v.starts_with('7') && matches!(v[1..].chars().next().unwrap(), 'a' | 'b' | 'c'),
        ["2023", minor] => !minor.is_empty() && minor.chars().all(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// INDEX channel carries >= 1 checkpoint record (`ck5 >= 1`) => the
/// checkpoint-restore reader (pair path) is active. Sentinel-only / missing
/// / truncated INDEX => full-scan reader.
pub fn has_live_checkpoint(data: &[u8], h: &Header) -> bool {
    let cap = h.channel_buffer.filter(|&c| c >= 0x2000).unwrap_or(262024) as usize;
    let (toc_raw, _n, _s) = crate::channel::read_channel(data, 0x2000, cap, 0);
    let ctx = crate::toc::collect(&toc_raw, h.version as u32);
    let Some(idx) = ctx.channels.iter().find(|c| c.kind == 6) else {
        return false;
    };
    let (raw, _n, _e) = crate::channel::read_channel(
        data,
        idx.parcel as usize,
        h.channel_buffer.unwrap_or(0) as usize,
        idx.num,
    );
    let size = if h.version < 0x46 { 34 } else { 37 };
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            0x1C => return false,
            0x0F => {
                if i + size > raw.len() {
                    return false; // truncated record: stop
                }
                let ck5 = u32::from_be_bytes([raw[i + 1], raw[i + 2], raw[i + 3], raw[i + 4]]);
                if ck5 >= 1 {
                    return true;
                }
                i += size;
            }
            0x21 => {
                if i + 13 > raw.len() {
                    return false;
                }
                i += 13;
            }
            _ => return false, // stream ends at a non-ckpt token
        }
    }
    false
}
/// Detect the full-byte VHDL net-code family (SiavashShams ver 121): the
/// first byte of 1-byte fmt1 payloads is a full vl_net_to_str code
/// (0xd8/0xd9/0xdb/0x02/0xff/0x5d ...) for >= 50% of them.
pub fn detect_full_bytes(payload: &[u8], segments: &[(usize, usize)]) -> bool {
    const MARK: [u8; 14] = [
        0x02, 0xFF, 0x5C, 0x5D, 0x5E, 0x5F, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF,
    ];
    let mut n = 0usize;
    let mut m = 0usize;
    let mut state = StreamState::default();
    let num_arch = 1 << 30; // validity scan: range-agnostic
    for &(off, ln) in segments {
        let end = off + ln;
        let mut p = off;
        while p < end {
            let (ev, np) = parse_stream(payload, p, end, num_arch, &mut state, false);
            p = np;
            if ev.is_empty() {
                break;
            }
            for e in &ev {
                if let Event::Val(v) = e {
                    if v.fmt == 1 && v.an > 0 && v.raw.len() == 1 {
                        n += 1;
                        m += usize::from(MARK.contains(&v.raw[0]));
                        if n >= 40000 {
                            return m as f64 / n as f64 >= 0.5;
                        }
                    }
                }
            }
            match ev.last().unwrap() {
                Event::Eop { .. } | Event::Exit { .. } | Event::Msg { .. }
                | Event::Unknown { .. }
                | Event::Truncated { .. } => break,
                _ => {}
            }
        }
    }
    n > 0 && m as f64 / n as f64 >= 0.5
}

/// kind-1 array parents + kind-3 enum element rows; also bare kind-3
/// scalar designs (std_ulogic scalars with NO kind-1 parent).
pub fn is_legacy_vhdl(rows: &[Row]) -> bool {
    let has3 = rows.iter().any(|r| r.kind == 3);
    if rows.iter().any(|r| r.sub > 0 && r.kind == 1) {
        return has3;
    }
    has3 && rows.iter().all(|r| matches!(r.kind, 0 | 1 | 3))
}
