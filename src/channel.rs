//! Framed-buffer chain walk for modern channels (format version > 109).
//!
//! A channel's content is a chain of *buffers* laid out over 8 KB parcels,
//! each buffer framed by a 16-byte head (multi-parcel buffers continue with
//! 12-byte headers and end with a 16-byte `0xfff9` terminator carrying the
//! authoritative total):
//!
//! ```text
//!   head   (16B) u16 marker(0xffff single | 0xfffd multi) | u16 chunk
//!                | i32 total | u32 buf | u32 master
//!   cont.  (12B) u16 marker(0xfffc | 0xfffb) | u16 chunk | u32 buf | u32 master
//!   term.  (16B) u16 0xfff9 | u16 chunk | u32 buf | u32 master | i32 total
//!   pad     (4B) u16 0xfffa | u16 len
//! ```
//!
//! `total` is signed: `>0` frames a wlf-LZ77 payload (decoded via
//! [`crate::lz`]), `<0` is raw payload of `|total|` bytes, `-1` is the
//! full-buffer capacity mode (the `0xfff9` terminator carries the real
//! total). Parcel tails hold a 16-byte writer bookkeeping record
//! `u32 chan | u32 buf | u32 0 | u32 next`; when the walking pointer lands
//! with < 64 bytes left in a parcel, that link (tagged with our channel)
//! selects the next parcel.

use crate::lz::wlf_uncompress;

pub(crate) const PARCEL: usize = 0x2000;

pub(crate) fn u16_at(d: &[u8], o: usize) -> u32 {
    u16::from_be_bytes([d[o], d[o + 1]]) as u32
}

pub(crate) fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(d[o..o + 4].try_into().unwrap())
}

pub(crate) fn i32_at(d: &[u8], o: usize) -> i64 {
    i32::from_be_bytes(d[o..o + 4].try_into().unwrap()) as i64
}

pub(crate) fn u64_at(d: &[u8], o: usize) -> u64 {
    u64::from_be_bytes(d[o..o + 8].try_into().unwrap())
}

pub(crate) fn u32_at_le(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(d[o..o + 4].try_into().unwrap())
}

pub(crate) fn u64_at_le(d: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

/// Per-buffer bookkeeping note (chain-walk audit trail).
/// `marker` is signed so the legacy chain's `len1` headers (raw when
/// negative, LZ77 when positive) pin exactly; `count` is the legacy
/// record's second header word (`l2`, the record/checkpoint count).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BufNote {
    pub buf: Option<u32>,
    pub marker: Option<i64>,
    pub total: Option<i64>,
    pub count: Option<i64>,
    pub raw_off: Option<usize>,
    pub raw_len: usize,
    pub notes: Vec<String>,
}

fn empty_note(notes: Vec<String>) -> BufNote {
    BufNote {
        buf: None,
        marker: None,
        total: None,
        count: None,
        raw_off: None,
        raw_len: 0,
        notes,
    }
}

/// Walk the framed-buffer chain of channel `chan` starting at parcel
/// `start`; returns the concatenated (decompressed) payload bytes, the
/// per-buffer notes, and the final walking position.
///
/// Crash truncation is a first-class path: an open multi-parcel buffer at
/// EOF, or a chain that runs off the file end without a stop marker, is
/// reported as a note, not an error.
pub fn read_channel(
    data: &[u8],
    start: usize,
    capacity: usize,
    chan: u32,
) -> (Vec<u8>, Vec<BufNote>, usize) {
    let len = data.len();
    let mut pos = start;
    let mut raw: Vec<u8> = Vec::new();
    let mut notes: Vec<BufNote> = Vec::new();
    let mut buffers: u32 = 0;

    let advance = |data: &[u8], pos: usize| -> usize {
        let r = pos % PARCEL;
        if r != 0 && r >= 0x1FC0 {
            let base = (pos / PARCEL) * PARCEL;
            if base + 0x1FF0 + 16 <= data.len() {
                let ch = u32_at(data, base + 0x1FF0);
                let zero = u32_at(data, base + 0x1FF0 + 8);
                let link = u32_at(data, base + 0x1FF0 + 12) as usize;
                if ch == chan && zero == 0 && (0x2000..data.len()).contains(&link)
                    && link % PARCEL == 0
                {
                    return link;
                }
            }
            return (base / PARCEL + 1) * PARCEL;
        }
        pos
    };

    while pos + 16 <= len {
        let marker = u16_at(data, pos);
        if marker == 0xFFFA {
            pos = advance(data, pos + 4 + u16_at(data, pos + 2) as usize);
            continue;
        }
        if (marker & 0xFFFD) != 0xFFFD {
            notes.push(empty_note(vec![format!(
                "stop: header marker {marker:#06x} @{pos:#x}"
            )]));
            break;
        }
        let chunk = u16_at(data, pos + 2) as usize;
        let mut total = i32_at(data, pos + 4);
        // buf = u32_at(data, pos + 8), master = u32_at(data, pos + 12):
        // read by the official chain walker; the per-chan filter lives in
        // the DATA walk ([`crate::stream`]), not needed for the payload
        // bytes here.
        let mut pay: Vec<u8> = Vec::new();
        pos += 16;
        pay.extend_from_slice(&data[pos..(pos + chunk).min(len)]);
        pos = advance(data, pos + chunk);
        let mut consumed = pay.len() as i64;
        let mut full = if total == -1 { (capacity - 1) as i64 } else { total.abs() };
        let mut comp = total > 0;
        let mut tnotes: Vec<String> = Vec::new();
        if marker == 0xFFFD {
            let known = total != -1;
            let mut rem = full - consumed;
            while rem > 0 || !known {
                if pos + 12 > len {
                    // crash truncation at EOF
                    tnotes.push(format!(
                        "truncated: EOF inside multi-parcel buffer \
                         (rem {rem} uncollected) @{pos:#x}"
                    ));
                    break;
                }
                let m2 = u16_at(data, pos);
                if m2 == 0xFFFA {
                    pos = advance(data, pos + 4 + u16_at(data, pos + 2) as usize);
                    continue;
                }
                let c2 = u16_at(data, pos + 2) as usize;
                let hdr = pos;
                pos += if m2 == 0xFFF9 { 16 } else { 12 };
                pay.extend_from_slice(&data[pos..(pos + c2).min(len)]);
                pos = advance(data, pos + c2);
                consumed += c2 as i64;
                if m2 == 0xFFF9 {
                    total = i32_at(data, hdr + 12); // authoritative
                    full = total.abs();
                    comp = total > 0;
                    tnotes.push(format!("term total={total}"));
                    break;
                }
                if m2 != 0xFFFC && m2 != 0xFFFB {
                    tnotes.push(format!("bad cont marker {m2:#06x} @{hdr:#x}"));
                    break;
                }
                rem = full - consumed;
            }
            if consumed > full {
                tnotes.push(format!("chunk sum overrun {}", consumed - full));
            }
        }
        buffers += 1;
        if comp {
            match wlf_uncompress(&pay, Some(capacity - 1), None) {
                Ok((p, _used)) => pay = p,
                Err(e) => {
                    tnotes.push(format!("uncompress fail ({} bytes): {e}", pay.len()));
                    pay = Vec::new();
                }
            }
        }
        notes.push(BufNote {
            buf: Some(buffers),
            marker: Some(marker as i64),
            total: Some(total),
            count: None,
            raw_off: Some(raw.len()),
            raw_len: pay.len(),
            notes: tnotes,
        });
        raw.extend_from_slice(&pay);
        if marker == 0xFFFF {
            break; // final partial buffer (chunk authoritative)
        }
    }
    let has_stop = notes.iter().any(|n| {
        n.notes
            .first()
            .map_or(false, |s| s.starts_with("stop"))
    });
    if !has_stop && pos + 16 > len {
        notes.push(empty_note(vec![format!(
            "truncation: chain reaches file EOF @{len:#x} (no stop marker)"
        )]));
    }
    // Last partial buffer living in a parcel owned by other bookkeeping
    // (CONTEXT: 0xffff head with master == chan, in the INDEX-owned
    // parcel): scan forward parcel-wise for it.
    if notes.is_empty() || notes.last().unwrap().marker != Some(0xFFFF) {
        let mut p = start + PARCEL;
        while p + 16 <= len {
            let m = u16_at(data, p);
            if m == 0xFFFF && (i32_at(data, p + 12) as u32) == chan {
                let c = u16_at(data, p + 2) as usize;
                notes.push(BufNote {
                    buf: Some(buffers + 1),
                    marker: Some(m as i64),
                    total: Some(i32_at(data, p + 4)),
                    count: None,
                    raw_off: Some(raw.len()),
                    raw_len: c,
                    notes: vec![format!("partial buffer @{p:#x}")],
                });
                raw.extend_from_slice(&data[p + 16..(p + 16 + c).min(len)]);
                break;
            }
            p += PARCEL;
        }
    }
    (raw, notes, pos)
}

/// TOC/parcel block headers: `u32 (0xffff0000|len) | u32 -len | u32 type |
/// u32 count`, payload after the 16-byte header. Kept for the parcel
/// block directory.
#[allow(dead_code)]
pub fn blocks(data: &[u8], off: usize, end: usize) -> Vec<(usize, u32, u32, u32)> {
    let mut out = Vec::new();
    let mut r = off;
    while r + 8 <= end {
        let n = u32_at(data, r);
        let neg = u32_at(data, r + 4);
        let size = n & 0xFFFF;
        if (n & 0xFFFF_0000) == 0xFFFF_0000 && neg == (size.wrapping_neg() & 0xFFFF_FFFF) {
            let typ = u32_at(data, r + 8);
            let count = u32_at(data, r + 12);
            out.push((r, size, typ, count));
            r += 16 + size as usize;
        } else {
            break;
        }
    }
    out
}
