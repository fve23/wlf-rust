//! Legacy (format version < 0x6e) DATA-channel chain walk.
//!
//! Legacy files (ModelSim 6.x/7.x-era, G = 64 / 91) predate the
//! parcel-framed writer. Their layout:
//!
//! * The TOC record sits at `header_end` (not parcel 0x2000); its payload
//!   carries the CHANNEL(0x1b) directory ([`legacy_channel_dir`]), whose
//!   `kind == 1` (DATA) record gives the DATA chain's start parcel.
//! * Each channel content is a chain of *records* packed back-to-back:
//!   `i32BE len1 | i32BE len2` (len2 = record/checkpoint count, only when
//!   G > 0x1f; NOT part of the payload), then `abs(len1)` payload bytes at
//!   the cursor.  `len1 > 0` => wlf-LZ77 payload, `len1 < 0` => raw,
//!   `len1 == 0` => stream end.
//! * Payload windows: first parcel ends at `parcel + 0x1ff4`; continuation
//!   parcels end at `parcel + 0x1ff0` (G >= 0x46 rule — G < 0x46 keeps
//!   0x1ff4 for EVERY parcel), and continuation parcels re-read a 4-byte
//!   BE length header at parcel + 0 (G >= 0x20).
//! * G < 0x46 (v64) parcels chain via the trailer u64 BE at
//!   `parcel + 0x1ff8` (0 = sequential); links skip parcels owned by other
//!   channels (0x4000 -> 0xa000 skips 0x6000/0x8000).
//!
//! The token grammar inside the payload is unchanged legacy -> modern, so
//! the decoded payload feeds the same [`crate::events`] layer as the
//! modern DATA walk.

use crate::channel::{i32_at, u32_at, u32_at_le, u64_at, u64_at_le, BufNote, PARCEL};
use crate::error::{Error, Result};
use crate::header::Header;
use crate::lz::wlf_uncompress;

/// One CHANNEL(0x1b) record of a legacy TOC stream (byte grids validated
/// byte-exact on v64 and v91 legacy files; roles of the fields per the
/// official reader's CHANNEL gates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyChannel {
    pub num: u8,
    pub kind: u8,
    /// Master channel (only SUMMARY, kind 2, declares one: the DATA num).
    pub master: Option<u64>,
    /// Content start offset (parcel index << 13).
    pub start: usize,
}

/// Scan a legacy TOC stream for CHANNEL(0x1b) records.
pub fn legacy_channel_dir(toc: &[u8], version: u32) -> Vec<LegacyChannel> {
    let mut chans: Vec<LegacyChannel> = Vec::new();
    let mut p = 0usize;
    while p + 45 <= toc.len() {
        if toc[p] != 0x1b {
            p += 1;
            continue;
        }
        let (num, kind);
        if version >= 0x46 {
            // num is u32 BE: high 3 bytes must be zero
            if toc[p + 1..p + 4] != [0, 0, 0] {
                p += 1;
                continue;
            }
            num = toc[p + 4];
            kind = toc[p + 5];
        } else {
            num = toc[p + 1];
            kind = toc[p + 2];
        }
        if kind > 10 || num < 1 {
            p += 1;
            continue;
        }
        if version < 0x46 {
            // Compact v64 record (grid validated on all v64 channel records):
            //   kind != 2: parcel u32BE @p+15 (start >> 8), self u8 @p+28
            //              (39 B)
            //   kind == 2: master u8 @p+7, parcel u32BE @p+24, self u8
            //              @p+37                                                  (49 B)
            let master = if kind == 2 { Some(toc[p + 7] as u64) } else { None };
            let (parcel_at, self_at) = if kind == 2 { (24, 37) } else { (15, 28) };
            let val = u32_at(toc, p + parcel_at);
            // parcel value = parcel_index << 5 (start = val << 8)
            if toc[p + self_at] != num
                || toc[p + 3..p + 5] != [0, 0]
                || val == 0
                || val & 0x1f != 0
            {
                p += 1;
                continue;
            }
            chans.push(LegacyChannel { num, kind, master, start: (val as usize) << 8 });
            p += self_at + 9; // rescan after end u64
            continue;
        }
        // G >= 0x46 (v91): fields end after num(4)+kind(1)+flags(4);
        // self u8 == num at p+34 (no master) or p+43 (master u64 LE @p+10).
        let master;
        let fb;
        if toc[p + 34] == num {
            master = None;
            fb = p + 10;
        } else if p + 44 <= toc.len() && toc[p + 43] == num {
            master = Some(u64_at_le(toc, p + 10));
            fb = p + 19;
        } else {
            p += 1;
            continue;
        }
        let off = u32_at_le(toc, fb + 8); // parcel_index << 29
        if off & 0x1fff_ffff != 0 || off >> 29 < 1 {
            p += 1;
            continue;
        }
        chans.push(LegacyChannel {
            num,
            kind,
            master,
            start: (off >> 29) as usize * PARCEL,
        });
        p = fb + 21; // rescan from the content zone (end u64 + tail)
    }
    chans
}

/// Walk a legacy channel record chain from `start`; returns the
/// concatenated (decompressed) payload, per-record notes (`marker`/`total`
/// = signed len1, `count` = len2), and the final position.
pub fn read_stream_legacy(
    data: &[u8],
    start: usize,
    capacity: usize,
    version: u32,
) -> (Vec<u8>, Vec<BufNote>, usize) {
    let len = data.len();
    let mut pos = start;
    let mut raw: Vec<u8> = Vec::new();
    let mut notes: Vec<BufNote> = Vec::new();
    let mut buffers: u32 = 0;
    while pos + 8 <= len {
        let l1 = i32_at(data, pos);
        if l1 == 0 {
            notes.push(BufNote {
                buf: None,
                marker: Some(0),
                total: Some(0),
                count: None,
                raw_off: None,
                raw_len: 0,
                notes: vec![format!("stream end (len1==0) @{pos:#x}")],
            });
            break;
        }
        let mut cur = pos + 4;
        let mut l2 = None;
        if version > 0x1f {
            l2 = Some(i32_at(data, cur));
            cur += 4;
        }
        let mut n = l1.abs();
        let mut pay: Vec<u8> = Vec::new();
        let mut first = true;
        while n > 0 && cur < len {
            let base = (cur / PARCEL) * PARCEL;
            let limit = base + if first || version < 0x46 { 0x1ff4 } else { 0x1ff0 };
            let take = n.min(limit as i64 - cur as i64);
            if take <= 0 {
                break;
            }
            pay.extend_from_slice(&data[cur..cur + take as usize]);
            cur += take as usize;
            n -= take;
            if n > 0 {
                let mut nxt = base + PARCEL;
                if version < 0x46 {
                    // v64: parcels chain via trailer u64 BE @+0x1ff8
                    // (0 = sequential); links skip other channels' parcels
                    let link = if base + 0x1ff8 + 8 <= len {
                        u64_at(data, base + 0x1ff8)
                    } else {
                        0
                    };
                    if (0x1000..len as u64).contains(&link) && link % 0x10 == 0 {
                        nxt = link as usize;
                    }
                }
                cur = nxt + if version >= 0x20 { 4 } else { 0 };
            }
            first = false;
        }
        buffers += 1;
        let mut tnotes: Vec<String> = Vec::new();
        if l1 > 0 {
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
            marker: Some(l1),
            total: Some(l1),
            count: l2,
            raw_off: Some(raw.len()),
            raw_len: pay.len(),
            notes: tnotes,
        });
        raw.extend_from_slice(&pay);
        pos = cur;
    }
    (raw, notes, pos)
}

/// Legacy-file DATA entry: parse the TOC record at `header_end`, extract
/// the channel directory, and walk the DATA (kind 1) channel.  Returns
/// `(raw, notes, endpos)` like the modern walks; `notes[0]` carries the
/// directory summary.
pub fn read_stream_legacy_file(data: &[u8], hdr: &Header) -> Result<(Vec<u8>, Vec<BufNote>, usize)> {
    let version = hdr.version as u32;
    let start = hdr
        .header_end
        .ok_or_else(|| Error::NotImplemented("legacy: header_end missing".into()))?;
    let cap = hdr
        .channel_buffer
        .filter(|&c| c >= 0x2000)
        .unwrap_or(262024) as usize;
    let (toc, _tnotes, _tpos) = read_stream_legacy(data, start, cap, version);
    let chans = legacy_channel_dir(&toc, version);
    let data_ch = chans
        .iter()
        .find(|c| c.kind == 1)
        .ok_or_else(|| Error::NotImplemented("legacy TOC: no DATA (kind 1) channel record".into()))?;
    let (raw, mut notes, endpos) = read_stream_legacy(data, data_ch.start, cap, version);
    let dir = format!(
        "{} channels: {}",
        chans.len(),
        chans
            .iter()
            .map(|c| format!(
                "{}:{}@{:#x}{}",
                c.num,
                c.kind,
                c.start,
                c.master.map(|m| format!("(m{m})")).unwrap_or_default()
            ))
            .collect::<Vec<_>>()
            .join(", ")
    );
    notes.insert(
        0,
        BufNote {
            buf: None,
            marker: None,
            total: None,
            count: None,
            raw_off: None,
            raw_len: toc.len(),
            notes: vec![dir],
        },
    );
    Ok((raw, notes, endpos))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// v64 compact grid: kind == 2 SUMMARY carries the DATA master at
    /// p+7; parcel @p+24; self @p+37.
    #[test]
    fn channel_dir_compact_grid() {
        let mut toc = vec![0u8; 45 + 49];
        let p = 0;
        toc[p] = 0x1b;
        toc[p + 1] = 3; // num
        toc[p + 2] = 2; // kind SUMMARY
        toc[p + 5] = 0x30; // flags DATA+SUMMARY
        toc[p + 7] = 2; // master = DATA channel num
        toc[p + 16] = 15; // file count
        toc[p + 24..p + 28].copy_from_slice(&0x0000_0060u32.to_be_bytes()); // parcel idx 3 << 5 -> start 0x6000
        toc[p + 37] = 3; // self == num
        let chans = legacy_channel_dir(&toc, 64);
        assert_eq!(
            chans,
            vec![LegacyChannel { num: 3, kind: 2, master: Some(2), start: 0x6000 }]
        );
    }

    /// kind != 2: parcel u32BE @p+15 (= start >> 8), self u8 @p+28.
    #[test]
    fn channel_dir_compact_data() {
        let mut toc = vec![0u8; 45 + 49];
        let p = 0;
        toc[p] = 0x1b;
        toc[p + 1] = 2; // num
        toc[p + 2] = 1; // kind DATA
        toc[p + 5] = 0x30;
        toc[p + 15..p + 19].copy_from_slice(&0x0000_0040u32.to_be_bytes()); // parcel idx 2 << 5 -> start 0x4000
        toc[p + 28] = 2; // self == num
        let chans = legacy_channel_dir(&toc, 64);
        assert_eq!(
            chans,
            vec![LegacyChannel { num: 2, kind: 1, master: None, start: 0x4000 }]
        );
    }
}
