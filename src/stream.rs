//! DATA-channel buffer-chain walk (plain + compressed families).
//!
//! Model reverse-engineered from the official reader/writer's buffer
//! handling: framed buffers, the
//! parcel-pool interleave of compressed files, and the close-time tail
//! flush the writer emits when it exits.
//!
//! Framing grammar (shared with [`crate::channel`], head16/cont12/term16/
//! pad): see the module docs there.  Differences from the TOC-channel walk:
//!
//! * **Plain** (`read_stream`): the DATA parcel chain is contiguous, parcel
//!   links are followed for channel 5 only, and the close-time tail flush
//!   is UNFRAMED raw tokens from the stop position to the parcel record
//!   (present iff the record counts one buffer more than the framed chain,
//!   `nrec == buffers + 1`; token alignment confirmed with a
//!   [`crate::events::parse_stream`] length scan).
//! * **Compressed** (`read_stream_compressed`): parcels interleave ALL
//!   channels in the pool, so the walk collects every framed buffer and
//!   keeps, as DATA payload, the master==0 ones in arrival order; the
//!   close-time flush lands on the normal FRAMED path (writer calls the
//!   compress wrapper with a garbage mode arg) and is identified as the
//!   master!=0 buffer with id `buffers + 2` (compressed ids start at 2).
//!   Payload rule: `total > 0` => wlf LZ77 (a token-looking payload prefix
//!   is a decode coincidence, NOT evidence of raw).
//!
//! `total` is signed: `>0` LZ77, `<0` raw of `|total|`, `-1` full-buffer
//! capacity mode (the `0xfff9` terminator carries the authoritative total).

use std::collections::HashSet;

use crate::channel::{i32_at, u16_at, u32_at, BufNote, PARCEL};
use crate::events::{parse_stream, StreamState};
use crate::lz::wlf_uncompress;

fn stop_note(marker: u32, pos: usize) -> BufNote {
    BufNote {
        buf: None,
        marker: Some(marker as i64),
        total: None,
        count: None,
        raw_off: None,
        raw_len: 0,
        notes: vec![format!("stop: header marker {marker:#06x} @{pos:#x}")],
    }
}

/// Plain-file chain: parcel links tagged with channel 5.
fn advance_plain(data: &[u8], pos: usize) -> usize {
    let r = pos % PARCEL;
    if r != 0 && r >= 0x1FC0 {
        let base = (pos / PARCEL) * PARCEL;
        if base + 0x1FF0 + 16 <= data.len() {
            let ch = u32_at(data, base + 0x1FF0);
            let zero = u32_at(data, base + 0x1FF0 + 8);
            let link = u32_at(data, base + 0x1FF0 + 12) as usize;
            if ch == 5 && zero == 0 && (0x2000..data.len()).contains(&link)
                && link % PARCEL == 0
            {
                return link;
            }
        }
        return (base / PARCEL + 1) * PARCEL;
    }
    pos
}

/// Compressed-pool chain: links accepted for ANY channel (a parcel's record
/// tags its owner; DATA parcels are not contiguous).
fn advance_pool(data: &[u8], pos: usize) -> usize {
    let r = pos % PARCEL;
    if r != 0 && r >= 0x1FC0 {
        let base = (pos / PARCEL) * PARCEL;
        if base + 0x1FF0 + 16 <= data.len() {
            let zero = u32_at(data, base + 0x1FF0 + 8);
            let link = u32_at(data, base + 0x1FF0 + 12) as usize;
            if zero == 0 && (0x2000..data.len()).contains(&link) && link % PARCEL == 0 {
                return link;
            }
        }
        return (base / PARCEL + 1) * PARCEL;
    }
    pos
}

/// Close-time unframed tail probe (shared by plain + compressed walks):
/// raw token bytes from the walk's stop position to the parcel bookkeeping
/// record, present iff the record (chan 5) counts the tail buffer
/// (`nrec == buffers + delta`).  Leading zeros are pad + grammatically
/// valid fmt0 tokens, so token content starts at the first non-zero byte;
/// the trimmed region must tile exactly to the record (`scan == ln`) or to
/// `ln - 1` (a lone zero absorbed by the final record's value field).
fn tail_scan(
    data: &[u8],
    pos: usize,
    buffers: u32,
    delta: u32,
    raw: &mut Vec<u8>,
    notes: &mut Vec<BufNote>,
) -> usize {
    let len = data.len();
    if pos + 2 >= len {
        return pos;
    }
    let base = (pos / PARCEL) * PARCEL;
    let rec = base + 0x1FF0;
    if rec + 16 > len || pos + 2 > rec {
        return pos;
    }
    let ch = u32_at(data, rec);
    let nrec = u32_at(data, rec + 4);
    let zero = u32_at(data, rec + 8);
    if !(ch == 5 && zero == 0 && nrec == buffers + delta) {
        return pos;
    }
    let region = &data[pos..rec];
    let lead = region.iter().take_while(|&&b| b == 0).count();
    let hi = (lead + 2).min(rec - pos);
    for x in lead..hi {
        let ln = rec - (pos + x);
        let consumed = scan_tokens(data, pos + x, pos + x + ln);
        if consumed == ln || consumed + 1 == ln {
            let pay = data[pos + x..rec].to_vec();
            notes.push(BufNote {
                buf: None,
                marker: Some(0),
                total: Some(-(pay.len() as i64)),
                count: None,
                raw_off: Some(raw.len()),
                raw_len: pay.len(),
                notes: vec![format!(
                    "unframed tail {}B [{:#x}..{:#x})",
                    pay.len(),
                    pos + x,
                    rec
                )],
            });
            raw.extend_from_slice(&pay);
            return rec;
        }
    }
    // tail region present but no clean token alignment
    if let Some(last) = notes.last_mut() {
        last.notes
            .push("tail region present but no clean token alignment".to_string());
    }
    pos
}

/// Token-alignment length: repeatedly parse with a fresh state until no
/// progress; returns consumed bytes.
fn scan_tokens(data: &[u8], off: usize, seg_end: usize) -> usize {
    let mut p = off;
    while p < seg_end {
        let mut st = StreamState {
            time: 0,
            delta: 0,
            running: 1,
        };
        let (_e, p2) = parse_stream(data, p, seg_end, 2, &mut st, false);
        if p2 == p {
            break;
        }
        p = p2;
    }
    p - off
}

/// Walk the plain DATA (chan 5) buffer chain from parcel `start`; returns
/// the concatenated token payload, per-buffer notes, and final position.
pub fn read_stream(data: &[u8], start: usize, capacity: usize) -> (Vec<u8>, Vec<BufNote>, usize) {
    let len = data.len();
    let mut pos = start;
    let mut raw: Vec<u8> = Vec::new();
    let mut notes: Vec<BufNote> = Vec::new();
    let mut buffers: u32 = 0;
    let mut truncated = false;

    while pos + 16 <= len {
        let marker = u16_at(data, pos);
        if marker == 0xFFFA {
            // pad: skip 4 + len bytes
            pos = advance_plain(data, pos + 4 + u16_at(data, pos + 2) as usize);
            continue;
        }
        if (marker & 0xFFFD) != 0xFFFD {
            notes.push(stop_note(marker, pos));
            break;
        }
        let chunk = u16_at(data, pos + 2) as usize;
        let mut total = i32_at(data, pos + 4);
        let mut pay: Vec<u8> = Vec::new();
        pos += 16;
        pay.extend_from_slice(&data[pos..(pos + chunk).min(len)]);
        pos = advance_plain(data, pos + chunk);
        let mut full = if total == -1 { (capacity - 1) as i64 } else { total.abs() };
        let mut comp = total > 0;
        let mut tnotes: Vec<String> = Vec::new();
        if marker == 0xFFFD {
            let mut rem = full - chunk as i64;
            while rem > 0 {
                pos = advance_plain(data, pos);
                if pos + 12 > len {
                    tnotes.push(format!(
                        "truncated: EOF inside multi-parcel buffer (rem {rem} uncollected) @{pos:#x}"
                    ));
                    pay.clear();
                    rem = 0;
                    truncated = true;
                    break;
                }
                let m2 = u16_at(data, pos);
                if m2 == 0xFFFA {
                    pos = advance_plain(data, pos + 4 + u16_at(data, pos + 2) as usize);
                    continue;
                }
                let c2 = u16_at(data, pos + 2) as usize;
                let hdr = pos;
                pos += if m2 == 0xFFF9 { 16 } else { 12 };
                pay.extend_from_slice(&data[pos..(pos + c2).min(len)]);
                pos = advance_plain(data, pos + c2);
                rem -= c2 as i64;
                if m2 == 0xFFF9 {
                    // terminator: authoritative total
                    total = i32_at(data, hdr + 12);
                    full = total.abs();
                    comp = total > 0;
                    tnotes.push(format!("term total={total}"));
                    break;
                }
                if m2 != 0xFFFC && m2 != 0xFFFB {
                    tnotes.push(format!("bad cont marker {m2:#06x} @{hdr:#x}"));
                    break;
                }
            }
            if rem < 0 {
                tnotes.push(format!("chunk sum overrun {}", -rem));
            }
        }
        buffers += 1;
        if truncated {
            // crash truncation: payload unrecoverable -> drop and stop
            let mut n = tnotes;
            n.push("dropped partial buffer".to_string());
            notes.push(BufNote {
                buf: Some(buffers),
                marker: Some(marker as i64),
                total: Some(total),
                count: None,
                raw_off: None,
                raw_len: 0,
                notes: n,
            });
            break;
        }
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
    }
    let has_stop = notes
        .iter()
        .any(|n| n.notes.first().is_some_and(|s| s.starts_with("stop")));
    if !truncated && !has_stop && pos + 16 > len {
        notes.push(BufNote {
            buf: None,
            marker: None,
            total: None,
            count: None,
            raw_off: None,
            raw_len: 0,
            notes: vec![format!("truncation: chain reaches file EOF @{len:#x} (no stop marker)")],
        });
    }
    // close-time tail flush (plain: unframed raw tokens, record gate
    // nrec == buffers + 1)
    let pos = tail_scan(data, pos, buffers, 1, &mut raw, &mut notes);
    (raw, notes, pos)
}

/// A collected framed buffer (any channel) of the compressed walk.
#[derive(Debug, Clone)]
struct ColBuf {
    buf: u32,
    marker: u32,
    total: i64,
    master: u32,
    pay: Vec<u8>,
    rem: i64,
    tnotes: Vec<String>,
}

/// Walk the DATA (master==0) buffer chain of a COMPRESSED wlf from parcel
/// `start`: parcel-record links thread all channels' parcels; DATA payload
/// = master==0 framed buffers in arrival order; close-time tail = the
/// framed master!=0 buffer whose id == record count (buffers + 2).
pub fn read_stream_compressed(
    data: &[u8],
    start: usize,
    capacity: usize,
) -> (Vec<u8>, Vec<BufNote>, usize) {
    const HEAD16: [u32; 3] = [0xFFFF, 0xFFFD, 0xFFFE];
    const CONT12: [u32; 2] = [0xFFFC, 0xFFFB];

    let len = data.len();
    let mut pos = start;
    let mut raw: Vec<u8> = Vec::new();
    let mut notes: Vec<BufNote> = Vec::new();
    let mut buffers: u32 = 0;
    let mut seen: HashSet<usize> = HashSet::new();
    let mut cur: Option<ColBuf> = None;
    let mut collected: Vec<ColBuf> = Vec::new();

    while pos + 12 <= len && !seen.contains(&pos) {
        seen.insert(pos);
        let marker = u16_at(data, pos);
        if marker == 0xFFFA {
            pos = advance_pool(data, pos + 4 + u16_at(data, pos + 2) as usize);
            continue;
        }
        if !HEAD16.contains(&marker) && !CONT12.contains(&marker) && marker != 0xFFF9 {
            notes.push(stop_note(marker, pos));
            break;
        }
        let chunk = u16_at(data, pos + 2) as usize;
        let hdr = pos;
        let (total, buf, master, hdrlen) = if HEAD16.contains(&marker) {
            (i32_at(data, pos + 4), u32_at(data, pos + 8), u32_at(data, pos + 12), 16usize)
        } else if CONT12.contains(&marker) {
            (0i64, u32_at(data, pos + 4), u32_at(data, pos + 8), 12usize)
        } else {
            (i32_at(data, pos + 12), u32_at(data, pos + 4), u32_at(data, pos + 8), 16usize)
        };
        pos += hdrlen;
        let pay = data[pos..(pos + chunk).min(len)].to_vec();
        pos = advance_pool(data, pos + chunk);
        let mut tnotes: Vec<String> = Vec::new();
        let mut bufrec: Option<ColBuf> = None;
        if HEAD16.contains(&marker) {
            let full = if total == -1 { (capacity - 1) as i64 } else { total.abs() };
            let mut c = ColBuf {
                buf,
                marker,
                total,
                master,
                pay,
                rem: full - chunk as i64,
                tnotes: Vec::new(),
            };
            if c.rem <= 0 {
                std::mem::swap(&mut c.tnotes, &mut tnotes);
                bufrec = Some(c);
                cur = None;
            } else {
                cur = Some(c);
            }
        } else {
            // continuation / terminator
            let attach = cur.as_mut().is_some_and(|c| c.master == master);
            if attach {
                let c = cur.as_mut().unwrap();
                c.pay.extend_from_slice(&pay);
                c.rem -= chunk as i64;
                if marker == 0xFFF9 {
                    c.total = total; // authoritative
                    c.rem = total.abs() - c.pay.len() as i64;
                    tnotes.push(format!("term total={total}"));
                }
                if c.rem <= 0 {
                    std::mem::swap(&mut c.tnotes, &mut tnotes);
                    bufrec = cur.take();
                }
            } else {
                // orphan cont: the note vanishes and any
                // open buffer is abandoned
                cur = None;
            }
            let _ = hdr;
        }
        if let Some(b) = bufrec {
            collected.push(b);
        }
    }

    // crash truncation: an open buffer at chain end is unrecoverable
    if let Some(c) = &cur {
        let tot = if c.total != -1 { c.total.abs() } else { (capacity - 1) as i64 };
        notes.push(BufNote {
            buf: None,
            marker: Some(c.marker as i64),
            total: Some(c.total),
            count: None,
            raw_off: None,
            raw_len: 0,
            notes: vec![format!(
                "truncated: dropped open buffer buf={} master={} ({} of {tot}B collected)",
                c.buf,
                c.master,
                c.pay.len()
            )],
        });
    }
    let has_stop = notes
        .iter()
        .any(|n| n.notes.first().is_some_and(|s| s.starts_with("stop")));
    if !has_stop && pos + 12 > len {
        notes.push(BufNote {
            buf: None,
            marker: None,
            total: None,
            count: None,
            raw_off: None,
            raw_len: 0,
            notes: vec![format!("truncation: chain reaches file EOF @{len:#x} (no stop marker)")],
        });
    }

    // DATA stream = master==0 buffers in arrival order
    for b in collected.iter().filter(|b| b.master == 0) {
        buffers += 1;
        let mut p = b.pay.clone();
        let mut bn = b.tnotes.clone();
        if b.total > 0 {
            match wlf_uncompress(&p, Some(capacity - 1), None) {
                Ok((out, _used)) => p = out,
                Err(e) => {
                    bn.push(format!("uncompress fail ({}B): {e}", p.len()));
                    p = Vec::new();
                }
            }
        }
        notes.push(BufNote {
            buf: Some(buffers),
            marker: Some(b.marker as i64),
            total: Some(b.total),
            count: None,
            raw_off: Some(raw.len()),
            raw_len: p.len(),
            notes: bn,
        });
        raw.extend_from_slice(&p);
    }

    // framed close-time tail flush: master != 0, id == buffers + 2
    // (compressed buffer ids start at 2; the writer's close-time flush
    // takes the normal framed path on compressed files)
    let tail = collected
        .iter()
        .find(|b| b.master != 0 && b.buf == buffers + 2);
    let mut tail_done = true;
    if let Some(b) = tail {
        let (p, how) = if b.total > 0 {
            match wlf_uncompress(&b.pay, Some(capacity - 1), None) {
                Ok((out, _used)) => {
                    let how = format!("LZ77 {}B -> {}B", b.pay.len(), out.len());
                    (out, how)
                }
                Err(e) => (Vec::new(), format!("uncompress fail ({}B): {e}", b.pay.len())),
            }
        } else {
            (b.pay.clone(), "raw".to_string())
        };
        notes.push(BufNote {
            buf: None,
            marker: Some(b.marker as i64),
            total: Some(b.total),
            count: None,
            raw_off: Some(raw.len()),
            raw_len: p.len(),
            notes: vec![format!(
                "framed tail flush buf={} master={} ({how})",
                b.buf, b.master
            )],
        });
        raw.extend_from_slice(&p);
        buffers += 1;
    } else {
        tail_done = false;
    }
    // unframed tail probe fallback (only when no framed tail was found)
    if !tail_done {
        pos = tail_scan(data, pos, buffers, 2, &mut raw, &mut notes);
    }
    (raw, notes, pos)
}
