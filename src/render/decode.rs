//! Stream decode: event arena, seed/format helpers, segment loop with
//! the official end-cut.

use crate::events::{parse_stream, Event, StreamState, Val};
use std::collections::HashMap;

/// `fmt4` seed/override opcode family (kind-override prefix at t=0 delta 0).
pub(crate) fn is_seed_op(op: u8) -> bool {
    matches!(op, 0x3c | 0x3d | 0x3e | 0x42 | 0x43 | 0x44)
}
/// fmt1 value code, seed-aware (58-prefix checkpoint seed code 3/0xF -> 0).
pub(crate) fn seed_code(e: &Ev, legacy: bool) -> u8 {
    let mut c = if legacy { e.v.raw[0] & 3 } else { e.v.raw[0] >> 4 };
    if e.v.vio && (c == 3 || c == 0xF) && e.v.prefixes.contains(&0x58) {
        c = 0;
    }
    c
}

/// fmt1 checkpoint seed token (58-prefixed 0x68/0x6e family).
pub(crate) fn is_seed_ev(e: &Ev) -> bool {
    e.v.vio && e.v.prefixes.contains(&0x58)
}

pub(crate) fn code_of(e: &Ev, legacy: bool) -> u8 {
    if legacy {
        e.v.raw[0] & 3
    } else {
        e.v.raw[0] >> 4
    }
}

/// t=0 delta-0 seed (legacy: unknown full-byte code 2/3; modern: seed op).
pub(crate) fn seed1(e: &Ev, legacy: bool) -> bool {
    if legacy {
        return e.v.time == 0 && e.v.delta == 0 && e.v.raw.first().is_some_and(|b| b & 3 == 2 || b & 3 == 3);
    }
    is_seed_ev(e) && e.v.delta == 0
}

/// `fmt4_val`/tail helpers work on `Val`; the loop events carry the segment.
#[derive(Clone)]
pub(crate) struct Ev {
    pub(crate) v: Val,
    pub(crate) seg: u32,
}

impl Ev {
    pub(crate) fn raw(&self) -> &[u8] {
        &self.v.raw
    }
    pub(crate) fn fmt(&self) -> u8 {
        self.v.fmt
    }
    pub(crate) fn delta(&self) -> u64 {
        self.v.delta
    }
    pub(crate) fn time(&self) -> u64 {
        self.v.time
    }
    pub(crate) fn op(&self) -> u8 {
        self.v.op
    }
}

pub(crate) fn fmt4_pair(e: &Ev) -> (u32, u32) {
    let v = e.v.raw.get(..4).unwrap_or(&e.v.raw);
    let mut a = [0u8; 4];
    a[..v.len()].copy_from_slice(v);
    let unk = e
        .v
        .raw
        .get(4..8)
        .map(|u| u32::from_be_bytes([u[0], u[1], u[2], u[3]]))
        .unwrap_or(0);
    (u32::from_be_bytes(a), unk)
}

pub(crate) fn tail4(e: &Ev) -> u32 {
    let n = e.v.raw.len().min(4);
    let mut a = [0u8; 4];
    a[4 - n..].copy_from_slice(&e.v.raw[e.v.raw.len() - n..]);
    u32::from_be_bytes(a)
}

pub(crate) fn be4(e: &Ev, s: usize, e2: usize) -> u32 {
    let mut a = [0u8; 4];
    let src = e.v.raw.get(s..e2).unwrap_or(&[]);
    a[..src.len()].copy_from_slice(src);
    u32::from_be_bytes(a)
}
/// Decode output: event arena + per-(time, archive) index tables.
pub(crate) struct Decoded {
    pub(crate) arena: Vec<Ev>,
    pub(crate) f1seq: HashMap<(u64, u32), Vec<usize>>,
    pub(crate) evv: HashMap<(u64, u32), Vec<usize>>,
    pub(crate) keys: HashMap<(u64, u32), usize>,
    /// Keys in stream-insertion order (the official last-wins iteration).
    pub(crate) order: Vec<(u64, u32)>,
    pub(crate) seg_nval: HashMap<u32, usize>,
    pub(crate) seg_arch: HashMap<u32, Vec<u32>>,
    pub(crate) vals: usize,
}
pub(crate) fn seedplane(e: &Ev) -> Vec<u8> {
    if e.fmt() == 4 {
        e.raw().get(..4).unwrap_or(e.raw()).to_vec()
    } else {
        e.raw().to_vec()
    }
}

// ---------------------------------------------------------------------------
// Stream decode: segment loop with the official end-cut + segment records.
// ---------------------------------------------------------------------------

#[allow(unused_assignments)] // prev_td/prev_arch: reset per segment
pub(crate) fn decode_stream(
    payload: &[u8],
    segments: &[(usize, usize)],
    na_main: u64,
    end_cut: (u64, u64),
) -> Decoded {
    let mut d = Decoded {
        arena: Vec::new(),
        f1seq: HashMap::new(),
        evv: HashMap::new(),
        keys: HashMap::new(),
        order: Vec::new(),
        seg_nval: HashMap::new(),
        seg_arch: HashMap::new(),
        vals: 0,
    };
    let mut state = StreamState::default();
    let mut sid: u32 = 0;
    let mut prev_td: Option<(u64, u64)> = None;
    let mut prev_arch: Option<i64> = None;
    let mut cut = false;
    let mut exit_seen = false;
    for &(off, ln) in segments {
        let seg_end = off + ln;
        let mut p = off;
        prev_td = None;
        prev_arch = None;
        while p < seg_end {
            let (events, np) = parse_stream(payload, p, seg_end, na_main, &mut state, false);
            p = np;
            if events.is_empty() {
                break; // no progress: stop this segment
            }
            for e in &events {
                if let Event::Val(v) = e {
                    if v.fmt == 0 || v.an <= 0 {
                        continue;
                    }
                    if (v.time, v.delta) >= end_cut {
                        cut = true;
                        break;
                    }
                    d.vals += 1;
                    let key = (v.time, v.an as u32);
                    let td = (v.time, v.delta);
                    // fmt1 continuation: next archive, same (time, delta)
                    let cont = v.fmt == 1
                        && prev_arch.is_some_and(|pa| v.an == pa + 1)
                        && prev_td == Some(td);
                    if !cont {
                        sid += 1;
                    }
                    let idx = d.arena.len();
                    d.arena.push(Ev {
                        v: v.clone(),
                        seg: sid,
                    });
                    *d.seg_nval.entry(sid).or_default() += 1;
                    if v.fmt == 1 {
                        d.seg_arch.entry(sid).or_default().push(v.an as u32);
                    }
                    if !d.keys.contains_key(&key) {
                        d.keys.insert(key, d.order.len());
                        d.order.push(key);
                    }
                    if v.fmt == 1 {
                        d.f1seq.entry(key).or_default().push(idx);
                    } else {
                        d.evv.entry(key).or_default().push(idx);
                    }
                    prev_td = Some(td);
                    prev_arch = Some(v.an);
                }
            }
            if cut {
                break;
            }
            exit_seen = matches!(events.last(), Some(Event::Exit { .. }));
            if matches!(
                events.last(),
                Some(
                    Event::Eop { .. }
                        | Event::Exit { .. }
                        | Event::Msg { .. }
                        | Event::Unknown { .. }
                )
            ) {
                break; // MSG restarts the stream in the next segment
            }
        }
        if cut || exit_seen {
            break;
        }
    }
    d
}

// ---------------------------------------------------------------------------
// Render entry + golden-test inputs.
// ---------------------------------------------------------------------------

pub(crate) fn slice4(raw: &[u8]) -> &[u8] {
    raw.get(..4).unwrap_or(raw)
}
