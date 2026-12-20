//! The DATA-channel event token stream.
//!
//! Grammar reverse-engineered from the official reader's scan loop.
//!
//! Format-17.2x DATA stream (big-endian tokens):
//!
//! ```text
//!   time tokens:   0x1b [u8]  0x56 [u16]  0x57 [u32]   time += (delta := 0)
//!                  0x1c [u64]                          time =  (delta := 0)
//!   delta tokens:  0x1d [u8]  0x1e [u32]               delta  =
//!   control:       0x1a EOP | 0x19 exit | 0x18 [an32] CLRFLAG
//!                  0x38 next-buffer | 0x54 nop
//!   prefixes:      0x52/0x53/0x55 | 0x58 [fmt] kind-override | 0x37 flush
//!   value tokens:  archive number ("an"): abs = direct u8/u16/u32;
//!                  rel = chain + signed delta.  The chain ("running") is the
//!                  archive number of the LAST WRITTEN value; abs tokens set
//!                  it, rel tokens add, time/delta/control leave it untouched;
//!                  chain starts at 0.  Out-of-range writes (an == 0 or
//!                  an >= num_arch) are skipped by the reader, chain stays.
//!     abs an8 0x0c-0x0f + aliases 0x00-0x0b (op//4 = an-width group,
//!     op%4 = fmt), abs an16 0x10-0x13, abs an32 0x14-0x17,
//!     rel an8 0x1f-0x22 (+prefixed 0x2b-0x2e), rel an16 0x23-0x26
//!     (+0x2f-0x32), rel an32 0x27-0x2a (+0x33-0x36),
//!     fmt4 abs 0x39/0x3a/0x3b (+0x3c/0x3d/0x3e),
//!     fmt4 rel 0x3f/0x40/0x41 (+0x42/0x43/0x44)
//!   value-in-opcode 0x59..0x70: group bases 0x59 + 6k, slots
//!     abs8, abs16, abs32, rel8, rel16, rel32, value code = VIO_CODES[k]
//!     = [0,1,3,2][k] -> '0','1','x','z'
//!   tail family 0x71..0xff: abs8 + 1-byte operand, value in opcode
//!   fmt1 (1B): hi nibble = 4-bit code / binary value, 0xff = unset
//!   fmt2 (4B) / fmt3 (8B): per-bit 4-bit codes MSB-first
//!   fmt4 (8B) = new4 + old4 (transition with previous value)
//!   0x45 message record | 0x46..0x51 fan-in/transaction: [an][len][blob]
//! ```
//!
//! EOF is a first-class terminator: a crash-truncated stream cut mid-token
//! yields a `Truncated` event at the cut, never a panic.  EOP/EXIT/MSG/
//! Truncated stop the segment; the multi-segment driver in [`crate::stream`]
//! restarts after MSG and carries [`StreamState`] across buffer boundaries.

use crate::hex::hex_bytes;

/// Value code table: 4-bit codes 0..3 are `'0' '1' 'x' 'z'` (MVL9);
/// 4..15 are VHDL strengths `St0..St11` (unused by the raw event layer,
/// kept for the renderer).
pub const CODES: [&str; 16] = [
    "0", "1", "x", "z", "St0", "St1", "St2", "St3", "St4", "St5", "St6", "St7", "St8", "St9",
    "St10", "St11",
];

/// Value-in-opcode group codes (opcode groups 0x59..0x70; groups 2/3 are
/// x/z — pinned by real-file sweeps).
pub const VIO_CODES: [u8; 4] = [0, 1, 3, 2];

/// Value carried by the tail family 0x71..0xff (the value is encoded in
/// the opcode; layout validated on real files).
pub fn tail_vio_value(op: u8) -> u8 {
    VIO_CODES[((op as usize - 0x59) / 6) % 4]
}

/// Payload byte counts per fmt (fmt4 = new4 + old4).
pub const FMT_BYTES: [usize; 5] = [0, 1, 4, 8, 8];

/// Per-bit 4-bit codes, MSB-first (fmt2/fmt3/fmt4 payload).
pub fn unpack_codes(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() * 2);
    for &b in raw {
        out.push(b >> 4);
        out.push(b & 0xF);
    }
    out
}

/// Stream state carried across buffer boundaries: writer flushes split the
/// token stream, so time/delta/chain (`running`) are seeded on entry to a
/// segment and saved back on exit (EOP/EXIT/MSG/UNKNOWN/EOF/end).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamState {
    pub time: u64,
    pub delta: u64,
    pub running: u32,
}

/// A value write (kind VAL) or an out-of-range write the reader skips
/// (kind SKIP).  `codes()`/`old()` carry the decoded value; this is the
/// raw layer — name/width/display rendering lives in [`crate::render`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Val {
    pub op: u8,
    /// Computed archive number (rel targets may fall out of range: SKIP).
    pub an: i64,
    pub fmt: u8,
    pub raw: Vec<u8>,
    pub vio: bool,
    pub prefixes: Vec<u8>,
    pub kind_ov: Option<u8>,
    pub time: u64,
    pub delta: u64,
    pub pos: usize,
}

impl Val {
    /// fmt2/3/4 payload as per-bit 4-bit codes, MSB-first.
    pub fn codes(&self) -> Vec<u8> {
        match self.fmt {
            2 | 3 => unpack_codes(&self.raw),
            4 => unpack_codes(&self.raw[..self.raw.len().min(4)]),
            _ => Vec::new(),
        }
    }

    /// fmt4 old-plane bytes (raw[4..]); the writer's transition record.
    pub fn old(&self) -> &[u8] {
        &self.raw[self.raw.len().min(4)..]
    }
}

/// One decoded event token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Value write, archive in range (`0 < an < num_arch`).
    Val(Val),
    /// Value write the reader skips (invalid archive number).
    Skip(Val),
    /// 0x1a end of packet.
    Eop { time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// 0x19 exit.
    Exit { time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// 0x45 message record: stream parsing stops, the driver restarts after.
    Msg { time: u64, delta: u64 },
    /// Unrecognized opcode: desync, segment stops.
    Unknown { op: u8, time: u64, delta: u64 },
    /// 0x18 clear "has-changed" flag for archive.
    ClrFlag { op: u8, an: u32, time: u64, delta: u64 },
    /// 0x46..0x51 fan-in/transaction event.
    Fan { op: u8, an: u32, len: u32, blob: Vec<u8>, time: u64, delta: u64 },
    /// Trace-only (parse_stream `trace=true`).
    Time { op: u8, dt: u64, time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// Trace-only absolute time set (0x1c).
    TimeSet { op: u8, set: u64, time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// Trace-only delta token.
    Delta { op: u8, d: u64, time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// Trace-only nop (0x54).
    Nop { op: u8, time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// Trace-only next-buffer marker (0x38).
    NextBuf { op: u8, time: u64, delta: u64, prefixes: Vec<u8>, pos: usize },
    /// EOF cut mid-token (crash truncation; reported as an event, never fatal).
    Truncated { at: usize, need: usize, time: u64, delta: u64 },
}

impl Event {
    /// Kind label (stable string form used by the golden fixtures).
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Val(_) => "VAL",
            Event::Skip(_) => "SKIP",
            Event::Eop { .. } => "EOP",
            Event::Exit { .. } => "EXIT",
            Event::Msg { .. } => "MSG",
            Event::Unknown { .. } => "UNKNOWN",
            Event::ClrFlag { .. } => "CLRFLAG",
            Event::Fan { .. } => "FAN",
            Event::Time { .. } => "TIME",
            Event::TimeSet { .. } => "TIMESET",
            Event::Delta { .. } => "DELTA",
            Event::Nop { .. } => "NOP",
            Event::NextBuf { .. } => "NEXTBUF",
            Event::Truncated { .. } => "TRUNCATED",
        }
    }

    /// Canonical event row (`EVENT\tidx\tkind\t...`) — the stable string
    /// form the golden fixtures pin, so the token-grammar semantics are
    /// compared field-for-field.
    pub fn canon(&self, idx: usize) -> String {
        let mut c = vec![
            "EVENT".to_string(),
            idx.to_string(),
            self.kind().to_string(),
        ];
        let push = |c: &mut Vec<String>, s: String| c.push(s);
        match self {
            Event::Val(v) | Event::Skip(v) => {
                push(&mut c, format!("op=0x{:x}", v.op));
                push(&mut c, format!("time={}", v.time));
                push(&mut c, format!("delta={}", v.delta));
                push(&mut c, format!("pos=0x{:x}", v.pos));
                push(&mut c, format!("pre={}", hex_bytes(&v.prefixes)));
                push(&mut c, format!("an={}", v.an));
                push(&mut c, format!("fmt={}", v.fmt));
                push(&mut c, format!("raw={}", hex_bytes(&v.raw)));
                push(&mut c, format!("vio={}", v.vio as u8));
                match v.kind_ov {
                    Some(k) => push(&mut c, format!("ov=0x{k:x}")),
                    None => push(&mut c, "ov=-".to_string()),
                }
                match v.fmt {
                    // `disp_raw`: the old-value field is set only on the
                    // abs/rel emit path — fmt 0/1 carry the raw byte as
                    // `old`, fmt 4 carries the old-plane `raw[4..8]`;
                    // fmt 2/3 and the VIO-family writes have no `old`.
                    0 | 1 if !v.vio => push(&mut c, format!("old={}", hex_bytes(&v.raw))),
                    4 if !v.vio => push(&mut c, format!("old={}", hex_bytes(v.old()))),
                    _ => {}
                }
            }
            Event::Eop { time, delta, prefixes, pos }
            | Event::Exit { time, delta, prefixes, pos } => {
                let op = if self.kind() == "EOP" { 0x1a } else { 0x19 };
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("pos=0x{pos:x}"));
                push(&mut c, format!("pre={}", hex_bytes(prefixes)));
            }
            Event::Msg { time, delta } => {
                push(&mut c, "op=0x45".to_string());
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, "pre=".to_string());
            }
            Event::Unknown { op, time, delta } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, "pre=".to_string());
            }
            Event::ClrFlag { op, an, time, delta } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, "pre=".to_string());
                push(&mut c, format!("an={an}"));
            }
            Event::Fan { op, an, len, blob, time, delta } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, "pre=".to_string());
                push(&mut c, format!("an={an}"));
                push(&mut c, format!("len={len}"));
                push(&mut c, format!("blob={}", hex_bytes(blob)));
            }
            Event::Time { op, dt, time, delta, prefixes, pos } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("pos=0x{pos:x}"));
                push(&mut c, format!("pre={}", hex_bytes(prefixes)));
                push(&mut c, format!("dt={dt}"));
            }
            Event::TimeSet { op, set, time, delta, prefixes, pos } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("pos=0x{pos:x}"));
                push(&mut c, format!("pre={}", hex_bytes(prefixes)));
                push(&mut c, format!("set={set}"));
            }
            Event::Delta { op, d, time, delta, prefixes, pos } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("pos=0x{pos:x}"));
                push(&mut c, format!("pre={}", hex_bytes(prefixes)));
                push(&mut c, format!("d={d}"));
            }
            Event::Nop { op, time, delta, prefixes, pos }
            | Event::NextBuf { op, time, delta, prefixes, pos } => {
                push(&mut c, format!("op=0x{op:x}"));
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("pos=0x{pos:x}"));
                push(&mut c, format!("pre={}", hex_bytes(prefixes)));
            }
            Event::Truncated { at, need, time, delta } => {
                push(&mut c, format!("time={time}"));
                push(&mut c, format!("delta={delta}"));
                push(&mut c, format!("at={at:x}"));
                push(&mut c, format!("need={need}"));
            }
        }
        c.join("\t")
    }
}

// ---- EOF-safe big-endian readers (EOF reports a Truncated event at the
// cut instead of failing) --------------------------------------------------

fn g_u8(d: &[u8], o: usize) -> Option<u8> {
    d.get(o).copied()
}
fn g_u16(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]) as u64)
}
fn g_u32(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_be_bytes)
        .map(|v| v as u64)
}
fn g_u64(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8)
        .and_then(|b| b.try_into().ok())
        .map(u64::from_be_bytes)
}
/// `data[o..o+n]` clamped to the slice end (tolerant read: a short tail
/// yields the bytes present, the cut is handled by the caller).
fn g_bytes<'a>(d: &'a [u8], o: usize, n: usize) -> Option<&'a [u8]> {
    if o > d.len() {
        return None;
    }
    Some(&d[o..(o + n).min(d.len())])
}

fn neg(v: u64, nbits: u32) -> i64 {
    if v >= (1u64 << (nbits - 1)) {
        v as i64 - (1i64 << nbits)
    } else {
        v as i64
    }
}

/// Decode tokens in `data[off..end]`.  `state` is seeded on entry and
/// written back on exit so multi-buffer streams parse segment-by-segment.
/// `trace=true` also emits TIME/DELTA/NOP control tokens (token-level
/// audit of time accumulation).  Returns `(events, consumed_to)`.
pub fn parse_stream(
    data: &[u8],
    off: usize,
    end: usize,
    num_arch: u64,
    state: &mut StreamState,
    trace: bool,
) -> (Vec<Event>, usize) {
    let mut p = off;
    let mut time = state.time;
    let mut delta = state.delta;
    let mut running: i64 = state.running as i64;
    let mut kind_ov: Option<u8> = None;
    let mut prefixes: Vec<u8> = Vec::new();
    let mut events: Vec<Event> = Vec::new();

    macro_rules! save {
        () => {
            state.time = time;
            state.delta = delta;
            state.running = running.max(0) as u32;
        };
    }
    // val_event chain: abs sets the chain for a valid write only.
    macro_rules! chain_abs {
        ($an:expr) => {
            if $an > 0 && $an < num_arch as i64 {
                running = $an;
            }
        };
    }
    macro_rules! chain_rel {
        ($d:expr) => {{
            let t = running + $d;
            if t > 0 && t < num_arch as i64 {
                running = t;
            }
            t
        }};
    }
    // val_event: emit + chain is handled by callers (the chain updates run
    // before the emit).
    // `ov` = kind-override: recorded ONLY on the abs/rel family path (a
    // 0x58 prefix before a VIO/tail token stays live to attach to the NEXT
    // abs/rel write — writer/reader quirk reproduced verbatim).
    macro_rules! val_event {
        ($op:expr, $an:expr, $fmt:expr, $raw:expr, $vio:expr, $ov:expr) => {{
            let an = $an;
            let v = Val {
                op: $op,
                an,
                fmt: $fmt,
                raw: $raw,
                vio: $vio,
                prefixes: prefixes.clone(),
                kind_ov: $ov,
                time,
                delta,
                pos: p,
            };
            let ev = if an > 0 && an < num_arch as i64 {
                Event::Val(v)
            } else {
                Event::Skip(v)
            };
            events.push(ev);
            prefixes.clear();
            // `kind_ov` is consumed ONLY on the abs/rel path (the site
            // passes `kind_ov.take()`, which consumes it); VIO-family
            // sites leave it live to attach to the NEXT abs/rel write.
        }};
    }
    macro_rules! truncated {
        ($need:expr) => {{
            save!();
            events.push(Event::Truncated { at: p, need: $need, time, delta });
            return (events, p);
        }};
    }

    macro_rules! read_signed_nb {
        ($nb:expr) => {{
            let v = match $nb {
                1 => {
                    let Some(v) = g_u8(data, p) else {
                        truncated!(1)
                    };
                    neg(v as u64, 8)
                }
                2 => {
                    let Some(v) = g_u16(data, p) else {
                        truncated!(2)
                    };
                    neg(v, 16)
                }
                _ => {
                    let Some(v) = g_u32(data, p) else {
                        truncated!(4)
                    };
                    neg(v, 32)
                }
            };
            p += $nb;
            v
        }};
    }

    while p < end {
        let op = data[p];
        p += 1;

        // ---- time / delta / control ----
        match op {
            0x1a => {
                // EOP
                save!();
                events.push(Event::Eop { time, delta, prefixes, pos: p });
                return (events, p);
            }
            0x19 => {
                save!();
                events.push(Event::Exit { time, delta, prefixes, pos: p });
                return (events, p);
            }
            0x1b => {
                let Some(dt) = g_u8(data, p) else { truncated!(1) };
                time += dt as u64;
                delta = 0;
                p += 1;
                if trace {
                    events.push(Event::Time { op, dt: dt as u64, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x56 => {
                let Some(dt) = g_u16(data, p) else { truncated!(2) };
                time += dt;
                delta = 0;
                p += 2;
                if trace {
                    events.push(Event::Time { op, dt, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x57 => {
                let Some(dt) = g_u32(data, p) else { truncated!(4) };
                time += dt;
                delta = 0;
                p += 4;
                if trace {
                    events.push(Event::Time { op, dt, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x1c => {
                let Some(tnew) = g_u64(data, p) else { truncated!(8) };
                time = tnew;
                delta = 0;
                p += 8;
                if trace {
                    events.push(Event::TimeSet { op, set: tnew, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x1d => {
                let Some(d) = g_u8(data, p) else { truncated!(1) };
                delta = d as u64;
                p += 1;
                if trace {
                    events.push(Event::Delta { op, d: d as u64, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x1e => {
                let Some(d) = g_u32(data, p) else { truncated!(4) };
                delta = d;
                p += 4;
                if trace {
                    events.push(Event::Delta { op, d, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p });
                }
                continue;
            }
            0x54 | 0x38 => {
                if trace {
                    let ev = if op == 0x54 {
                        Event::Nop { op, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p }
                    } else {
                        Event::NextBuf { op, time, delta, prefixes: std::mem::take(&mut prefixes), pos: p }
                    };
                    events.push(ev);
                }
                continue;
            }
            0x18 => {
                let Some(an) = g_u32(data, p) else { truncated!(4) };
                events.push(Event::ClrFlag { op, an: an as u32, time, delta });
                p += 4;
                continue;
            }
            // ---- prefixes ----
            0x52 | 0x53 | 0x55 => {
                prefixes.push(op);
                continue;
            }
            0x58 => {
                let Some(k) = g_u8(data, p) else { truncated!(1) };
                kind_ov = Some(k);
                prefixes.push(0x58);
                p += 1;
                continue;
            }
            // ---- message record ----
            0x45 => {
                save!();
                events.push(Event::Msg { time, delta });
                return (events, p);
            }
            // buffer-flush prefix (writer emits 0x37 at each flush; the
            // prefixed value event may land in the next buffer)
            0x37 => {
                prefixes.push(op);
                continue;
            }
            _ => {}
        }

        // ---- fan/tx events 0x46..0x51 ----
        if (0x46..=0x51).contains(&op) {
            let an = if op <= 0x4b {
                let Some(v) = g_u8(data, p) else { truncated!(1) };
                p += 1;
                v as u64
            } else if op <= 0x4f {
                let Some(v) = g_u16(data, p) else { truncated!(2) };
                p += 2;
                v
            } else {
                let Some(v) = g_u32(data, p) else { truncated!(4) };
                p += 4;
                v
            };
            let Some(v) = g_u8(data, p) else { truncated!(1) };
            let mut ln = v as u64;
            p += 1;
            if ln == 0xff {
                let Some(v) = g_u32(data, p) else { truncated!(4) };
                ln = v;
                p += 4;
            }
            let Some(blob) = g_bytes(data, p, ln as usize) else { truncated!(ln as usize) };
            let blob = blob.to_vec();
            p += ln as usize;
            events.push(Event::Fan { op, an: an as u32, len: ln as u32, blob, time, delta });
            continue;
        }

        // ---- tail family 0x71..0xff: abs8 + 1-byte operand, value in opcode ----
        if op >= 0x71 {
            let Some(v) = g_u8(data, p) else { truncated!(1) };
            let an = v as i64;
            p += 1;
            chain_abs!(an);
            let val = tail_vio_value(op);
            val_event!(op, an, 1u8, vec![val << 4], true, None);
            continue;
        }

        // ---- value-in-opcode family 0x59..0x70 ----
        if (0x59..=0x70).contains(&op) {
            let k = (op - 0x59) / 6;
            let slot = (op - 0x59) % 6;
            let val = VIO_CODES[k as usize];
            let idx = slot as usize; // 0..5
            let anoff = [1usize, 2, 4, 1, 2, 4][idx];
            let operand = match anoff {
                1 => {
                    let Some(v) = g_u8(data, p) else { truncated!(1) };
                    p += 1;
                    v as u64
                }
                2 => {
                    let Some(v) = g_u16(data, p) else { truncated!(2) };
                    p += 2;
                    v
                }
                _ => {
                    let Some(v) = g_u32(data, p) else { truncated!(4) };
                    p += 4;
                    v
                }
            };
            let an = if idx >= 3 {
                chain_rel!(neg(operand, (anoff * 8) as u32))
            } else {
                chain_abs!(operand as i64);
                operand as i64
            };
            val_event!(op, an, 1u8, vec![val << 4], true, None);
            continue;
        }

        // ---- abs/rel value tokens ----
        let (fmt, an): (u8, i64) = if op <= 0x0b {
            // aliases: op//4 = an-width group (0=an8, 1=an16, 2=an32), op%4 = fmt
            let fmt = op % 4;
            let nb = [1usize, 2, 4][(op / 4) as usize];
            let an = match nb {
                1 => {
                    let Some(v) = g_u8(data, p) else { truncated!(1) };
                    p += 1;
                    v as i64
                }
                2 => {
                    let Some(v) = g_u16(data, p) else { truncated!(2) };
                    p += 2;
                    v as i64
                }
                _ => {
                    let Some(v) = g_u32(data, p) else { truncated!(4) };
                    p += 4;
                    v as i64
                }
            };
            chain_abs!(an);
            (fmt, an)
        } else if op <= 0x0f {
            let fmt = op - 0x0c;
            let Some(v) = g_u8(data, p) else { truncated!(1) };
            p += 1;
            let an = v as i64;
            chain_abs!(an);
            (fmt, an)
        } else if op <= 0x13 {
            let fmt = op - 0x10;
            let Some(v) = g_u16(data, p) else { truncated!(2) };
            p += 2;
            let an = v as i64;
            chain_abs!(an);
            (fmt, an)
        } else if op <= 0x17 {
            let fmt = op - 0x14;
            let Some(v) = g_u32(data, p) else { truncated!(4) };
            p += 4;
            let an = v as i64;
            chain_abs!(an);
            (fmt, an)
        } else if (0x1f..=0x2a).contains(&op) {
            let fmt = (op - 0x1f) % 4;
            let nb = [1usize, 2, 4][(op - 0x1f) as usize / 4];
            let d = read_signed_nb!(nb);
            (fmt, chain_rel!(d))
        } else if (0x2b..=0x36).contains(&op) {
            let fmt = (op - 0x2b) % 4;
            let nb = [1usize, 2, 4][(op - 0x2b) as usize / 4];
            let d = read_signed_nb!(nb);
            (fmt, chain_rel!(d))
        } else if (0x39..=0x3e).contains(&op) {
            let anoff = [1usize, 2, 4][(op - 0x39) as usize % 3];
            let an = match anoff {
                1 => {
                    let Some(v) = g_u8(data, p) else { truncated!(1) };
                    p += 1;
                    v as i64
                }
                2 => {
                    let Some(v) = g_u16(data, p) else { truncated!(2) };
                    p += 2;
                    v as i64
                }
                _ => {
                    let Some(v) = g_u32(data, p) else { truncated!(4) };
                    p += 4;
                    v as i64
                }
            };
            chain_abs!(an);
            (4, an)
        } else if (0x3f..=0x44).contains(&op) {
            let nb = [1usize, 2, 4][(op - 0x3f) as usize % 3];
            let d = read_signed_nb!(nb);
            (4, chain_rel!(d))
        } else {
            // 0x16?? unreachable (handled above); genuine unknown opcode
            save!();
            events.push(Event::Unknown { op, time, delta });
            return (events, p);
        };

        let nbytes = FMT_BYTES[fmt as usize];
        let Some(raw) = g_bytes(data, p, nbytes) else { truncated!(nbytes) };
        let raw = raw.to_vec();
        p += nbytes;
        val_event!(op, an, fmt, raw, false, kind_ov.take());
    }

    save!();
    (events, p)
}

/// Aggregate counts over a full multi-segment stream walk.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStats {
    pub n_events: u64,
    pub n_vals: u64,
    pub n_skip: u64,
    pub n_msgs: u64,
    pub n_fan: u64,
    pub n_clrflag: u64,
    pub n_unknown: u64,
    pub n_eop: u64,
    pub n_exit: u64,
    pub n_trace: u64,
    pub n_truncated: u64,
}

/// Drive the segment loop: parse each buffer segment with carried state,
/// restart after MSG records, stop at EXIT (the writer's exit record) /
/// UNKNOWN (desync) / TRUNCATED (EOF cut).  `f` sees every segment's
/// events (count, keep, render...).  Returns stats, the final state, and
/// audit notes.
pub fn walk_segments<F>(
    payload: &[u8],
    segments: &[(usize, usize)],
    num_arch: u64,
    trace: bool,
    f: &mut F,
) -> (StreamStats, StreamState, Vec<String>)
where
    F: FnMut(&[Event]),
{
    let mut state = StreamState::default();
    let mut stats = StreamStats::default();
    let mut notes: Vec<String> = Vec::new();
    let mut done = false;

    for (si, &(off, ln)) in segments.iter().enumerate() {
        let seg_end = off + ln;
        let mut pos = off;
        while pos < seg_end {
            let (events, p) = parse_stream(payload, pos, seg_end, num_arch, &mut state, trace);
            if events.is_empty() {
                notes.push(format!("no events in seg {si} pos {pos:#x}"));
                break;
            }
            for e in &events {
                stats.n_events += 1;
                match e {
                    Event::Val(_) => stats.n_vals += 1,
                    Event::Skip(_) => stats.n_skip += 1,
                    Event::Msg { .. } => stats.n_msgs += 1,
                    Event::Fan { .. } => stats.n_fan += 1,
                    Event::ClrFlag { .. } => stats.n_clrflag += 1,
                    Event::Unknown { .. } => stats.n_unknown += 1,
                    Event::Eop { .. } => stats.n_eop += 1,
                    Event::Exit { .. } => stats.n_exit += 1,
                    Event::Truncated { .. } => stats.n_truncated += 1,
                    _ => stats.n_trace += 1,
                }
            }
            f(&events);
            match events.last().unwrap() {
                Event::Msg { .. } => {
                    pos = p;
                    continue;
                }
                Event::Unknown { op, .. } => {
                    notes.push(format!("desync seg {si}: stopped at pos {p:#x} (op {op:#x})"));
                    break;
                }
                Event::Truncated { at, need, .. } => {
                    notes.push(format!(
                        "eof cut seg {si}: stopped at pos {at:#x} (need {need} bytes)"
                    ));
                    break;
                }
                Event::Exit { .. } => {
                    done = true;
                    break;
                }
                _ => {}
            }
            pos = p;
        }
        if done {
            break; // the writer's exit record ends the stream
        }
        if pos != seg_end {
            notes.push(format!("seg {si} consumed {} of {ln}", pos - off));
        }
    }
    (stats, state, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(data: &[u8], num_arch: u64) -> (Vec<Event>, usize, StreamState) {
        let mut st = StreamState::default();
        let (evs, p) = parse_stream(data, 0, data.len(), num_arch, &mut st, false);
        (evs, p, st)
    }

    #[test]
    fn abs_rel_chain() {
        // abs8 fmt0 (an=1), then rel8 fmt2 +1 => an=2; chain carries.
        let (evs, p, st) = parse(&[0x0c, 0x01, 0x21, 0x01, 0x30, 0x30, 0x30, 0x30], 11);
        assert_eq!(p, 8);
        assert_eq!(evs.len(), 2);
        let Event::Val(v0) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v0.an, v0.fmt, v0.raw.as_slice()), (1, 0, [].as_ref()));
        let Event::Val(v1) = &evs[1] else { panic!("{:?}", evs[1]) };
        assert_eq!((v1.an, v1.fmt, v1.raw.as_slice()), (2, 2, [0x30, 0x30, 0x30, 0x30].as_ref()));
        assert_eq!(st.running, 2);
    }

    #[test]
    fn alias_width_and_abs_noop() {
        // op 0x05 = alias: op//4=1 => an16, op%4=1 => fmt1: an=2, raw=[0x00].
        let (evs, _p, _st) = parse(&[0x05, 0x00, 0x02, 0x00], 11);
        let Event::Val(v) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v.an, v.fmt, v.raw.as_slice()), (2, 1, [0x00].as_ref()));
        // abs an==0 = writer no-op: SKIP event, chain unchanged (0);
        // following rel +1 lands on archive 1.
        let (evs, _p, st) = parse(&[0x0c, 0x00, 0x21, 0x01, 0x30, 0x30, 0x30, 0x30], 11);
        assert!(matches!(evs[0], Event::Skip(_)));
        let Event::Val(v) = &evs[1] else { panic!("{:?}", evs[1]) };
        assert_eq!(v.an, 1);
        assert_eq!(st.running, 1);
    }

    #[test]
    fn rel_out_of_range_is_skip() {
        // chain=1, rel +9 => 10 == num_arch (out of range) => SKIP, chain kept.
        let (evs, _p, st) = parse(&[0x0c, 0x01, 0x21, 0x09, 0x30, 0x30, 0x30, 0x30], 10);
        assert!(matches!(evs[1], Event::Skip(_)));
        assert_eq!(st.running, 1);
    }

    #[test]
    fn time_delta_state() {
        // +5 time, delta 3, fmt1 write at (5,3).
        let (evs, _p, st) = parse(&[0x1b, 0x05, 0x1d, 0x03, 0x0d, 0x01, 0x30], 11);
        let Event::Val(v) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v.time, v.delta, v.raw.as_slice()), (5, 3, [0x30].as_ref()));
        assert_eq!((st.time, st.delta), (5, 3));
    }

    #[test]
    fn eop_exit_stop() {
        let (evs, p, _st) = parse(&[0x1a, 0x0c, 0x01, 0x30], 11);
        assert!(matches!(evs[0], Event::Eop { .. }));
        assert_eq!((evs.len(), p), (1, 1));
        let (evs, p, _st) = parse(&[0x19], 11);
        assert!(matches!(evs[0], Event::Exit { .. }));
        assert_eq!((evs.len(), p), (1, 1));
    }

    #[test]
    fn msg_is_last_and_stops_segment() {
        let (evs, p, _st) = parse(&[0x0d, 0x01, 0x30, 0x45, 0x0d, 0x02, 0x31], 11);
        assert_eq!((evs.len(), p), (2, 4));
        assert!(matches!(evs[1], Event::Msg { .. }));
    }

    #[test]
    fn kind_ov_survives_vio_sites() {
        // 0x58 07 prefix, VIO rel write (ov NOT recorded, kind_ov stays
        // live), next abs write carries ov=0x7 and consumes it.
        let (evs, _p, _st) = parse(&[0x58, 0x07, 0x68, 0x01, 0x0c, 0x01, 0x30], 11);
        let Event::Val(v0) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v0.vio, v0.kind_ov, v0.prefixes.as_slice()), (true, None, [0x58].as_ref()));
        let Event::Val(v1) = &evs[1] else { panic!("{:?}", evs[1]) };
        assert_eq!((v1.kind_ov, v1.prefixes.as_slice()), (Some(0x7), [].as_ref()));
    }

    #[test]
    fn prefixes_survive_clrflag_and_fan() {
        // emit() clears prefixes on value/control emit only;
        // CLRFLAG and FAN leave the prefix list intact for the next write.
        let (evs, _p, _st) = parse(&[0x52, 0x18, 0x00, 0x00, 0x00, 0x02, 0x46, 0x02, 0x03, 0xaa, 0xbb, 0xcc, 0x0c, 0x01, 0x30], 11);
        let Event::ClrFlag { an, .. } = evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!(an, 2);
        let Event::Fan { an, len, ref blob, .. } = evs[1] else { panic!("{:?}", evs[1]) };
        assert_eq!((an, len, blob.as_slice()), (2, 3, [0xaa, 0xbb, 0xcc].as_ref()));
        let Event::Val(v) = &evs[2] else { panic!("{:?}", evs[2]) };
        assert_eq!(v.prefixes.as_slice(), [0x52].as_ref());
    }

    #[test]
    fn fmt4_old_plane_and_canon() {
        // fmt4 abs8 (0x39): new4|old4; canon carries old=raw[4..] hex.
        let bytes = [0x39u8, 0x01, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let (evs, _p, _st) = parse(&bytes, 11);
        let Event::Val(v) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v.an, v.fmt), (1, 4));
        assert_eq!(v.old(), [0x55, 0x66, 0x77, 0x88].as_ref());
        assert_eq!(v.codes()[0], 1); // 0x11 hi nibble = code 1 = '1'
        let canon = evs[0].canon(0);
        assert!(canon.contains("old=55667788"), "{canon}");
        assert!(canon.contains("ov=-"), "{canon}");
        assert!(canon.contains("pos=0xa"), "{canon}");
    }

    #[test]
    fn vio_family_value_codes() {
        // 0x68 => k=(0x68-0x59)/6=2 => VIO_CODES[2]=3 => raw=[0x30] ('x').
        let (evs, _p, _st) = parse(&[0x68, 0x03], 11);
        let Event::Val(v) = &evs[0] else { panic!("{:?}", evs[0]) };
        assert_eq!((v.an, v.fmt, v.raw.as_slice(), v.vio), (3, 1, [0x30].as_ref(), true));
        assert!(evs[0].canon(0).contains("raw=30"));
        assert!(!evs[0].canon(0).contains("old="), "VIO events carry no old plane");
    }

    #[test]
    fn eof_cut_reports_truncated() {
        // abs8 token missing its archive byte -> EOF-cut report.
        let (evs, _p, _st) = parse(&[0x0c], 11);
        assert!(matches!(evs[0], Event::Truncated { at: 1, need: 1, .. }));
        // abs16 fmt0 token missing its 2-byte archive operand -> EOF-cut
        // report at the token (the cut is reported, payload bytes clamp).
        let (evs, _p, _st) = parse(&[0x10, 0x01], 11);
        assert!(matches!(evs[0], Event::Truncated { at: 1, need: 2, .. }));
    }

    #[test]
    fn walk_msg_restart_and_exit() {
        // MSG restarts parsing after it; EXIT ends the whole walk.
        let data = [0x45u8, 0x0d, 0x01, 0x30, 0x19, 0x0d, 0x02, 0x31];
        let mut evs: Vec<Event> = Vec::new();
        let (stats, state, notes) = walk_segments(&data, &[(0, data.len())], 11, false, &mut |e| {
            evs.extend_from_slice(e)
        });
        assert_eq!((stats.n_msgs, stats.n_vals, stats.n_exit), (1, 1, 1));
        assert_eq!((stats.n_events, evs.len()), (3, 3));
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!((state.time, state.running), (0, 1)); // post-EXIT chain
    }

    #[test]
    fn walk_consumes_segments_in_order() {
        // writer flush split: chain carries across the segment boundary.
        let data = [0x0du8, 0x03, 0x31, 0x21, 0x01, 0x30, 0x30, 0x30, 0x30];
        let mut evs: Vec<Event> = Vec::new();
        let (stats, state, notes) = walk_segments(&data, &[(0, 3), (3, 6)], 11, false, &mut |e| {
            evs.extend_from_slice(e)
        });
        assert_eq!((stats.n_vals, evs.len()), (2, 2));
        let Event::Val(v) = &evs[1] else { panic!("{:?}", evs[1]) };
        assert_eq!(v.an, 4); // rel +1 from the chain set in segment 0
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(state.running, 4);
    }

    #[test]
    fn trace_mode_emits_control_tokens() {
        let data = [0x1bu8, 0x05, 0x1d, 0x02, 0x54, 0x0d, 0x01, 0x30, 0x1a];
        let mut st = StreamState::default();
        let (evs, _p) = parse_stream(&data, 0, data.len(), 11, &mut st, true);
        let kinds: Vec<&str> = evs.iter().map(|e| e.kind()).collect();
        assert_eq!(kinds, ["TIME", "DELTA", "NOP", "VAL", "EOP"]);
        let Event::Time { dt, time, delta, pos, .. } = evs[0] else { unreachable!() };
        assert_eq!((dt, time, delta, pos), (5, 5, 0, 2));
    }
}
