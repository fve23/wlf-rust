//! Version-uniform value decoding: [`decode_value`] turns a raw [`Val`]
//! event payload into a semantic [`Value`] under a caller-chosen [`Mode`].
//!
//! The event layer ([`crate::events`]) carries *payloads*; this module is
//! the single place that says what those payloads *mean*, so a viewer
//! needs no version checks: every framing (`G < 0x46` serial, legacy
//! full-byte VHDL, modern nibble) arrives as a [`Val`] and decodes through
//! the same call.  The display rules mirrored here are the official
//! reader's (`vl_net_to_str` / `RegisterToBinary` / `wlfiScan` families):
//!
//! * fmt1 (1 B): value byte = left-aligned nibble.  1-bit signals carry
//!   the 4-bit net code (`0`=St0, `1`=St1, `2`=HiZ, `3`=StX); 4-bit
//!   pure-binary signals carry the binary value in the nibble
//!   (`0x50` = `0101`); `0xff` = unset/default marker (renders 0s).
//!   Legacy full-byte VHDL streams put the net code in the low bits
//!   (`0xd8`=St0, `0xd9`=St1, `0xdb`=StX, `0x02`=HiZ, `0xff`=unset).
//!   VIO/tail opcodes (0x59..0xff) carry the value in the opcode
//!   ([`crate::events::tail_vio_value`]) and mirror it in the payload
//!   nibble.
//! * fmt2 (4 B) / fmt3 (8 B): per-bit 4-bit codes MSB-first
//!   ([`crate::events::unpack_codes`]); a pure 0/1 payload is big-endian
//!   binary (codes MSB-first == BE integer of the payload).
//! * fmt4 (8 B): stored payload = (new plane, unk plane) u32 pair —
//!   only fmt4 carries an unknown plane (root-caused from the official
//!   `wlfiScan` store tail: fmt2 stores a plain KNOWN marker, fmt4
//!   stores slot0 = value word, slot1 = unknown word); all-0xff is the
//!   unset seed.
//! * reals: fmt3 = IEEE double (8-byte BE), fmt2/fmt4 = IEEE float
//!   (4-byte BE, fmt4 = new plane).  fmt1 real writes are unobserved
//!   in real-world files.
//! * checkpoint seeds: `0x58`-prefixed fmt1 writes at delta 0 restate
//!   the plane (the writer emits `58 07 <vio-tok> <an>`); they are
//!   markers, not literal values.

use crate::events::Val;

/// One 9-state (`std_ulogic`) signal level.
///
/// ground truth: the official value/strength table `vl_net_to_str`
/// @0x3267a0 ("4-bit net code -> display string"):
/// plain codes `0..3` = `0 1 z x`; the x/z family with a zero strength
/// side yields `H` (s2==0, driven-1) and `L` (s1==0, driven-0); the
/// VHDL enum label sets are the 9 characters `0 1 x z h u w l -`
/// (probe-map enum rows `0:8:9` / `0:5:6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State9 {
    /// `'0'`
    Zero,
    /// `'1'`
    One,
    /// `'x'` — unknown
    X,
    /// `'z'` — high impedance
    Z,
    /// `'h'` — weak 1 (x/z family, s2 == 0)
    H,
    /// `'u'` — unrecognized/uninitialized
    U,
    /// `'w'` — weak 0 (over-driven)
    W,
    /// `'l'` — weak 0 (x/z family, s1 == 0)
    L,
    /// `'-'` — std_logic_vector filler
    Dash,
}

impl State9 {
    /// Display character.
    pub fn char(self) -> char {
        match self {
            State9::Zero => '0',
            State9::One => '1',
            State9::X => 'x',
            State9::Z => 'z',
            State9::H => 'h',
            State9::U => 'u',
            State9::W => 'w',
            State9::L => 'l',
            State9::Dash => '-',
        }
    }

    /// Decode a net code as `vl_net_to_str` does: `u8 = [7:5] s2 |
    /// [4:2] s1 | [1:0] val`.  Plain nibbles `0..3` (modern fmt1) map
    /// to `0 1 z x`; full-byte codes with strength sides decode the
    /// VHDL family (`0xd8`=St0, `0xd9`=St1, `0xdb`=StX, `0x02`=HiZ;
    /// val 3 with s2==0 -> `H`, s1==0 -> `L`).
    ///
    /// ground truth: the `vl_net_to_str` @0x3267a0 decomposition
    /// ("4-bit net code -> display string") + the legacy full-byte
    /// codes observed on real files (legacy VHDL fmt1 payloads are FULL net codes).
    pub fn from_net_code(code: u8) -> State9 {
        let (s2, s1, val) = (code >> 5, (code >> 2) & 7, code & 3);
        if s1 == s2 {
            return match val {
                0 => State9::Zero,
                1 => State9::One,
                2 => State9::Z,
                _ => State9::X,
            };
        }
        match val {
            3 if s2 == 0 => State9::H,
            3 if s1 == 0 => State9::L,
            3 => State9::X,
            2 => State9::Z,
            1 => State9::One,
            _ => State9::Zero,
        }
    }

    /// Bits of a 4-bit binary nibble (fmt1 4-bit signals: code `4..15`
    /// = value, MSB-first), all known.
    fn nibble_bits(code: u8) -> Vec<State9> {
        (0..4)
            .map(|i| if (code >> (3 - i)) & 1 == 1 { State9::One } else { State9::Zero })
            .collect()
    }
}

/// A decoded signal value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// Multi-level bit vector, MSB-first, payload width (fmt1: 1 bit,
    /// or 4 for a 4-bit binary nibble; fmt2/fmt4: 8; fmt3: 16).  The
    /// viewer masks to the signal width ([`crate::Decl::width`]).
    Bits(Vec<State9>),
    /// Pure binary payload as a big-endian integer (fmt2/3/4 payloads
    /// with all codes 0/1; fmt1 = the value nibble; Ascii payloads =
    /// the raw bytes, which the viewer packs into characters).
    Binary(u128),
    /// IEEE value: fmt3 = 8-byte double, fmt2/fmt4 = 4-byte float
    /// widened (ground truth: `>d` of `raw[:8]` for fmt3, `>f` of
    /// `raw[:4]` for fmt2/fmt4 in the validation oracle).
    Real(f64),
    /// Writer's unset/default marker: all-0xff payload (`fmt1 0xff` /
    /// all-bytes-0xff) — renders the default (0s), "not a value".
    Unset,
    /// Checkpoint seed write (`0x58`-prefixed fmt1 at delta 0, legacy
    /// t=0 delta-0 code 2/3): restates the archive plane, carries no
    /// literal value of its own.
    Marker,
}

/// Which value family the declared signal uses.  A viewer picks it from
/// the declaration ([`crate::Decl::value_mode`]) and never looks at the
/// file version — every framing decodes through the same call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Multi-level vector, modern framing: fmt1 code = HIGH nibble
    /// (`0..3` = `0 1 z x`, `4..15` = 4-bit binary value); fmt2/3 =
    /// per-bit codes; fmt4 = (new plane, unk plane).
    Bits,
    /// Multi-level vector, legacy full-byte VHDL net codes: fmt1
    /// payload byte is a complete [`State9::from_net_code`] code
    /// (`0xd8`=0, `0xd9`=1, `0xdb`=x, `0x02`=z).
    LegacyBits,
    /// Pure binary (nets/regs/integers): big-endian payload
    /// (`0xff`-marker payloads report [`Value::Unset`]).
    Binary,
    /// IEEE reals: fmt3 = double, fmt2/fmt4 = float (fmt4 = new
    /// plane); fmt1 real writes are unobserved -> [`Value::Unset`].
    Real,
    /// ASCII character payloads: raw bytes as a big-endian integer;
    /// the viewer packs value bits into characters (official 'a'
    /// radix = LSB-first per-bit ASCII pack, reversed for display).
    Ascii,
}

/// Big-endian integer of a byte slice (<= 16 bytes).
fn be(bytes: &[u8]) -> u128 {
    bytes.iter().fold(0u128, |acc, &b| (acc << 8) | b as u128)
}

/// Decode a raw value payload into a [`Value`] under `mode`.
///
/// The mapping is the official reader's display model (module docs),
/// uniform across file versions: fmt1 = value nibble / full-byte net
/// code (legacy), fmt2/3 = per-bit 4-bit codes MSB-first, fmt4 =
/// (new, unk) planes, reals = IEEE bits, `0xff` payloads =
/// [`Value::Unset`], `0x58`-prefixed delta-0 fmt1 = [`Value::Marker`]
/// (checkpoint seed).
///
/// ground truth: the value model (fmt1 nibble / net codes / fmt2-3
/// codes / fmt4 val+unk planes root-cause / real `>d`/`>f` unpack /
/// checkpoint seed form), validated on real files against the
/// official reader's dumps (1-bit fmt1 transitions, real values).
pub fn decode_value(val: &Val, mode: Mode) -> Value {
    // Checkpoint seed: 0x58-prefixed fmt1 at delta 0 restates the plane.
    // ground truth: checkpoint writer emits `58 07 <vio-tok> <an>`
    // (checkpoint form); renderer seed gates (`is_seed_ev`/`seed1`)
    // treat these as markers.
    if val.fmt == 1 && val.delta == 0 && (val.vio && val.prefixes.contains(&0x58)) {
        return Value::Marker;
    }
    match val.fmt {
        0 => Value::Unset, // payload-less write: chain carry, no value
        1 => decode_fmt1(val, mode),
        2 | 3 => decode_codes(&val.raw, mode),
        4 => {
            let new = &val.raw[..val.raw.len().min(4)];
            let unk = &val.raw[val.raw.len().min(4)..];
            if new.iter().all(|&b| b == 0xff) {
                return Value::Unset; // fmt4 all-ff unset seed
            }
            match mode {
                Mode::Real => Value::Real(f32::from_bits(be(new) as u32) as f64),
                Mode::Binary | Mode::Ascii => {
                    if unk.iter().all(|&b| b == 0) {
                        Value::Binary(be(new))
                    } else {
                        Value::Bits(word_bits(new, unk))
                    }
                }
                _ => Value::Bits(plane_bits(new, unk)),
            }
        }
        _ => Value::Unset,
    }
}

fn decode_fmt1(val: &Val, mode: Mode) -> Value {
    let b = match val.raw.first() {
        Some(&b) => b,
        None => return Value::Unset,
    };
    if b == 0xff {
        return Value::Unset; // unset/default marker (renders 0s)
    }
    if val.raw.len() > 1 {
        // Wider fmt1 payload (kind-10 index/write forms): value = BE.
        return match mode {
            Mode::Real if val.raw.len() >= 8 => Value::Real(f64::from_bits(be(&val.raw[..8]) as u64)),
            Mode::Real if val.raw.len() >= 4 => Value::Real(f32::from_bits(be(&val.raw[..4]) as u32) as f64),
            Mode::Real => Value::Unset,
            Mode::Binary | Mode::Ascii => Value::Binary(be(&val.raw)),
            _ => Value::Bits(
                val.raw
                    .iter()
                    .flat_map(|&x| unpack_bits(x))
                    .collect(),
            ),
        };
    }
    // VIO/tail family: value lives in the opcode; the payload nibble
    // mirrors it (ground truth: events.rs `tail_vio_value` + the
    // writer's mirrored code byte, unit test `vio_family_value_codes`).
    let mut code = if val.vio { crate::events::tail_vio_value(val.op) } else { b >> 4 };
    // Checkpoint seed collapse: a `0x58`-prefixed fmt1 write restates the
    // stored plane, and the official reader collapses its code 3 to 0
    // (renders `St0` where a plain code-3 x-event renders `StX`).
    // ground truth: the validation oracle's seed family ("58 pfx
    // 3->0"; fmt1 checkpoint seeds (prefix 0x58, 0x68/0x6e family)
    // carry code 3 and render St0).
    if val.fmt == 1 && val.prefixes.contains(&0x58) && code == 3 {
        code = 0;
    }
    match mode {
        Mode::Bits => {
            if code <= 3 {
                Value::Bits(vec![State9::from_net_code(code)])
            } else {
                Value::Bits(State9::nibble_bits(code)) // 4-bit binary nibble
            }
        }
        Mode::LegacyBits => {
            // Full-byte net code: seed1 (t=0 delta-0 code 2/3) is the
            // legacy checkpoint marker (renderer `seed1`).
            if val.time == 0 && val.delta == 0 && (b & 3) >= 2 {
                Value::Marker
            } else {
                Value::Bits(vec![State9::from_net_code(b)])
            }
        }
        Mode::Binary | Mode::Ascii => Value::Binary(code as u128),
        Mode::Real => Value::Unset, // fmt1 real writes unobserved (oracle ignores them)
    }
}

fn decode_codes(raw: &[u8], mode: Mode) -> Value {
    if raw.iter().all(|&b| b == 0xff) {
        return Value::Unset;
    }
    match mode {
        Mode::Real => {
            if raw.len() >= 8 {
                Value::Real(f64::from_bits(be(&raw[..8]) as u64))
            } else if raw.len() >= 4 {
                Value::Real(f32::from_bits(be(&raw[..4]) as u32) as f64)
            } else {
                Value::Unset
            }
        }
        Mode::Binary | Mode::Ascii => {
            let codes = crate::events::unpack_codes(raw);
            if codes.iter().all(|&c| c <= 1) {
                Value::Binary(be(raw)) // MSB-first codes == BE integer
            } else {
                Value::Bits(codes.iter().map(|&c| State9::from_net_code(c)).collect())
            }
        }
        _ => Value::Bits(
            crate::events::unpack_codes(raw)
                .iter()
                .map(|&c| State9::from_net_code(c))
                .collect(),
        ),
    }
}

fn unpack_bits(byte: u8) -> [State9; 8] {
    std::array::from_fn(|i| {
        if (byte >> (7 - i)) & 1 == 1 {
            State9::One
        } else {
            State9::Zero
        }
    })
}

/// fmt4 (val plane, unk plane) -> 8 codes: the planes carry one 4-bit
/// code per nibble; an unknown nibble (unk code != 0) forces `x`.
///
/// ground truth: fmt4 stores (slot0 val, slot1 unk) (root-caused from
/// the official `wlfiScan` store tail, "fmt4 stored payload").
fn plane_bits(new: &[u8], unk: &[u8]) -> Vec<State9> {
    let codes = crate::events::unpack_codes(new);
    let unk_codes = crate::events::unpack_codes(unk);
    codes
        .iter()
        .zip(unk_codes)
        .map(|(&c, u)| if u != 0 { State9::X } else { State9::from_net_code(c) })
        .collect()
}

/// fmt4 planes as (value word, unknown mask) over 32 bits MSB-first —
/// the kind-10 packed-binary reading of the same storage pair.
///
/// ground truth: real-file fmt4 writes `000000ff|000000ff` render
/// "all bits unknown" for the 8-bit signal (fmt4 root-cause
/// paragraph of the event model).
fn word_bits(new: &[u8], unk: &[u8]) -> Vec<State9> {
    let (v, u) = (be(new), be(unk));
    (0..32)
        .map(|i| {
            let bit = (v >> (31 - i)) & 1 == 1;
            if (u >> (31 - i)) & 1 == 1 {
                State9::X
            } else if bit {
                State9::One
            } else {
                State9::Zero
            }
        })
        .collect()
}

impl core::fmt::Display for State9 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.char())
    }
}

impl core::fmt::Display for Value {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Value::Bits(v) => {
                for s in v {
                    write!(f, "{}", s.char())?;
                }
                Ok(())
            }
            Value::Binary(v) => write!(f, "{v}"),
            Value::Real(v) => write!(f, "{v}"),
            Value::Unset => f.write_str("unset"),
            Value::Marker => f.write_str("seed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn val(op: u8, fmt: u8, raw: &[u8], vio: bool, prefixes: &[u8], time: u64, delta: u64) -> Val {
        Val {
            op,
            an: 1,
            fmt,
            raw: raw.to_vec(),
            vio,
            prefixes: prefixes.to_vec(),
            kind_ov: None,
            time,
            delta,
            pos: 0,
        }
    }

    #[test]
    fn fmt1_nibble_and_codes() {
        // 1-bit signals: code nibble 0..3 = 0 1 z x.
        for (code, want) in [(0u8, '0'), (1, '1'), (2, 'z'), (3, 'x')] {
            let v = decode_value(&val(0x0c, 1, &[code << 4], false, &[], 5, 1), Mode::Bits);
            assert_eq!(v, Value::Bits(vec![char_state(want)]), "{code}");
        }
        // 4-bit pure binary in the nibble: 0x50 = 0101.
        let v = decode_value(&val(0x0c, 1, &[0x50], false, &[], 5, 1), Mode::Bits);
        assert_eq!(
            v,
            Value::Bits(vec![State9::Zero, State9::One, State9::Zero, State9::One])
        );
        // VIO family carries the value in the opcode (0x68 -> code 3).
        let v = decode_value(&val(0x68, 1, &[0x30], true, &[], 5, 1), Mode::Bits);
        assert_eq!(v, Value::Bits(vec![State9::X]));
        // 0xff = unset marker.
        assert_eq!(decode_value(&val(0x0c, 1, &[0xff], false, &[], 0, 0), Mode::Bits), Value::Unset);
        // Checkpoint seed: 58-prefixed fmt1 at delta 0.
        assert_eq!(
            decode_value(&val(0x68, 1, &[0x30], true, &[0x58], 0, 0), Mode::Bits),
            Value::Marker
        );
        // Binary: value nibble.
        assert_eq!(
            decode_value(&val(0x0c, 1, &[0x50], false, &[], 5, 1), Mode::Binary),
            Value::Binary(5)
        );
        // fmt1 real writes are unobserved.
        assert_eq!(decode_value(&val(0x0c, 1, &[0x10], false, &[], 5, 1), Mode::Real), Value::Unset);
    }

    fn char_state(c: char) -> State9 {
        match c {
            '0' => State9::Zero,
            '1' => State9::One,
            'x' => State9::X,
            'z' => State9::Z,
            'h' => State9::H,
            'l' => State9::L,
            _ => State9::Dash,
        }
    }

    #[test]
    fn net_codes_full_byte() {
        // Legacy full-byte VHDL codes.
        for (code, want) in [(0xd8u8, '0'), (0xd9, '1'), (0xdb, 'x'), (0x02, 'z')] {
            assert_eq!(
                decode_value(&val(0x0c, 1, &[code], false, &[], 5, 1), Mode::LegacyBits),
                Value::Bits(vec![char_state(want)]),
                "{code:#x}"
            );
        }
        // Strength sides (val 3, sides differ): s2==0 -> H; s1==0 -> L;
        // plain code 3 (sides equal) stays StX ('x').
        assert_eq!(State9::from_net_code(0x0f), State9::H);
        assert_eq!(State9::from_net_code(0x63), State9::L);
        assert_eq!(State9::from_net_code(0x03), State9::X);
        // Legacy t=0 delta-0 seed code 2/3 = marker.
        assert_eq!(
            decode_value(&val(0x0c, 1, &[0xdb], false, &[], 0, 0), Mode::LegacyBits),
            Value::Marker
        );
    }

    #[test]
    fn fmt2_3_codes_binary_real() {
        // Pure 0/1 codes: BE integer == MSB-first packed bits.
        let v = decode_value(&val(0x0e, 2, &[0x00, 0x00, 0x00, 0x01], false, &[], 5, 1), Mode::Binary);
        assert_eq!(v, Value::Binary(1));
        let v = decode_value(&val(0x0e, 2, &[0x00, 0x00, 0x00, 0x01], false, &[], 5, 1), Mode::Bits);
        assert_eq!(v, Value::Bits(vec![
            State9::Zero, State9::Zero, State9::Zero, State9::Zero,
            State9::Zero, State9::Zero, State9::Zero, State9::One,
        ]));
        // Unknown bit falls back to Bits.
        let v = decode_value(&val(0x0e, 2, &[0x30, 0x00, 0x00, 0x01], false, &[], 5, 1), Mode::Binary);
        assert_eq!(v, Value::Bits(vec![
            State9::X, State9::Zero, State9::Zero, State9::Zero,
            State9::Zero, State9::Zero, State9::Zero, State9::One,
        ]));
        // All-ff = unset.
        assert_eq!(
            decode_value(&val(0x0e, 2, &[0xff; 4], false, &[], 5, 1), Mode::Binary),
            Value::Unset
        );
        assert_eq!(
            decode_value(&val(0x0f, 3, &[0xff; 8], false, &[], 5, 1), Mode::Bits),
            Value::Unset
        );
        // Real: fmt3 = double, fmt2 = float.
        let raw = 3.25f64.to_bits().to_be_bytes();
        assert_eq!(
            decode_value(&val(0x0f, 3, &raw, false, &[], 5, 1), Mode::Real),
            Value::Real(3.25)
        );
        let raw = 1.5f32.to_bits().to_be_bytes();
        assert_eq!(
            decode_value(&val(0x0e, 2, &raw, false, &[], 5, 1), Mode::Real),
            Value::Real(1.5)
        );
    }

    #[test]
    fn fmt4_planes() {
        // Known plane: binary value = BE of new4.
        assert_eq!(
            decode_value(&val(0x39, 4, &[0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0], false, &[], 5, 1), Mode::Binary),
            Value::Binary(1)
        );
        // Unknown plane bits -> x (all-ff payload family, code view).
        let v = decode_value(
            &val(0x39, 4, &[0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff], false, &[], 5, 1),
            Mode::Bits,
        );
        assert_eq!(v, Value::Bits(vec![
            State9::Zero, State9::Zero, State9::Zero, State9::Zero,
            State9::Zero, State9::Zero, State9::X, State9::X,
        ]));
        // Binary view with a set mask -> word bits with x (8-bit
        // signal, 8 low mask bits set = all unknown).
        let v = decode_value(
            &val(0x39, 4, &[0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0xff], false, &[], 5, 1),
            Mode::Binary,
        );
        match v {
            Value::Bits(bits) => {
                assert_eq!(bits.len(), 32);
                assert!(bits[24..].iter().all(|s| *s == State9::X));
                assert!(bits[..24].iter().all(|s| *s == State9::Zero));
            }
            other => panic!("expected Bits, got {other:?}"),
        }
        // fmt4 all-ff new plane = unset seed; real = float of new4.
        assert_eq!(
            decode_value(&val(0x39, 4, &[0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0], false, &[], 5, 1), Mode::Real),
            Value::Unset
        );
        let raw4 = 2.5f32.to_bits().to_be_bytes();
        let mut raw = raw4.to_vec();
        raw.extend([0, 0, 0, 0]);
        assert_eq!(
            decode_value(&val(0x39, 4, &raw, false, &[], 5, 1), Mode::Real),
            Value::Real(2.5)
        );
    }
}
