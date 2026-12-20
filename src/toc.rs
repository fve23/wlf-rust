//! TOC/CONTEXT token grammar.
//!
//! The CONTEXT channel payload is a big-endian token stream (the symbol
//! part of the file). Field presence is gated by the writer/format version
//! `G = header.version`; this module implements the official reader's
//! gates, validated byte-exact on real files.
//!
//! Path assembly (`build_path`): the region stack opens at the ROOT region
//! (`kind 11`, whose kind byte is delivered as the `ROOT_END` 0x0b token —
//! a no-op marker, not a pop) and closes at the stream's trailing
//! `END_REGION`. A `VL_PACKAGE` (kind 24) scope joins with `::`
//! (`/pkg_sv_unit::sig`); all other scopes join with `/`. This reproduces
//! the official items list exactly on Verilog, VHDL and SV-package files
//! (see tests).
//!
//! MSG records (token 0x3d): compressed originals flush the symbol part
//! with the writer's MSG key/value records *prefixing* the CONTEXT tokens
//! inside the same framed buffer.
//! Kind grammar (byte-tiling): `3d | u8 kind`,
//! kind 0 = str key, kind 1 = u32, kind 2 = str, kind 3 = `u8 subtype` +
//! embedded record — subtype 0x08 carries the root REGION record, which
//! plain rewrites re-serialize as a plain 0x08 token.

use crate::error::{Error, Result};

/// Big-endian token cursor over a channel payload.
pub struct Tok<'a> {
    d: &'a [u8],
    o: usize,
}

impl<'a> Tok<'a> {
    pub fn new(d: &'a [u8]) -> Self {
        Tok { d, o: 0 }
    }
    pub fn off(&self) -> usize {
        self.o
    }
    pub fn set_off(&mut self, o: usize) {
        self.o = o;
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.o + n > self.d.len() {
            return Err(Error::Truncated {
                at: self.o,
                need: n,
            });
        }
        let s = &self.d[self.o..self.o + n];
        self.o += n;
        Ok(s)
    }
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    /// 1-byte length + bytes, latin-1 (same as the official reader).
    pub fn string(&mut self) -> Result<String> {
        let n = self.u8()? as usize;
        let b = self.take(n)?;
        Ok(b.iter().map(|&c| c as char).collect())
    }
    pub fn eof(&self) -> bool {
        self.o >= self.d.len()
    }
    /// `u8` peek at the current offset (used by the CHANNEL tail test);
    /// a short read never matches.
    fn peek_ff8(&self) -> bool {
        self.d.get(self.o..self.o + 8) == Some(&[0xffu8; 8])
    }
}

const TYPE_TOKENS: [u8; 5] = [0x12, 0x13, 0x14, 0x15, 0x20];
const RECORD_TOKENS: [u8; 7] = [0x07, 0x22, 0x24, 0x25, 0x2c, 0x2d, 0x3a];

/// Control flow inside the `collect` token loop.
enum Flow {
    Continue,
    Break,
}

/// A TOC CHANNEL(0x1b) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChannelRec {
    pub num: u32,
    pub kind: u8,
    pub flags: u32,
    pub parcel: u64,
    pub first_buf: u32,
    pub last_buf: u32,
    pub last_partial: u32,
    pub num_parcels: u32,
    /// Present only when the record carries the open-end tail
    /// (`start u64, end u64 (-1 = unset), master u8`).
    pub start: Option<u64>,
    pub end: Option<u64>,
    pub master: Option<u8>,
}

pub(crate) fn parse_channel(t: &mut Tok) -> Result<ChannelRec> {
    let num = t.u32()?;
    let kind = t.u8()?;
    let flags = t.u32()?;
    let parcel = t.u64()?;
    let first_buf = t.u32()?;
    let last_buf = t.u32()?;
    let last_partial = t.u32()?;
    let num_parcels = t.u32()?;
    let mut e = ChannelRec {
        num,
        kind,
        flags,
        parcel,
        first_buf,
        last_buf,
        last_partial,
        num_parcels,
        start: None,
        end: None,
        master: None,
    };
    if t.peek_ff8() {
        e.start = Some(t.u64()?);
        e.end = Some(t.u64()?);
        if e.end == Some(u64::MAX) {
            e.master = Some(t.u8()?);
        }
    }
    Ok(e)
}

/// File-list tail (reader requires G>=50): u32 count (low
/// byte), count*u32 filenum, start/begin file+lineno pairs, + inst pair
/// when G>0x70. Consumed and discarded (not needed for the signal list).
fn parse_file_list(t: &mut Tok, g: u32) -> Result<()> {
    let n = t.u32()?;
    for _ in 0..(n & 0xFF) {
        t.u32()?;
    }
    t.u32()?;
    t.u32()?;
    t.u32()?;
    t.u32()?;
    if 0x70 < g {
        t.u32()?;
        t.u32()?;
    }
    Ok(())
}

fn two_strings(t: &mut Tok) -> Result<()> {
    t.string()?;
    t.string()?;
    Ok(())
}

/// A REGION(0x08) record: name, serial (G>110), flags (G>99), kind, plus a
/// kind-specific tail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Region {
    pub name: String,
    pub kind: u8,
    pub serial: Option<u32>,
    pub flags: Option<u8>,
}

pub(crate) fn parse_region(t: &mut Tok, g: u32) -> Result<Region> {
    let name = t.string()?;
    let serial = if 0x6e < g { Some(t.u32()?) } else { None };
    let flags = if 99 < g { Some(t.u8()?) } else { None };
    let kind = t.u8()?;
    if kind == 11 {
        // root: the kind byte is the terminator token (ROOT_END) — rewind
        // one so the caller sees it as the next top-level token.
        t.set_off(t.off() - 1);
        return Ok(Region {
            name,
            kind,
            serial,
            flags,
        });
    }
    match kind {
        // GENERATE / BLOCK / TASK / FUNCTION: fileno+lineno pair (G>=0x3c)
        3 | 4 | 7 | 8 |
        // TOC
        0 => {
            if 0x3c <= g {
                t.u32()?;
                t.u32()?;
            }
        }
        // VLGENERATEBLOCK / VLGENERATE: no tail
        15 | 19 => {}
        // VHFORGENERATECONTAINER: td u32 (type-number field, bounded by
        // the declared type count), then fileno+lineno pair
        // @G>=0xab.  Shape validated on compressed v121 files
        // (kind 0x1f + td field).
        31 => {
            t.u32()?; // td
            if 0xab <= g {
                t.u32()?;
                t.u32()?;
            }
        }
        // anonymous scope: [G>=0xab: u32]
        9 => {
            if 0xab <= g {
                t.u32()?;
            }
        }
        // FOREIGN / FOREIGNSHADOW: file-list only
        5 | 13 => {
            if 0x31 < g {
                parse_file_list(t, g)?;
            }
        }
        // MODULEINLINE: 2 strings, NO file-list
        14 => two_strings(t)?,
        // SV CLASS (MakeSVClass): td, [G>0x77: u32 + resolved str], pair
        0x1c => {
            t.u32()?;
            if 0x77 < g {
                t.u32()?;
                t.string()?;
            }
            if 0x3c <= g {
                t.u32()?;
                t.u32()?;
            }
        }
        // MODULE / INTERFACE / VL_CONFIG / PROGRAM(0x14) / VL_PACKAGE(0x18)
        // / SCMODULE / DEL_CHECKPOINT: 2 strings + file-list
        6 | 0x11 | 0x12 | 0x14 | 0x18 | 0x10 | 0x1d => {
            two_strings(t)?;
            if 0x31 < g {
                parse_file_list(t, g)?;
            }
        }
        // PACKAGE: tail only G>=0x33
        2 => {
            if 0x32 < g {
                two_strings(t)?;
                if 0x31 < g {
                    parse_file_list(t, g)?;
                }
            }
        }
        // ARCH: 3 strings + file-list
        1 => {
            t.string()?;
            t.string()?;
            t.string()?;
            if 0x31 < g {
                parse_file_list(t, g)?;
            }
        }
        _ => {}
    }
    Ok(Region {
        name,
        kind,
        serial,
        flags,
    })
}

pub(crate) fn parse_file_decl(t: &mut Tok) -> Result<(u32, String)> {
    let num = t.u32()?;
    let file = t.string()?;
    let _ts = t.u32()?;
    Ok((num, file))
}

fn parse_drivers(t: &mut Tok) -> Result<Vec<u32>> {
    let n = t.u32()?;
    let mut v = Vec::with_capacity(n.min(4096) as usize);
    for _ in 0..n {
        v.push(t.u32()?);
    }
    Ok(v)
}

pub(crate) fn parse_reg_decl(t: &mut Tok, g: u32) -> Result<Decl> {
    let chan = t.u32()?;
    let arch = t.u32()?;
    let name = t.string()?;
    if 0x6e < g {
        t.u32()?; // serial
    }
    let decl_type = t.u32()?;
    let mut mode = None;
    let mut symflags = None;
    let mut fileno = None;
    let mut lineno = None;
    if 0x13 < g {
        mode = Some(t.u8()?);
        if 99 < g {
            symflags = Some(t.u8()?);
        }
        if 0x3b < g {
            fileno = Some(t.u32()?);
            lineno = Some(t.u32()?);
        }
    }
    Ok(Decl {
        path: String::new(),
        token: 0x18,
        name,
        kind: DeclKind::RegVariable,
        decl_type,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan,
        mode,
        symflags,
        fileno,
        lineno,
        size: None,
        archs: vec![ArchEntry::Plain(arch)],
        drivers: Vec::new(),
    })
}

pub(crate) fn parse_net(t: &mut Tok, g: u32) -> Result<Decl> {
    let name = t.string()?;
    if 0x6e < g {
        t.u32()?; // serial
    }
    let decl_type = t.u32()?;
    let mut mode = None;
    let mut symflags = None;
    let mut fileno = None;
    let mut lineno = None;
    if 0x13 < g {
        mode = Some(t.u8()?);
        if 99 < g {
            symflags = Some(t.u8()?);
        }
        if 0x3b < g {
            fileno = Some(t.u32()?);
            lineno = Some(t.u32()?);
        }
    }
    let n = t.u32()?;
    let chan = t.u32()?;
    let tagged = symflags.unwrap_or(0) & 0x10 != 0;
    let mut archs = Vec::with_capacity(n.min(4096) as usize);
    for _ in 0..n {
        if tagged {
            let ty = t.u32()?;
            let slot = t.u32()?;
            let arch = t.u32()?;
            archs.push(ArchEntry::Tagged(ty, slot, arch));
        } else {
            archs.push(ArchEntry::Plain(t.u32()?));
        }
    }
    let drivers = if 100 < g {
        parse_drivers(t)?
    } else {
        Vec::new()
    };
    Ok(Decl {
        path: String::new(),
        token: 0x17,
        name,
        kind: DeclKind::Net,
        decl_type,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan,
        mode,
        symflags,
        fileno,
        lineno,
        size: None,
        archs,
        drivers,
    })
}

pub(crate) fn parse_signal(t: &mut Tok, g: u32) -> Result<Decl> {
    let name = t.string()?;
    if 0x6e < g {
        t.u32()?; // serial
    }
    let chan = t.u32()?;
    let decl_type = t.u32()?;
    let fileno = Some(t.u32()?);
    let mut mode = None;
    let mut symflags = None;
    if 0x13 < g {
        mode = Some(t.u8()?);
        if 99 < g {
            symflags = Some(t.u8()?);
        }
    }
    let mut lineno = None;
    if 0x3b < g {
        lineno = Some(t.u32()?);
    }
    let size = Some(t.u32()?);
    let archive = t.u32()?;
    // Driver tail (printer case 10, G>100): when Size is signed-negative
    // the tail is a child-archive run of exactly |Size| u32s (sentinel
    // decrement loop `while (uVar30 -= 1) != Size`); otherwise a plain
    // DriverCount + DriverId* list.
    let drivers = if 100 < g {
        if (size.unwrap() as i32) < 0 {
            let n = (size.unwrap() as i32).unsigned_abs();
            let mut v = Vec::with_capacity(n.min(4096) as usize);
            for _ in 0..n {
                v.push(t.u32()?);
            }
            v
        } else {
            parse_drivers(t)?
        }
    } else {
        Vec::new()
    };
    Ok(Decl {
        path: String::new(),
        token: 0x0a,
        name,
        kind: DeclKind::Signal,
        decl_type,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan,
        mode,
        symflags,
        fileno,
        lineno,
        size,
        archs: vec![ArchEntry::Plain(archive)],
        drivers,
    })
}

/// shared type-record tail (LAB_0029e1fc): TypeNum, Left32, Right32, u32.
fn parse_type(t: &mut Tok) -> Result<(u32, u32, u32, u32)> {
    let ty = t.u32()?;
    let l = t.u32()?;
    let r = t.u32()?;
    // Type-flags word.  ground truth (probe maps, plain rewrites): TYPE_LOGIC
    // (0x12) records for Verilog `integer` decls carry flags 0x4400b
    // (all joined integer rows symType 0x1000000 wlfSelInteger 31:0:32), signed
    // `reg signed` carry 0x4000b (117 rows, symType 0x800000), unsigned
    // 0x9/0x40009; the discriminator bit is 0x4000 (see
    // `Decl::resolve_kind`).
    let f = t.u32()?;
    Ok((ty, l, r, f))
}

fn parse_type_int(t: &mut Tok, g: u32) -> Result<(u32, u32, u32, u32)> {
    let ty = t.u32()?;
    let l = t.u32()?;
    let r = t.u32()?;
    let mut f = 0;
    if 39 < g {
        f = t.u32()?; // BRF
    }
    if 40 < g {
        t.u32()?;
    }
    Ok((ty, l, r, f))
}

fn parse_type_real(t: &mut Tok, g: u32) -> Result<(u32, u32, u32, u32)> {
    let ty = t.u32()?;
    t.u64()?;
    t.u64()?;
    if 40 < g {
        t.u32()?;
        t.u32()?;
    }
    Ok((ty, u32::MAX, u32::MAX, 0))
}

fn parse_type_enum(t: &mut Tok, g: u32) -> Result<(u32, Vec<String>)> {
    let ty = t.u32()?;
    let n = if g < 81 {
        if 40 < g {
            t.u32()?;
        }
        t.u32()?
    } else {
        let l = t.u32()?;
        let r = t.u32()?;
        t.u8()?;
        t.u32()?;
        l.max(r) + 1
    };
    let mut elements = Vec::with_capacity(n.min(4096) as usize);
    for _ in 0..n {
        elements.push(t.string()?);
    }
    Ok((ty, elements))
}

fn parse_type_array(t: &mut Tok, g: u32) -> Result<(u32, u32, u32, u32)> {
    let ty = t.u32()?;
    let l = t.u32()?;
    let r = t.u32()?;
    if 80 < g {
        t.u8()?;
    }
    let _element = t.u32()?;
    if 49 < g {
        t.u32()?;
    }
    if 69 < g {
        t.u8()?;
    }
    if 39 < g {
        t.u32()?;
    }
    Ok((ty, l, r, 0))
}

/// token 0x1f TYPE_VL_ENUM (Verilog/SV enum, td kind 19):
/// `u32 type, left, right, flags, base, count,` then per literal
/// `str label, words x (u32 val, u32 unk)` with
/// `words = max(1, (|left-right| + 0x20) >> 5)`. The token ENDS at the
/// last literal (no BRF/tail).
pub(crate) fn parse_type_vl_enum(t: &mut Tok) -> Result<(u32, u32, u32, Vec<String>)> {
    let ty = t.u32()?;
    let left = t.u32()?;
    let right = t.u32()?;
    t.u32()?; // flags
    t.u32()?; // base
    let n = t.u32()?;
    let words = ((left.abs_diff(right) + 0x20) >> 5).max(1);
    let mut labels = Vec::with_capacity(n.min(4096) as usize);
    for _ in 0..n {
        labels.push(t.string()?);
        for _ in 0..words {
            t.u32()?;
            t.u32()?;
        }
    }
    Ok((ty, left, right, labels))
}

/// tokens 7/0x22/0x24/0x25/0x2c/0x2d/0x3a (shared record body):
/// type, [G>89: flags+brf, fields] | [fields, flags(24/25,G>79), brf(G>=41)].
fn parse_type_record(t: &mut Tok, tok: u8, g: u32) -> Result<u32> {
    let ty = t.u32()?;
    if 89 < g {
        t.u8()?;
        t.u32()?;
        let n = t.u32()?;
        for _ in 0..n {
            t.string()?;
            t.u32()?;
        }
        return Ok(ty);
    }
    let n = t.u32()?;
    for _ in 0..n {
        t.string()?;
        t.u32()?;
    }
    if 79 < g && (tok == 0x24 || tok == 0x25) {
        t.u8()?;
    }
    if 40 < g {
        t.u32()?;
    }
    Ok(ty)
}

/// token 0x10 SIGNAL_ALIAS (G>99 branch): str alias name, `[G>110]` u32
/// serial, u32 channel, u32 type, u8 mode, u8 symflags, u32 fileno,
/// u32 lineno, u32 archive, `[G>=0x65]` driver list.  Aliased nets share
/// the master channel + archive of their master signal, so this is a
/// decl row for the official items list without allocating a new archive.
/// (Grid byte-validated on real files: the record tiles exactly onto the
/// following SIGNAL declaration.)
pub(crate) fn parse_signal_alias(t: &mut Tok, g: u32) -> Result<Decl> {
    let name = t.string()?;
    if 110 < g {
        t.u32()?; // serial
    }
    let chan = t.u32()?;
    let decl_type = t.u32()?;
    let mut mode = None;
    let mut symflags = None;
    if 0x13 < g {
        mode = Some(t.u8()?);
        if 99 < g {
            symflags = Some(t.u8()?);
        }
    }
    let mut fileno = None;
    let mut lineno = None;
    if 0x3b < g {
        fileno = Some(t.u32()?);
        lineno = Some(t.u32()?);
    }
    let archive = t.u32()?;
    let drivers = if 100 < g {
        parse_drivers(t)?
    } else {
        Vec::new()
    };
    Ok(Decl {
        path: String::new(),
        token: 0x10,
        name,
        kind: DeclKind::Signal,
        decl_type,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan,
        mode,
        symflags,
        fileno,
        lineno,
        size: None,
        archs: vec![ArchEntry::Plain(archive)],
        drivers,
    })
}

/// token 0x11 TYPE_TIME_DECL (printer case 0x11 falls through into the
/// NET_DECL body): u32 type, u64 Left64, u64 Right64, then the full
/// NET_DECL (0x17) record.  Verilog `time` net declaration.
pub(crate) fn parse_type_time(t: &mut Tok, g: u32) -> Result<Decl> {
    t.u32()?; // type
    t.u64()?; // Left64
    t.u64()?; // Right64
    let mut e = parse_net(t, g)?;
    e.token = 0x11;
    Ok(e)
}

/// token 0x41 VH_ALIAS_DECL (printer case 0x41, label "VH_ALIAS_DECL"):
/// like SIGNAL_ALIAS plus a `Size` u32 before the Archive Number:
/// str alias name, `[G>110]` u32 serial, u32 channel, u32 type, u8 mode,
/// u8 symflags, u32 fileno, u32 lineno, u32 size, u32 archive,
/// `[G>=0x65]` driver list.  VHDL subtype-indication aliases (compressed
/// pashwin92: `cos` @raw 0x2d8, size 16 = the array declared above).
pub(crate) fn parse_vh_alias(t: &mut Tok, g: u32) -> Result<Decl> {
    let name = t.string()?;
    if 110 < g {
        t.u32()?; // serial
    }
    let chan = t.u32()?;
    let decl_type = t.u32()?;
    let mut mode = None;
    let mut symflags = None;
    if 0x13 < g {
        mode = Some(t.u8()?);
        if 99 < g {
            symflags = Some(t.u8()?);
        }
    }
    let mut fileno = None;
    let mut lineno = None;
    if 0x3b < g {
        fileno = Some(t.u32()?);
        lineno = Some(t.u32()?);
    }
    let size = Some(t.u32()?);
    let archive = t.u32()?;
    let drivers = if 100 < g {
        parse_drivers(t)?
    } else {
        Vec::new()
    };
    Ok(Decl {
        path: String::new(),
        token: 0x41,
        name,
        kind: DeclKind::Signal,
        decl_type,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan,
        mode,
        symflags,
        fileno,
        lineno,
        size,
        archs: vec![ArchEntry::Plain(archive)],
        drivers,
    })
}

/// token 0x1a VCDSTIM variable record (VHDL -vcdstim binding). Wire order
/// (validated byte-exact on real v172 files):
///   [G>=0x3e: u32 serial]  (G<0x3e = 1 packed legacy u32, unsupported)
///   u32 count (starting archive number of the run)
///   str name
///   [G>=0x6f: u32 serialn] (serial-assign object id)
///   u32 num_archives, u32 td
///   [G>=100: u32 line (default 0x456), u8 flags (bit1->0x40, bit2->0x20000)]
///   [G>=0x3c: u32 unkA + u32 unkB]
/// The archive list is NOT on the wire: the reader synthesizes archives
/// count..count+num_arch-1.  The official items list shows the vcdstim
/// variable as an item, so the walk emits it as a Decl; the record
/// carries no channel field — the official reader binds vcdstim values
/// to the DATA stream.
fn parse_vcdstim(t: &mut Tok, g: u32) -> Result<Decl> {
    if g < 0x3e {
        return Err(Error::NotImplemented(
            "legacy 0x1a packed form (G<0x3e)".into(),
        ));
    }
    t.u32()?; // serial
    let count = t.u32()?; // starting archive number
    let name = t.string()?; // name
    if 0x6f <= g {
        t.u32()?; // serialn
    }
    let num_arch = t.u32()?; // num_archives (consecutive run length)
    let td = t.u32()?; // td
    if 100 <= g {
        t.u32()?; // line
        t.u8()?; // flags
    }
    if 0x3c <= g {
        t.u32()?; // unkA
        t.u32()?; // unkB
    }
    Ok(Decl {
        path: String::new(),
        token: 0x1a,
        name,
        kind: DeclKind::Variable,
        decl_type: td,
        width: 0,
        width_provenance: Provenance::Unresolved,
        chan: 5,
        mode: None,
        symflags: None,
        fileno: None,
        lineno: None,
        size: None,
        archs: (0..num_arch).map(|i| ArchEntry::Plain(count + i)).collect(),
        drivers: Vec::new(),
    })
}

/// MSG(0x3d) record: kind 0 = str, 1 = u32, 2 = str, 3 = u8 subtype +
/// embedded record (0x08 = root REGION). `Unknown` = grammar stop.
pub(crate) enum MsgTok {
    Skip,
    Region(Region),
    Unknown,
}

pub(crate) fn parse_msg(t: &mut Tok, g: u32) -> Result<MsgTok> {
    let kind = t.u8()?;
    match kind {
        0 => {
            t.string()?;
            Ok(MsgTok::Skip)
        }
        1 => {
            t.u32()?;
            Ok(MsgTok::Skip)
        }
        2 => {
            t.string()?;
            Ok(MsgTok::Skip)
        }
        3 => {
            let sub = t.u8()?;
            if sub == 0x08 {
                Ok(MsgTok::Region(parse_region(t, g)?))
            } else {
                Ok(MsgTok::Unknown)
            }
        }
        _ => Ok(MsgTok::Unknown),
    }
}

/// One archive binding of a decl. NET_DECL entries carry the
/// (type, slot) prefix when symflags & 0x10 (bit-blasted child lists).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchEntry {
    Plain(u32),
    Tagged(u32, u32, u32),
}

impl ArchEntry {
    pub fn arch(&self) -> u32 {
        match self {
            ArchEntry::Plain(a) | ArchEntry::Tagged(_, _, a) => *a,
        }
    }
    /// CSV form (stable fixture form: `a` or `t:s:a`).
    pub fn csv(&self) -> String {
        match self {
            ArchEntry::Plain(a) => a.to_string(),
            ArchEntry::Tagged(t, s, a) => format!("{t}:{s}:{a}"),
        }
    }
}

/// Kind of a declared signal — the symbol class the official reader
/// assigns (the official API's `wlfSel*` symType flags).
///
/// ground truth: official constants `wlfSelSignal 0x100`,
/// `wlfSelVariable 0x200`; legacy probe maps show net records
/// (token 0x17) with symType `0x200000`, reg/int/real records (token
/// 0x18) with `0x800000`/`0x1000000`/`0x4000000`, VHDL signal records
/// (token 0x0a) with `0x100`; the legacy VHDL probe map shows every
/// G<0x46 signal/alias record with symType `0x100` (VHDL).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum DeclKind {
    /// VHDL signal (`wlfSelSignal` 0x100); VHDL aliases carry their
    /// target's kind.
    #[default]
    Signal,
    /// VHDL variable / `-vcdstim` binding (`wlfSelVariable` 0x200).
    Variable,
    /// Verilog net, token 0x17/0x11 (symType 0x200000).
    Net,
    /// Verilog reg, token 0x18/0x48 (symType 0x800000).
    RegVariable,
    /// Verilog integer, token 0x18 (symType 0x1000000; probe-map kind 10
    /// decimal rendering).
    IntVariable,
    /// Verilog real, token 0x18 (symType 0x4000000, `wlfTypeVlogReal`).
    RealVariable,
    /// Kind not derivable from the record (modern records resolve their
    /// kind through the type table; see `Decl::decl_type`).
    Unknown,
}

impl DeclKind {
    /// Official `symType` bitflag for this kind (official `wlfSel*` flags);
    /// `None` for [`DeclKind::Unknown`].
    pub fn sym_type(self) -> Option<u32> {
        match self {
            DeclKind::Signal => Some(0x100),
            DeclKind::Variable => Some(0x200),
            DeclKind::Net => Some(0x200_000),
            DeclKind::RegVariable => Some(0x800_000),
            DeclKind::IntVariable => Some(0x100_0000),
            DeclKind::RealVariable => Some(0x400_0000),
            DeclKind::Unknown => None,
        }
    }
}

/// Declaration token -> kind.  ground truth: probe-map matches
/// (0x17 -> 0x200000 `Net`, 0x18 -> 0x800000
/// `RegVariable`, integer 0x1000000 via TYPE_INT; every G<0x46
/// signal/alias record symType 0x100 `Signal`).  Alias tokens carry
/// their target's kind (VHDL alias -> signal).
fn kind_of_token(tok: u8) -> DeclKind {
    match tok {
        0x17 | 0x11 => DeclKind::Net,
        0x18 | 0x48 => DeclKind::RegVariable,
        0x0a | 0x10 | 0x41 => DeclKind::Signal,
        0x1a => DeclKind::Variable,
        _ => DeclKind::Unknown,
    }
}

/// Origin of a declaration's [`Decl::width`] — how the width was
/// established, so a viewer can show *why* a number is what it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// `|left - right| + 1` of the `decl_type` record: the authoritative
    /// signal width.  Matches the probe-map `range` column's third field
    /// on every joined real-file row (nets, regs, integers, arrays, SV
    /// enums; ground truth: joined probe-map rows — 23k+ rows, zero
    /// counter-examples).
    TypeRecord,
    /// VHDL enum (token 5): width = label count.  ground truth: probe-map
    /// enum rows carry `0:8:9` for the 9-state `std_logic` literal set
    /// (`'U';'X';'0';'1';'Z';'W';'L';'H';'-'`) and `0:5:6` for the 6
    /// `bit` states.
    EnumCount,
    /// TYPE_REAL (token 4 / 0x15): an IEEE double, 64 bits.  The wire
    /// type record carries no usable range — probe-map `range` prints the
    /// sentinel `-2048145248:-2048145248:1` (kind-15 rows render as C
    /// `%g` of a double).
    Real64,
    /// No usable type record: width 0.  Covers G<0x46 serial signal
    /// records (no type binding on the wire), record/struct/time
    /// container types, and dangling type numbers.
    Unresolved,
}

/// A signal declaration (NET_DECL 0x17 / REG_DECL 0x18|0x48 /
/// SIGNAL_DECL 0x0a / SIGNAL_ALIAS 0x10 / TYPE_TIME_DECL 0x11 /
/// VH_ALIAS_DECL 0x41) with its scope-joined hierarchical path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decl {
    /// Hierarchical path in official items-list style (`/tb/u_top/count`,
    /// SV-package children joined with `::`).
    pub path: String,
    /// Token id: 0x17 net, 0x18/0x48 reg, 0x0a VHDL signal.
    pub token: u8,
    pub name: String,
    /// Symbol class of this declaration ([`DeclKind`]; official probe-map
    /// `symType` space).
    pub kind: DeclKind,
    /// Type-descriptor number (index into the type records).
    pub decl_type: u32,
    /// Signal width in bits, matching the probe-map `range` length
    /// (multi-element signals: the parent range's element count, e.g.
    /// `17:0` -> 18; see [`Decl::resolve_width`]).  0 = unresolved, see
    /// [`Decl::width_provenance`].
    pub width: u32,
    /// How [`Decl::width`] was established ([`Provenance`]).
    pub width_provenance: Provenance,
    /// Data channel the waveform stream comes from.
    pub chan: u32,
    pub mode: Option<u8>,
    pub symflags: Option<u8>,
    pub fileno: Option<u32>,
    pub lineno: Option<u32>,
    /// SIGNAL_DECL size; None for NET/REG.
    pub size: Option<u32>,
    pub archs: Vec<ArchEntry>,
    pub drivers: Vec<u32>,
}

impl Decl {
    /// Kind refined through the CONTEXT type table.  A REG_DECL
    /// (0x18/0x48) is a Verilog *variable*, but the official reader
    /// (official `wlfSel` flags, probe-map `symType` column) splits
    /// that class by the `decl_type` record:
    /// * token 3 TYPE_INT -> [`DeclKind::IntVariable`] (0x1000000);
    /// * token 4 / 0x15 TYPE_REAL -> [`DeclKind::RealVariable`]
    ///   (0x4000000, probe-map kind 15);
    /// * token 0x12 TYPE_LOGIC whose flags word has bit `0x4000` set ->
    ///   Verilog `integer` -> [`DeclKind::IntVariable`];
    /// * everything else keeps the token-derived class (reg, 0x800000).
    ///
    /// ground truth (probe maps + plain rewrites, 169 joined reg rows,
    /// zero counter-examples): `integer` decls carry TYPE_LOGIC flags
    /// `0x4400b` (symType 0x1000000, range 31:0:32) while
    /// `reg signed [31:0]` carries `0x4000b` (symType 0x800000) and
    /// unsigned regs `0x9`/`0x40009`; real decls reference TYPE_REAL
    /// (token 4) records, map symType 0x4000000 kind 15.
    pub fn resolve_kind(&self, types: &[(u32, u8, u32, u32, u32)]) -> DeclKind {
        if self.token == 0x18 || self.token == 0x48 {
            for (ty, ttok, _, _, flags) in types {
                if *ty == self.decl_type {
                    return match *ttok {
                        3 => DeclKind::IntVariable,
                        4 | 0x15 => DeclKind::RealVariable,
                        0x12 if flags & 0x4000 != 0 => DeclKind::IntVariable,
                        _ => self.kind,
                    };
                }
            }
        }
        self.kind
    }

    /// Width in bits, resolved through the CONTEXT type table.  The
    /// probe-map `range` column's third field equals `|left - right| + 1`
    /// of the declaration's type record on every joined real-file row
    /// (nets/regs/integers/arrays/SV-enums); VHDL enums report the label
    /// count, and TYPE_REAL reports 64 (IEEE double — the record carries
    /// the sentinel range, see [`Provenance::Real64`]).  Everything
    /// without a usable type record stays 0 /
    /// [`Provenance::Unresolved`] (G<0x46 serial records have no type
    /// binding on the wire).
    ///
    /// ground truth: probe-map dumps joined against the CONTEXT type
    /// tables of the same files (M1f sweep,
    /// thousands of rows, zero counter-examples), the `0:8:9` / `0:5:6`
    /// enum rows (label count), and the `-2048145248:...:1` sentinel
    /// kind-15 rows.
    pub fn resolve_width(
        &self,
        types: &[(u32, u8, u32, u32, u32)],
        enums: &[(u32, Vec<String>)],
    ) -> (u32, Provenance) {
        for (ty, ttok, l, r, _) in types {
            if *ty != self.decl_type {
                continue;
            }
            return match *ttok {
                4 | 0x15 => (64, Provenance::Real64),
                5 => match enums.iter().find(|(t, _)| *t == self.decl_type) {
                    Some((_, labels)) => (labels.len() as u32, Provenance::EnumCount),
                    None => (0, Provenance::Unresolved),
                },
                _ if *l == u32::MAX || *r == u32::MAX => (0, Provenance::Unresolved),
                _ => (l.abs_diff(*r) + 1, Provenance::TypeRecord),
            };
        }
        (0, Provenance::Unresolved)
    }

    /// The value-decoding [`Mode`] a viewer should use for this
    /// declaration — derived from kind and width only, so decoding is
    /// version-uniform: reals decode as IEEE ([`Mode::Real`]), integer
    /// variables as plain binary ([`Mode::Binary`]), everything else
    /// as multi-level vectors ([`Mode::Bits`]; `LegacyBits` applies to
    /// full-byte VHDL streams, selected by the file's framing, not the
    /// declaration).
    ///
    /// ground truth: probe-map symType (kind-15 rows render C `%g` of
    /// a double, integer-flag rows unsigned decimal, bit vectors
    /// binary) — the display radix model.
    pub fn value_mode(&self) -> crate::value::Mode {
        match self.kind {
            DeclKind::RealVariable => crate::value::Mode::Real,
            DeclKind::IntVariable => crate::value::Mode::Binary,
            _ => crate::value::Mode::Bits,
        }
    }
}

/// Result of walking one TOC channel payload.
#[derive(Debug, Clone, Default)]
pub struct ContextWalk {
    pub channels: Vec<ChannelRec>,
    pub decls: Vec<Decl>,
    /// SV enums (token 0x1f): type number -> label list, in stream order.
    pub enums: Vec<(u32, Vec<String>)>,
    /// VHDL enums (token 5): type number -> literal list.
    pub vhdl_enums: Vec<(u32, Vec<String>)>,
    /// Type records seen: (type, token, left, right, flags); u32::MAX =
    /// field absent, flags 0 when the record has no flags word.  `token`
    /// is the type-record token (3 TYPE_INT, 4 TYPE_REAL, 0x12 TYPE_LOGIC,
    /// 0x15 TYPE_REAL, ...), used by [`Decl::resolve_kind`].
    pub types: Vec<(u32, u8, u32, u32, u32)>,
    /// FILE_DECL records.
    pub files: Vec<(u32, String)>,
    /// VHDL instance names (legacy walk only; region-stack segments).
    pub instances: Vec<String>,
    /// Tokens consumed (a truncation cut excludes the cut token).
    pub tokens: u32,
    /// Stream offset where the walk stopped.
    pub stop: usize,
    pub raw_len: usize,
    /// Walk-level notes (truncation reports).
    pub notes: Vec<String>,
}

impl ContextWalk {
    /// Refine every decl's kind through the type table (see
    /// [`Decl::resolve_kind`]): the TYPE_INT/TYPE_REAL distinction lives
    /// only in the type records, which stream after some decls.  Called
    /// by [`crate::file::WlfFile::context`] so `signals()` returns final
    /// kinds.
    pub fn resolve_kinds(&mut self) {
        let types = self.types.clone();
        for d in &mut self.decls {
            d.kind = d.resolve_kind(&types);
        }
    }

    /// Resolve every decl's width through the type table (see
    /// [`Decl::resolve_width`]); called by `collect` so `signals()`
    /// returns final widths.
    pub fn resolve_widths(&mut self) {
        let types = self.types.clone();
        let enums = self.vhdl_enums.clone();
        for d in &mut self.decls {
            (d.width, d.width_provenance) = d.resolve_width(&types, &enums);
        }
    }
}

/// Join the region stack + decl name into the official item path.
/// The ROOT region (`/`) is skipped; a VL_PACKAGE (kind 24) parent joins
/// with `::`, everything else with `/`.
fn build_path(stack: &[(String, u8)], name: &str) -> String {
    let mut s = String::from("/");
    let mut prev_kind: u8 = 11; // root
    for (i, (nm, kind)) in stack.iter().enumerate().skip(1) {
        if i > 1 {
            s.push_str(if prev_kind == 24 { "::" } else { "/" });
        }
        s.push_str(nm);
        prev_kind = *kind;
    }
    if let Some((_, kind)) = stack.last() {
        s.push_str(if *kind == 24 { "::" } else { "/" });
    }
    s.push_str(name);
    s
}

/// Walk a CONTEXT/TOC token stream, collecting channel records, signal
/// declarations (with paths), enums, types and file records.
///
/// Crash-truncation tolerance: the symbol part is serialized at simulator
/// close, so a crash file's stream can end mid-token; everything parsed
/// before the cut is kept and the cut is reported in `notes` — the
/// decls collected so far are authoritative.
pub fn collect(raw: &[u8], g: u32) -> ContextWalk {
    let mut t = Tok::new(raw);
    let mut w = ContextWalk {
        raw_len: raw.len(),
        ..Default::default()
    };
    let mut stack: Vec<(String, u8)> = Vec::new();
    let mut truncated: Option<(usize, u8)> = None;
    while !t.eof() {
        let start_o = t.off();
        let tok = match t.u8() {
            Ok(v) => v,
            Err(_) => break, // stream byte not readable: EOF (guarded loop)
        };
        w.tokens += 1;
        let res: Result<Flow> = (|| {
            if tok == 0x1b {
                let e = parse_channel(&mut t)?;
                w.channels.push(e);
            } else if tok == 0x08 {
                let e = parse_region(&mut t, g)?;
                stack.push((e.name, e.kind));
            } else if tok == 0x09 {
                stack.pop();
            } else if tok == 0x0b {
                // ROOT_END: the root region's kind byte = a marker, not a pop.
            } else if tok == 0x17 {
                let mut e = parse_net(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x23 {
                let e = parse_file_decl(&mut t)?;
                w.files.push(e);
            } else if tok == 0x0a {
                let mut e = parse_signal(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x18 || tok == 0x48 {
                let mut e = parse_reg_decl(&mut t, g)?;
                e.token = tok;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if TYPE_TOKENS.contains(&tok) {
                let (ty, l, r, f) = parse_type(&mut t)?;
                w.types.push((ty, tok, l, r, f));
            } else if tok == 3 {
                let (ty, l, r, f) = parse_type_int(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
            } else if tok == 4 {
                let (ty, l, r, f) = parse_type_real(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
            } else if tok == 5 {
                let (ty, elements) = parse_type_enum(&mut t, g)?;
                let (l, r) = (u32::MAX, u32::MAX);
                w.vhdl_enums.push((ty, elements));
                w.types.push((ty, tok, l, r, 0));
            } else if tok == 6 {
                let (ty, l, r, f) = parse_type_array(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
            } else if tok == 0x1f {
                let (ty, left, right, labels) = parse_type_vl_enum(&mut t)?;
                w.enums.push((ty, labels));
                // SV enums carry their bit range on the wire: the probe-map
                // width is `|left-right|+1` (ground truth: joined kind-19
                // rows `1:0:2` / `3:0:4`).
                w.types.push((ty, tok, left, right, 0));
            } else if RECORD_TOKENS.contains(&tok) {
                let ty = parse_type_record(&mut t, tok, g)?;
                w.types.push((ty, tok, u32::MAX, u32::MAX, 0));
            } else if tok == 0x10 {
                let mut e = parse_signal_alias(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x11 {
                let mut e = parse_type_time(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x41 {
                let mut e = parse_vh_alias(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x1a {
                let mut e = parse_vcdstim(&mut t, g)?;
                e.path = build_path(&stack, &e.name);
                w.decls.push(e);
            } else if tok == 0x3d {
                match parse_msg(&mut t, g)? {
                    MsgTok::Skip => {}
                    MsgTok::Region(e) => stack.push((e.name, e.kind)),
                    MsgTok::Unknown => {
                        // leave the cursor at the MSG start and stop
                        // (the token is counted).
                        t.set_off(start_o);
                        return Ok(Flow::Break);
                    }
                }
            } else if tok == 0x1c {
                // TOC_EOF: consumed, stop after it.
                return Ok(Flow::Break);
            } else {
                // unknown token: leave the cursor at it and stop
                // (the token IS counted, cursor rewound).
                t.set_off(start_o);
                return Ok(Flow::Break);
            }
            Ok(Flow::Continue)
        })();
        match res {
            Ok(Flow::Break) => break,
            Ok(Flow::Continue) => {}
            Err(Error::Truncated { .. }) => {
                // crash-truncation tolerance: keep the prefix, report the cut
                truncated = Some((start_o, tok));
                w.tokens -= 1;
                break;
            }
            Err(e) => return w_with_note(w, format!("walk error: {e}")),
        }
    }
    w.stop = t.off();
    // Refine reg-class kinds through the type table (see
    // [`Decl::resolve_kind`]; mirrors the Python oracle).
    w.resolve_kinds();
    w.resolve_widths();
    if let Some((off, tok)) = truncated {
        w.notes.push(format!(
            "truncated: token 0x{tok:02x} cut at stream EOF @{off:#x} \
             ({} full tokens kept)",
            w.tokens
        ));
    }
    w
}

fn w_with_note(mut w: ContextWalk, note: String) -> ContextWalk {
    w.notes.push(note);
    w.stop = 0; // exact parity not defined; sweep only
    w
}

/// Convenience: scan a TOC channel payload for its CHANNEL records.
pub fn scan_channels(raw: &[u8], g: u32) -> Vec<ChannelRec> {
    collect(raw, g).channels
}

// ---------------------------------------------------------------------------
// Legacy (G < 0x6e) CONTEXT walk.  Framing is
// `crate::legacy::read_stream_legacy`, NOT `read_channel`.  The token
// space splits at G = 0x46:
//
//   0x46 <= G < 0x6e (v91 writers): modern token space -- the
//       `collect()` grammar plus the legacy CHANNEL(0x1b) dir-record
//       layout (`skip_1b`), 0x28 format panels, and MSG entries.
//   G < 0x46 (v64 writers): serial-token space -- token bytes are record
//       serials, so records are validated by header SHAPE
//       (`serial_rec_ok`), not token membership, and variable tails end
//       at the next validated header (`scan_tail`; tails can contain
//       whole embedded records -- enum blobs -- hence the wide window).
//       Instance records (FILE_DECL subtok 0x23 + VHDL instance region
//       + 16B tail [flag, nest-index, 0, first-child-serial]) drive the
//       path stack: truncate to min(nest-index, 2, depth), push --
//       instances nest linearly then fan out as siblings under depth 1
//       (nested generate scopes sharing one parent).
//       Instance names are region segments, not paths (the official
//       items list shows signals only).  Declarations end at the
//       archive-stats record `5c 09 09` (region pops as payload; stats
//       blob out of scope).
//
// Validated: byte-exact tiling + exact official item path lists (stream
// order) on v91 files (111 + 4 decls) and a v64 file (155 decls).
// ---------------------------------------------------------------------------

const MSG_PRINTABLE_EXCLUDE: [u8; 12] = [
    0x20, 0x21, 0x22, 0x23, 0x25, 0x28, 0x32, 0x33, 0x34, 0x3d, 0x41, 0x48,
];

fn at(d: &[u8], o: usize) -> Result<u8> {
    d.get(o).copied().ok_or(Error::Truncated { at: o, need: 1 })
}

/// Big-endian u32 at offset.
fn u32_at(d: &[u8], o: usize) -> Result<u32> {
    let b = d
        .get(o..o + 4)
        .ok_or(Error::Truncated { at: o, need: 4 })?;
    Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Legacy CHANNEL(0x1b) dir record: variable padding, ends at the
/// self-anchor (byte == num + 8x 0xff marker), end = self + 1 + 8 + 4.
/// num/kind offsets: modern p+4/p+5; G<0x46 compact grid p+1/p+2.
fn skip_1b(raw: &[u8], p: usize, g: u32) -> Result<(u32, u8, usize)> {
    let (num, kind) = if g >= 0x46 {
        (at(raw, p + 4)?, at(raw, p + 5)?)
    } else {
        (at(raw, p + 1)?, at(raw, p + 2)?)
    };
    if kind > 10 || num < 1 {
        return Err(Error::NotImplemented(format!(
            "0x1b implausible num/kind @{p:#x}"
        )));
    }
    for s in p + 20..p + 60 {
        if s + 9 < raw.len() && raw[s] == num && raw[s + 1..s + 9] == [0xffu8; 8] {
            return Ok((num as u32, kind, s + 1 + 8 + 4));
        }
    }
    Err(Error::NotImplemented(format!("0x1b anchor not found @{p:#x}")))
}

/// MSG log entry: [C-filename + 3x 00 pad, first occurrence only] +
/// 0x27 + serial u32LE + inst<<8 u24LE + msgid u16BE + line u32BE +
/// u8 blen + body + u8 alen + args.  Returns the end offset.
fn msg_entry(raw: &[u8], p: usize) -> Result<usize> {
    let mut p = p;
    if raw[p] != 0x27 {
        let fnend = p + raw[p..].iter().position(|&c| c == 0).ok_or(Error::NotImplemented(
            format!("msg fname @{p:#x}"),
        ))?;
        p = fnend + 1;
        if p + 3 > raw.len() || raw[p..p + 3] != [0u8; 3] {
            return Err(Error::NotImplemented(format!("msg fname pad @{p:#x}")));
        }
        p += 3;
    }
    if p >= raw.len() || raw[p] != 0x27 {
        return Err(Error::NotImplemented(format!("msg tok @{p:#x}")));
    }
    p += 1 + 4 + 3; // 0x27 + serial u32LE + inst<<8 u24LE
    if p + 6 > raw.len() {
        return Err(Error::Truncated { at: p, need: 6 });
    }
    // msgid u16BE + line u32BE
    p += 2 + 4;
    let blen = at(raw, p)? as usize;
    p += 1 + blen;
    let alen = at(raw, p)? as usize;
    p += 1 + alen;
    Ok(p)
}

/// `n` big-endian u32s whose top 2 bytes are zero (values < 65536).
fn u32s_small(d: &[u8], o: usize, n: usize) -> Result<bool> {
    let mut o = o;
    for _ in 0..n {
        match d.get(o..o + 4) {
            Some(x) if x[0] == 0 && x[1] == 0 => o += 4,
            Some(_) => return Ok(false),
            None => return Err(Error::Truncated { at: o, need: 4 }),
        }
    }
    Ok(true)
}

/// len-prefixed printable name.
fn name_ok(d: &[u8], o: usize) -> Result<bool> {
    let ln = at(d, o)? as usize;
    if !(1..=120).contains(&ln) || o + 1 + ln > d.len() {
        return Ok(false);
    }
    Ok(d[o + 1..o + 1 + ln].iter().all(|&c| (32..127).contains(&c)))
}

/// G<0x46 ROOT region record: tok 0x08 + len-prefixed printable name +
/// kind byte 0x0b (root terminator).
fn region_root_ok(d: &[u8], q: usize) -> Result<bool> {
    let ln = at(d, q + 1)? as usize;
    if !(1..=120).contains(&ln) || q + 2 + ln >= d.len() {
        return Ok(false);
    }
    Ok(d[q + 2..q + 2 + ln].iter().all(|&c| (32..127).contains(&c))
        && d[q + 2 + ln] == 0x0b)
}

/// Valid G<0x46 serial record header at `q`: serial token + fields +
/// len-prefixed printable name, per record family.
fn serial_rec_ok(d: &[u8], q: usize) -> Result<bool> {
    if q + 12 >= d.len() {
        return Ok(false);
    }
    let (tok, sub) = (d[q], d[q + 1]);
    if tok == 0x0a {
        // sig (no subtok): type u32, num u32, len + name
        return Ok(u32s_small(d, q + 1, 2)? && name_ok(d, q + 9)?);
    }
    if sub == 0x0a || sub == 0x10 {
        return Ok(u32s_small(d, q + 2, 2)? && name_ok(d, q + 10)?);
    }
    if sub == 0x23 {
        // instance FILE_DECL: subtok 0x23 + num u32 + len + path
        return Ok(u32s_small(d, q + 2, 1)? && name_ok(d, q + 6)?);
    }
    if sub == 0x09 && d[q + 2] == 0x09 {
        // stats/checkpoint section opener (region pops as payload)
        return Ok(true);
    }
    if sub == 0x00 && matches!(tok, 0x20 | 0x21 | 0x22 | 0x25) {
        // form-5: 00 + u32 + 00 + u32 + 10 + u32 + u32 + len + name
        return Ok(u32s_small(d, q + 2, 1)?
            && d[q + 6] == 0
            && u32s_small(d, q + 7, 1)?
            && d[q + 11] == 0x10
            && u32s_small(d, q + 12, 2)?
            && name_ok(d, q + 20)?);
    }
    // form-A generic signal record (any serial): type u32, num u32,
    // len + name  (e.g. tok 0x10 'clk' inside an instance scope).
    Ok(u32s_small(d, q + 1, 2)? && name_ok(d, q + 9)?)
}

/// Variable record tail (G<0x46 serial space): ends at the next
/// validated (serial, subtok, .., name) record header.  Tails can
/// contain whole embedded records (enum-type blobs) -> wide window.
fn scan_tail(d: &[u8], start: usize) -> Result<usize> {
    for q in start..(start + 256).min(d.len().saturating_sub(12)) {
        if serial_rec_ok(d, q)? {
            return Ok(q);
        }
    }
    Err(Error::NotImplemented(format!("tail anchor @{start:#x}")))
}

/// NUL-terminated string (legacy record payloads: len byte, bytes, 0).
fn cstr(d: &[u8], o: usize) -> Result<(String, usize)> {
    let rel = d[o..]
        .iter()
        .position(|&c| c == 0)
        .ok_or(Error::NotImplemented(format!("cstr NUL @{o:#x}")))?;
    let s = String::from_utf8_lossy(&d[o..o + rel]).into_owned();
    Ok((s, o + rel + 1))
}

/// G<0x46 signal/alias record: serial token + family prefix + len +
/// NUL-terminated name + variable tail (anchored (serial,subtok) scan).
/// Returns `(name, num)`, where `num` is the record's archive number (the
/// `Val.an` target in the DATA stream).  Prefixes: tok 0x0a -> type u32 +
/// num u32 + len; subtok 0x0a -> subtok + type + num + len; subtok 0x10 ->
/// subtok + u32 + u32 + len; subtok 0x00 (form-5, tok 0x20..0x22/0x25) ->
/// 00 + u32 + 00 + u32 + 10 + u32 + u32 + len.
///
/// ground truth: the `num` u32 is the second prefix word (immediately
/// after the leading type/serial word) in every observed family. plain signals 
/// get consecutive
/// archive numbers in declaration order; subtok-0x10 aliases reuse their
/// parent's archive.  The form-5 family
/// (four prefix u32s) is unobserved in the legacy files seen so far; it follows
/// the same second-word position (`00 + u32[type] + 00 + u32[num] + ...`).
fn legacy_signal(raw: &[u8], t: &mut Tok, tok: u8) -> Result<(String, u32)> {
    let base = t.off();
    let b = at(raw, base)?;
    let (adv, num_at) = match b {
        0x0a => (1 + 4 + 4 + 1, base + 5),          // subtok, type, num, len
        0x10 => (1 + 4 + 4 + 1, base + 5),          // subtok, type, num, len
        0x00 if matches!(tok, 0x20 | 0x21 | 0x22 | 0x25) => {
            // form-5: 00 + u32[type] + 00 + u32[num] + 10 + u32 + u32 + len
            (1 + 4 + 1 + 4 + 1 + 4 + 4 + 1, base + 7)
        }
        _ => (4 + 4 + 1, base + 4),                 // form-A: type, num, len
    };
    let num = u32_at(raw, num_at)?;
    t.set_off(base + adv);
    let (name, o) = cstr(raw, t.off())?;
    t.set_off(scan_tail(raw, o)?);
    Ok((name, num))
}

/// Join the region stack + decl name into the legacy item path
/// (root/empty segments skipped, `/`-joined).
fn legacy_path(stack: &[(String, u8)], name: &str) -> String {
    let mut s = String::from("/");
    for (seg, _) in stack {
        if seg == "" || seg == "/" {
            continue;
        }
        s.push_str(seg);
        s.push('/');
    }
    s.push_str(name);
    s
}

/// Count of stack segments that appear in emitted paths.
fn visible_depth(stack: &[(String, u8)]) -> usize {
    stack.iter().filter(|(s, _)| s != "" && s != "/").count()
}

/// Result of walking one legacy (G < 0x6e) TOC/CONTEXT token stream.
#[derive(Debug, Clone, Default)]
pub struct LegacyWalk {
    pub decls: Vec<Decl>,
    pub instances: Vec<String>,
    /// VHDL enums (token 5): type number -> literal list.
    pub vhdl_enums: Vec<(u32, Vec<String>)>,
    /// Type records seen: (type, token, left, right, flags); u32::MAX =
    /// field absent, flags 0 when the record has no flags word.  `token`
    /// is the type-record token (3 TYPE_INT, 4 TYPE_REAL, 0x12 TYPE_LOGIC,
    /// 0x15 TYPE_REAL, ...), used by [`Decl::resolve_kind`].
    pub types: Vec<(u32, u8, u32, u32, u32)>,
    pub tokens: u32,
    pub stop: usize,
    pub raw_len: usize,
    pub notes: Vec<String>,
    /// Per-token (start, tok, end) trace (walk debugging; not a
    /// contract field — collected on every walk).
    pub trace: Vec<(usize, u8, usize)>,
    /// Record counters (walker contract, fixture META rows).
    pub n_chans: u32,
    pub n_regions: u32,
    /// Signal decls + instance records (instance names go to
    /// `instances`, not `decls`).
    pub n_decls: u32,
    pub n_types: u32,
    pub n_files: u32,
    pub n_msgs: u32,
    pub n_inst: u32,
}

impl LegacyWalk {
    /// Refine every decl's kind through the type table (see
    /// [`Decl::resolve_kind`]).  Mirrors [`ContextWalk::resolve_kinds`].
    pub fn resolve_kinds(&mut self) {
        let types = self.types.clone();
        for d in &mut self.decls {
            d.kind = d.resolve_kind(&types);
        }
    }

    /// Resolve every decl's width through the type table (see
    /// [`Decl::resolve_width`]); called by `collect_legacy`.
    pub fn resolve_widths(&mut self) {
        let types = self.types.clone();
        let enums = self.vhdl_enums.clone();
        for d in &mut self.decls {
            (d.width, d.width_provenance) = d.resolve_width(&types, &enums);
        }
    }
}

/// Walk a legacy TOC/CONTEXT token stream, tracking the region path
/// stack.  Crash/grammar stops keep everything parsed before the cut;
/// the decls collected so far are authoritative.
pub fn collect_legacy(raw: &[u8], g: u32) -> LegacyWalk {
    let mut t = Tok::new(raw);
    let mut w = LegacyWalk {
        raw_len: raw.len(),
        ..Default::default()
    };
    let mut stack: Vec<(String, u8)> = Vec::new();
    let mut trace: Vec<(usize, u8, usize)> = Vec::new();
    let emit = |w: &mut LegacyWalk,
               stack: &[(String, u8)],
               tok: u8,
               name: String,
               archs: Vec<ArchEntry>,
               kind: DeclKind,
               dt: u32| {
        let path = legacy_path(stack, &name);
        w.decls.push(Decl {
            path,
            token: tok,
            name,
            kind,
            decl_type: dt,
            width: 0,
            width_provenance: Provenance::Unresolved,
            chan: 0,
            mode: None,
            symflags: None,
            fileno: None,
            lineno: None,
            size: None,
            archs,
            drivers: Vec::new(),
        });
        w.n_decls += 1;
    };
    while t.off() < raw.len() {
        let start_o = t.off();
        let tok = raw[start_o];
        t.set_off(start_o + 1);
        w.tokens += 1;
        let res: Result<Flow> = (|| {
            if g < 0x46 && start_o + 1 >= raw.len() {
                // EOF at start_o+1 -> outer stop (truncated).
                return Err(Error::Truncated {
                    at: start_o + 1,
                    need: 1,
                });
            }
            if g < 0x46 && raw[start_o + 1] == 0x23 && serial_rec_ok(raw, start_o)? {
                // Instance record (G<0x46): FILE_DECL (subtok 0x23) +
                // VHDL instance region + 16B tail.  Serials 0x09/0x0b/
                // 0x34/0x56... share this form -> dispatched first.
                t.u8()?; // subtok 0x23
                t.u32()?;
                t.string()?; // source path
                t.u32()?; // ts
                t.u8()?; // region kind (08)
                let name = t.string()?; // instance name
                t.u8()?; // flag (01)
                for _ in 0..3 {
                    t.string()?; // lib, unit, architecture
                }
                t.u32()?; // tail flag
                let nest = t.u32()?; // tail nest-index
                let k = (nest.min(2) as usize).min(visible_depth(&stack));
                while visible_depth(&stack) > k {
                    stack.pop();
                }
                w.instances.push(name.clone());
                stack.push((name, 1));
                let o = scan_tail(raw, t.off())?;
                t.set_off(o);
                w.n_files += 1;
                w.n_decls += 1;
                w.n_inst += 1;
            } else if g < 0x46
                && raw[start_o + 1] == 0x09
                && start_o + 2 < raw.len()
                && raw[start_o + 2] == 0x09
            {
                // Archive stats/checkpoint section: end of declarations
                // (record 5c = serial of the archive-stats object).
                t.set_off(start_o);
                w.notes.push(format!(
                    "stats: archive stats/checkpoint section @{start_o:#x} (beyond M1b scope)"
                ));
                return Ok(Flow::Break);
            } else if tok == 0x1b {
                match skip_1b(raw, start_o, g) {
                    Ok((_num, _kind, end)) => {
                        t.set_off(end);
                        w.n_chans += 1;
                    }
                    Err(e) => {
                        // G<0x46 serial-token space: 0x1b also starts a
                        // signal record (form-3).
                        if g >= 0x46 {
                            return Err(e);
                        }
                        let (name, num) = legacy_signal(raw, &mut t, tok)?;
                        emit(&mut w, &stack, tok, name, vec![ArchEntry::Plain(num)], DeclKind::Signal, 0);
                    }
                }
            } else if tok == 0x28 {
                let ln = match raw.get(t.off()..t.off() + 2) {
                    Some(b) => u16::from_be_bytes([b[0], b[1]]) as usize,
                    None => raw.get(t.off()).copied().unwrap_or(0) as usize,
                };
                t.set_off(t.off() + 2 + ln);
                w.n_msgs += 1;
            } else if tok == 0x00 {
                // zero-pad run (e.g. after a 0x28 panel): resync
                while t.off() < raw.len() && raw[t.off()] == 0 {
                    t.set_off(t.off() + 1);
                }
            } else if tok == 0x27 && g >= 0x46 {
                // MSG log entry (modern space): starts at the filename's
                // first char (token byte 0x27 when the filename was
                // already seen).
                t.set_off(msg_entry(raw, start_o)?);
                w.n_msgs += 1;
            } else if g >= 0x46 && (0x20..=0x7e).contains(&tok) && !MSG_PRINTABLE_EXCLUDE.contains(&tok)
            {
                t.set_off(msg_entry(raw, start_o)?);
                w.n_msgs += 1;
            } else if tok == 0x08 && (g >= 0x46 || region_root_ok(raw, start_o)?) {
                let e = parse_region(&mut t, g)?;
                stack.push((e.name, e.kind));
                w.n_regions += 1;
            } else if tok == 0x09 {
                stack.pop();
            } else if tok == 0x0b {
                // ROOT_END marker: no-op.
            } else if tok == 0x17 {
                let e = parse_net(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if tok == 0x23 {
                parse_file_decl(&mut t)?;
                w.n_files += 1;
            } else if tok == 0x1c && (g >= 0x46 || t.eof()) {
                return Ok(Flow::Break); // TOC_EOF / final byte
            } else if g < 0x46 && serial_rec_ok(raw, start_o)? {
                let (name, num) = legacy_signal(raw, &mut t, tok)?;
                emit(&mut w, &stack, tok, name, vec![ArchEntry::Plain(num)], DeclKind::Signal, 0);
            } else if tok == 0x0a {
                let e = parse_signal(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if g >= 0x46 && (tok == 0x41 || tok == 0x48) {
                // Collision: printable 'A'/'H' can begin a MSG filename.
                match msg_entry(raw, start_o) {
                    Ok(end) => {
                        t.set_off(end);
                        w.n_msgs += 1;
                    }
                    Err(_) => {
                        let e = if tok == 0x41 {
                            parse_vh_alias(&mut t, g)?
                        } else {
                            parse_reg_decl(&mut t, g)?
                        };
                        emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
                    }
                }
            } else if tok == 0x18 {
                let e = parse_reg_decl(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if TYPE_TOKENS.contains(&tok) {
                let (ty, l, r, f) = parse_type(&mut t)?;
                w.types.push((ty, tok, l, r, f));
                w.n_types += 1;
            } else if tok == 3 {
                let (ty, l, r, f) = parse_type_int(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
                w.n_types += 1;
            } else if tok == 4 {
                let (ty, l, r, f) = parse_type_real(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
                w.n_types += 1;
            } else if tok == 5 {
                let (ty, elements) = parse_type_enum(&mut t, g)?;
                w.vhdl_enums.push((ty, elements));
                w.types.push((ty, tok, u32::MAX, u32::MAX, 0));
                w.n_types += 1;
            } else if tok == 6 {
                let (ty, l, r, f) = parse_type_array(&mut t, g)?;
                w.types.push((ty, tok, l, r, f));
                w.n_types += 1;
            } else if RECORD_TOKENS.contains(&tok) {
                let ty = parse_type_record(&mut t, tok, g)?;
                w.types.push((ty, tok, u32::MAX, u32::MAX, 0));
                w.n_types += 1;
            } else if tok == 0x10 {
                let e = parse_signal_alias(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if tok == 0x11 {
                let e = parse_type_time(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if tok == 0x41 {
                let e = parse_vh_alias(&mut t, g)?;
                emit(&mut w, &stack, tok, e.name, e.archs, kind_of_token(tok), e.decl_type);
            } else if tok == 0x3d {
                match parse_msg(&mut t, g)? {
                    MsgTok::Skip => {}
                    MsgTok::Region(e) => stack.push((e.name, e.kind)),
                    MsgTok::Unknown => {
                        return Err(Error::NotImplemented(format!(
                            "0x3d kind/sub @{start_o:#x}"
                        )))
                    }
                }
                w.n_msgs += 1;
            } else if tok == 0x1c {
                return Ok(Flow::Break);
            } else {
                // Unknown token: resync by scanning forward for a
                // structural anchor (dir/region/FILE_DECL/EOF).  Needed
                // because 0x28 panel blobs can end inside a record.
                let mut new = start_o + 1;
                let mut found = false;
                for q in start_o + 1..raw.len() {
                    if matches!(raw[q], 0x08 | 0x1b | 0x1c | 0x23) {
                        new = q;
                        found = true;
                        break;
                    }
                }
                if !found || new == start_o + 1 {
                    t.set_off(start_o);
                    return Ok(Flow::Break);
                }
                t.set_off(new);
            }
            Ok(Flow::Continue)
        })();
        match res {
            Ok(Flow::Break) => {
                trace.push((start_o, tok, t.off()));
                break;
            }
            Ok(Flow::Continue) => {
                trace.push((start_o, tok, t.off()));
            }
            Err(e) => {
                // Best-effort (crash truncation / unknown grammar): keep
                // everything parsed before the cut; report it in notes.
                w.tokens -= 1;
                w.notes.push(format!("stop: token 0x{tok:02x} @{start_o:#x}: {e}"));
                t.set_off(start_o);
                trace.push((start_o, tok, t.off()));
                break;
            }
        }
    }
    w.stop = t.off();
    w.trace = trace;
    // Refine reg-class kinds through the type table (mirrors the Python
    // oracle, which applies `resolve_kind` at the end of `collect_legacy`).
    w.resolve_kinds();
    w.resolve_widths();
    w
}
