//! Stored-event renderer — the official reader's value-reconstruction
//! model.
//!
//! The official reader reconstructs each signal's value plane from the
//! stored events, grouped by `(time, archive)` in stream order, last-write
//! wins, and prints one line per `(time, path)` at the display radix of the
//! row.  Model summary:
//!
//! * **streams**: two branches — [`render_legacy`] for VHDL kind-1/kind-3
//!   designs (`render_legacy_vhdl`) and the stored-event main renderer.
//! * **gates**: t=0 seed-phase gate (writer >= 100 prints a t=0 row only
//!   with a delta > 0 write, plus the merged seed+write pair paths gated by
//!   the mti release string and the live-checkpoint presence), the official
//!   end-cut at `(end_time, 65535)`, and the display-time signed-32 wrap.
//! * **composition**: bit-blasted kind-11 parents compose from child
//!   archives (segment-owner scoping at t=0), Verilog word memories
//!   compose from 32-bit word slots, the CONTEXT type-tree layouts
//!   (unpacked arrays, packed vectors, byte-lane VHDL arrays) compose leaf
//!   words into element and parent lines.
//!
//! Inputs are the DATA chain walk ([`crate::file::WlfFile::data_stream`]),
//! the event token stream ([`crate::events`]), and the pinned golden
//! inputs the golden test provides: the archive map rows (official
//! `-arch` probe, `symType & 0x200` wlfSelVariable rows filtered out), the
//! CONTEXT SV-enum label tables, the declared type tree, the printed-path
//! set (the reader only reports archives whose paths the official dump
//! prints), the writer override (plain rewrites re-stamp `writer = 100`)
//! and the live-checkpoint presence (INDEX `ck5 >= 1` records, pair-path
//! gate).
//!
//! Layout / fixture loaders ([`load_map_fixture`], [`load_enum_fixture`],
//! [`load_types_fixture`]) parse the golden fixture texts supplied by
//! the render tests.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::file::DataStream;
use crate::header::Header;

mod bigu;
mod decode;
mod fmt;
mod gates;
mod layout;
mod legacy;
mod main;

pub use bigu::BigU;
pub use fmt::{char, dec_bits, disp_time, enum_char, enum_labels, fmt_g, st, MVL9};
pub use gates::{detect_full_bytes, has_live_checkpoint, is_legacy_vhdl, mti_new, mti_silent_release};
pub use layout::{child_children, load_enum_fixture, load_map_fixture, load_types_fixture, Row, TyNode, TypeTree};
pub use legacy::render_legacy;
pub(crate) use main::render_main;

/// One rendered line: `(display time, path, value)`.
pub type Line = (i64, String, String);

// ---------------------------------------------------------------------------
// Render entry + golden-test inputs.
// ---------------------------------------------------------------------------

/// Golden-test render inputs: the pinned fixture data for one sweep row.
#[derive(Default)]
pub struct Inputs {
    /// Archive map rows (map fixture; `arch > 0`, 0x200 rows filtered).
    pub rows: Vec<Row>,
    /// CONTEXT SV-enum label tables (enum fixture).
    pub enums: BTreeMap<u32, Vec<String>>,
    /// Declared CONTEXT type tree (types fixture).
    pub types: TypeTree,
    /// Paths the official dump prints (paths fixture); the reader only
    /// reports archives whose paths appear there.
    pub want: HashSet<String>,
    /// Official object count (the official dump's `# Obj =` header) — the
    /// archive space of truncated files with reconstructed symbol trees.
    pub nobjs: usize,
    /// Writer override: plain rewrites re-stamp `writer = 100`;
    /// `None` uses the file's own header writer.
    pub writer_override: Option<u16>,
}

/// One render run: the rendered line set + audit counters.
pub struct Rendered {
    /// Rendered `(display time, path, value)` lines.
    pub lines: BTreeSet<Line>,
    /// Value events decoded inside the end-cut.
    pub vals: usize,
    /// Archives with print-scoped rows.
    pub archives: usize,
}

/// Render one wlf file's stored-event stream, reproducing the official
/// reader semantics.
pub fn render(data: &[u8], h: &Header, ds: &DataStream, input: &Inputs) -> Rendered {
    let writer100 = input
        .writer_override
        .unwrap_or(h.writer_version.unwrap_or(0))
        >= 100;
    let mti = h.mti_version.clone().unwrap_or_default();
    let mti_new = mti_new(&mti);
    let has_ckpt =
        writer100 && h.compression_version == Some(1) && h.version >= 0x6e && has_live_checkpoint(data, h);
    let pair_ok = mti_new || (writer100 && (!has_ckpt || !mti_silent_release(&mti)));
    let mut legacy_bytes = h.version < 0x6e;
    if h.version >= 0x6e && detect_full_bytes(&ds.payload, &ds.segments) {
        legacy_bytes = true;
    }
    if is_legacy_vhdl(&input.rows) {
        let (lines, vals) = render_legacy(h, &ds.payload, &ds.segments, &input.rows, pair_ok);
        return Rendered {
            lines,
            vals,
            archives: 0,
        };
    }
    render_main(h, ds, input, writer100, mti_new, pair_ok, legacy_bytes)
}

