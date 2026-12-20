//! # wlf
//!
//! reader for the **QuestaSim / ModelSim `.wlf`**
//! waveform container. The format is undocumented; every rule implemented
//! here is reverse-engineered and validated against real-world files.
//!
//! ## Capabilities
//!
//! * **Header** — open/close, magic check, field-for-field header
//!   metadata: [`WlfFile`], [`parse_header`], [`Header`].
//! * **Signals** — TOC channel discovery + CONTEXT token walk →
//!   [`WlfFile::signals`]: framed-buffer chain ([`channel`], [`legacy`]),
//!   LZ77 ([`lz`]), token grammar + region-stack path assembly ([`toc`]).
//! * **Legacy CONTEXT** — `version < 0x6e` files: record-chain
//!   framing ([`legacy::read_stream_legacy`]) + the legacy token grammar
//!   ([`toc::collect_legacy`]: G >= 0x46 modern space, G < 0x46
//!   serial-token space, VHDL instance records driving the path stack).
//! * **Events** — DATA parcel-chain walk + proprietary LZ77
//!   codec + event token stream → raw waveform events: [`WlfFile::data_stream`]
//!   (payload + per-buffer notes + segment table), [`WlfFile::events`]
//!   (full event Vec for small streams), [`WlfFile::event_stats`]
//!   (segment-wise parse & drop, scales to 100 MB+ streams). Legacy
//!   (`version < 0x6e`) record-chain DATA walk in [`legacy`].
//! * **Render** — rendered values behind the `render` feature
//!   ([`render`]): the official reader's stored-event render model
//!   (seed gates, alias composition, enums, legacy VHDL, display-time
//!   wrap).
//! * **VCD export (planned)**.
//!
//! ## Design notes
//!
//! * Zero-dependency core: the format is uniformly big-endian, so a plain
//!   cursor over bytes suffices.
//! * Two magics exist (`0x1076` SE/Questa, `0x1364` PE/Student), neither
//!   paired with a version; version gates are collected in
//!   [`header::Header`].
//! * Crash-truncated files are common in the wild: opening and reading
//!   them is a first-class
//!   supported path (best-effort + notes), not an error condition.

#![forbid(unsafe_code)]

pub mod channel;
mod cursor;
pub mod error;
pub mod events;
pub mod file;
pub mod header;
pub mod hex;
pub mod legacy;
pub mod lz;
#[cfg(feature = "render")]
pub mod render;
pub mod stream;
pub mod toc;
pub mod value;

pub use error::{Error, Result};
pub use events::{Event, StreamState, StreamStats, Val};
pub use file::{DataStream, Metadata, StreamMode, WlfFile};
pub use header::{epoch_to_ymd, parse_header, resolution_str, Header, MAGIC_PE, MAGIC_SE};
pub use toc::{ArchEntry, ChannelRec, ContextWalk, Decl, DeclKind, LegacyWalk, Provenance};
pub use value::{decode_value, Mode, State9, Value};
