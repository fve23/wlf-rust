//! The `WlfFile` façade.
//!
//! Open a file, validate the magic, parse the header, expose metadata;
//! [`WlfFile::signals`] — TOC channel discovery + CONTEXT token walk
//! (framed-buffer chain in [`crate::channel`]/[`crate::legacy`], LZ77 in
//! [`crate::lz`], token grammar in [`crate::toc`]);
//! [`WlfFile::data_stream`]/[`WlfFile::events`] — the DATA event streams.

use std::path::Path;

use crate::error::{Error, Result};
use crate::header::{Header, MAGIC_PE, MAGIC_SE};
use crate::toc::Decl;

/// An opened wlf file.
///
/// Opens by reading the whole container into memory; a `memmap2`-based
/// zero-copy open is planned (real-world streams reach hundreds of MB).
#[derive(Debug)]
pub struct WlfFile {
    data: Vec<u8>,
    header: Header,
}

/// Human-readable summary of the header fields (official `info`-style).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    /// e.g. `"17.20"`.
    pub format_version: String,
    /// Writer version (format version > 10 only).
    pub writer_version: Option<u16>,
    /// Magic family: `"SE/Questa"` / `"PE/Student"`.
    pub magic_name: &'static str,
    /// MTI product version, e.g. `"2024.3"`.
    pub mti_version: Option<String>,
    pub platform: Option<&'static str>,
    pub compressed: bool,
    /// Time resolution display, e.g. `"1ns"`.
    pub resolution: &'static str,
    /// Simulation starts at 0+0 (the header records only the end time).
    pub start_time: (u64, u32),
    pub end_time: (u64, u32),
    pub num_signals: u32,
    pub num_types: u32,
    pub num_drivers: Option<u32>,
    pub num_file_decls: Option<u32>,
    pub creation_time: Option<u32>,
    /// [`creation_time`](Self::creation_time) converted to UTC, formatted
    /// `"YYYY-MM-DD HH:MM:SS UTC"`.
    pub creation_time_utc: Option<String>,
    /// Byte offset just past the header, inside parcel 0.
    pub header_end: Option<usize>,
}

impl WlfFile {
    /// Open a wlf file: read the container, check the magic, parse the
    /// header. Crash-truncated files open fine as long as parcel 0 is intact
    /// (the header is serialized at simulator exit, so a *clean* truncation
    /// keeps it; later milestones report stream-level truncation as notes).
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let data = std::fs::read(path)?;
        Self::from_bytes(data)
    }

    /// Same as [`WlfFile::open`] on in-memory bytes.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        let header = crate::header::parse_header(&data)?;
        if !matches!(header.magic, MAGIC_SE | MAGIC_PE) {
            return Err(Error::Magic {
                magic: header.magic,
            });
        }
        Ok(WlfFile { data, header })
    }

    /// The parsed header, field-for-field.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Summary metadata (official `info`-style).
    pub fn metadata(&self) -> Metadata {
        let h = &self.header;
        Metadata {
            format_version: h.format_version(),
            writer_version: h.writer_version,
            magic_name: h.magic_name(),
            mti_version: h.mti_version.clone(),
            platform: h.platform(),
            compressed: h.compressed(),
            resolution: crate::header::resolution_str(h.resolution_raw),
            start_time: (0, 0),
            end_time: (h.end_time, h.end_delta),
            num_signals: h.num_signals,
            num_types: h.num_types,
            num_drivers: h.num_drivers,
            num_file_decls: h.num_file_decls,
            creation_time: h.creation_time,
            creation_time_utc: h.creation_time.map(|ct| {
                let (y, mo, d, hh, mm, ss) = crate::header::epoch_to_ymd(ct as i64);
                format!("{y}-{mo:02}-{d:02} {hh:02}:{mm:02}:{ss:02} UTC")
            }),
            header_end: h.header_end,
        }
    }

    /// Raw container bytes (stream walks consume these through the
    /// channel/framing layer).
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// The list of signals declared in the file.
    ///
    /// Walks the TOC channel (parcel `0x2000`) to discover the CHANNEL
    /// records, then walks the CONTEXT (kind 7) channel payload and
    /// returns the signal declarations with hierarchical paths
    /// (official-items style), in stream order.
    ///
    /// * Compressed originals work: the framed CONTEXT payload is LZ77
    ///   decoded, and the close-time MSG(0x3d) record prefix that the
    ///   writer flushes into the symbol stream is parsed through
    ///   (the MSG-wrapped root region seeds the path stack).
    /// * Crash-truncated files are best-effort: declarations parsed
    ///   before a mid-token EOF cut are returned, with a note.
    /// * Legacy files (format version < 110) are walked with the
    ///   record-chain framing + legacy token grammar (see
    ///   [`WlfFile::context`]); item paths verified in stream order on
    ///   legacy files.
    pub fn signals(&self) -> Result<Vec<Decl>> {
        Ok(self.context()?.decls)
    }

    /// Full CONTEXT walk: channel directory, declarations, enums, type
    /// records, file records, plus walk stats/notes.
    ///
    /// Legacy files (`version < 0x6e`) take the record-chain framing
    /// ([`crate::legacy::read_stream_legacy`] from `header_end`) and the
    /// legacy token grammar ([`crate::toc::collect_legacy`]): the channel
    /// directory comes from the CHANNEL(0x1b) records inside the stream,
    /// and VHDL instance records drive the path stack (`instances`).
    pub fn context(&self) -> Result<crate::toc::ContextWalk> {
        use crate::channel::read_channel;
        use crate::toc;

        let g = self.header.version as u32;
        let cap = self
            .header
            .channel_buffer
            .filter(|&c| c >= 0x2000)
            .unwrap_or(262024) as usize;

        if g < 0x6e {
            // Legacy framing + legacy CONTEXT grammar.
            let (raw, notes, _end) = crate::legacy::read_stream_legacy(
                &self.data,
                self.header.header_end.unwrap_or(0),
                cap,
                g,
            );
            let mut w = toc::collect_legacy(&raw, g);
            for n in notes {
                w.notes.extend(n.notes);
            }
            Ok(crate::toc::ContextWalk {
                channels: Vec::new(),
                decls: std::mem::take(&mut w.decls),
                enums: Vec::new(),
                vhdl_enums: std::mem::take(&mut w.vhdl_enums),
                types: std::mem::take(&mut w.types),
                files: Vec::new(),
                instances: std::mem::take(&mut w.instances),
                tokens: w.tokens,
                stop: w.stop,
                raw_len: w.raw_len,
                notes: std::mem::take(&mut w.notes),
            })
        } else {
            // TOC channel (kind 0) lives in parcel 0x2000; its CHANNEL records
            // give every other channel's start parcel and channel number.
            let (toc_raw, toc_notes, toc_stop) = read_channel(&self.data, 0x2000, cap, 0);
            let toc = toc::collect(&toc_raw, g);
            let ctx = toc
                .channels
                .iter()
                .find(|c| c.kind == 7)
                .ok_or_else(|| Error::NotImplemented("no CONTEXT channel in TOC".into()))?;

            let (raw, notes, _end) = read_channel(&self.data, ctx.parcel as usize, cap, ctx.num);
            let mut w = toc::collect(&raw, g);
            for n in &notes {
                for s in &n.notes {
                    w.notes.push(s.clone());
                }
            }
            w.notes.extend(toc_notes.iter().flat_map(|n| n.notes.clone()));
            w.notes.push(format!(
                "toc: parcel 0x2000 raw {} stop {toc_stop:#x} channels {}",
                toc_raw.len(),
                toc.channels.len()
            ));
            Ok(w)
        }
    }

    /// Result of the DATA-channel token-stream walk: the concatenated
    /// event payload, the per-buffer framing notes, and the segment table
    /// (payload offset/length per decoded buffer) that drives
    /// [`crate::events::walk_segments`].
    ///
    /// * Compressed originals (`compression_version > 0`, version > 109):
    ///   all channels interleave in the parcel pool, the walk starts at
    ///   parcel `0xa000` and keeps the master==0 framed buffers (see
    ///   [`crate::stream::read_stream_compressed`]).
    /// * Plain files: the TOC CHANNEL record with kind==1 gives the DATA
    ///   start parcel; the chain is contiguous
    ///   ([`crate::stream::read_stream`]).
    /// * Legacy files (format version < 0x6e): the TOC record at
    ///   `header_end` carries the channel directory; the DATA (kind 1)
    ///   chain is walked record-by-record
    ///   ([`crate::legacy::read_stream_legacy_file`]).
    /// * Crash-truncated files decode best-effort with notes.
    pub fn data_stream(&self) -> Result<DataStream> {
        use crate::channel::read_channel;
        use crate::stream::{read_stream, read_stream_compressed};

        if self.header.version < 0x6e {
            let (payload, notes, _end) =
                crate::legacy::read_stream_legacy_file(&self.data, &self.header)?;
            let segments = notes
                .iter()
                .filter_map(|n| Some((n.raw_off?, n.raw_len)))
                .collect();
            return Ok(DataStream {
                payload,
                notes,
                segments,
                start: self.header.header_end.unwrap_or(0),
                mode: StreamMode::Legacy,
            });
        }
        let cap = self
            .header
            .channel_buffer
            .filter(|&c| c >= 0x2000)
            .unwrap_or(262024) as usize;
        let compressed = self
            .header
            .compression_version
            .is_some_and(|c| c != 0)
            && self.header.version > 109;
        let start = if compressed {
            0xa000
        } else {
            // plain: DATA parcel from the TOC CHANNEL record (kind 1)
            let (toc_raw, _n, _s) = read_channel(&self.data, 0x2000, cap, 0);
            let toc = crate::toc::collect(&toc_raw, self.header.version as u32);
            toc.channels
                .iter()
                .find(|c| c.kind == 1)
                .ok_or_else(|| Error::NotImplemented("no DATA channel in TOC".into()))?
                .parcel as usize
        };
        let (payload, notes, _end) = if compressed {
            read_stream_compressed(&self.data, start, cap)
        } else {
            read_stream(&self.data, start, cap)
        };
        let segments = notes
            .iter()
            .filter_map(|n| Some((n.raw_off?, n.raw_len)))
            .collect();
        Ok(DataStream {
            payload,
            notes,
            segments,
            start,
            mode: if compressed { StreamMode::Compressed } else { StreamMode::Plain },
        })
    }

    /// The full DATA event stream as a vector of decoded tokens.
    ///
    /// For multi-hundred-MB streams prefer
    /// [`WlfFile::event_stats`] (segment-wise parse & drop); this API is
    /// for small files and tests.  Segments are parsed with carried
    /// [`crate::events::StreamState`], restarting after MSG records,
    /// stopping at EXIT / desync / EOF cut.
    pub fn events(&self) -> Result<Vec<crate::events::Event>> {
        let ds = self.data_stream()?;
        let num_arch = self.header.num_signals as u64 + 1;
        let mut out: Vec<crate::events::Event> = Vec::new();
        crate::events::walk_segments(&ds.payload, &ds.segments, num_arch, false, &mut |ev| {
            out.extend_from_slice(ev);
        });
        Ok(out)
    }

    /// Parse the DATA stream segment-by-segment and return aggregate
    /// counts, the final [`crate::events::StreamState`] (time/delta/chain
    /// at stream end), and driver notes (desync/EOF-cut reports).
    /// Scales to 100 MB+ streams without materializing event vectors.
    pub fn event_stats(&self) -> Result<(crate::events::StreamStats, crate::events::StreamState, Vec<String>)> {
        let ds = self.data_stream()?;
        let num_arch = self.header.num_signals as u64 + 1;
        let (stats, state, notes) =
            crate::events::walk_segments(&ds.payload, &ds.segments, num_arch, false, &mut |_| {});
        Ok((stats, state, notes))
    }

    /// Close the file, releasing the container.
    pub fn close(self) {
        drop(self);
    }
}

/// The DATA-channel token stream (see [`WlfFile::data_stream`]).
#[derive(Debug)]
pub struct DataStream {
    /// Concatenated event token payload (all DATA buffers, decompressed).
    pub payload: Vec<u8>,
    /// Per-buffer framing notes (chain-walk audit trail).
    pub notes: Vec<crate::channel::BufNote>,
    /// Segment table: `(payload offset, length)` per decoded buffer.
    pub segments: Vec<(usize, usize)>,
    /// Parcel (or legacy TOC-record offset) where the chain walk started.
    pub start: usize,
    /// Framing family of the file's DATA chain.
    pub mode: StreamMode,
}

/// Framing family of a file's DATA chain ([`WlfFile::data_stream`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamMode {
    /// Plain writer: contiguous parcel chain, framed buffers (version > 109).
    Plain,
    /// Compressed original: parcel pool interleaves all channels, LZ77
    /// payloads (version > 109, `compression_version > 0`).
    Compressed,
    /// Legacy writer (format version < 0x6e): record chain with len1/len2
    /// headers.
    Legacy,
}

impl std::fmt::Display for StreamMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            StreamMode::Plain => "plain",
            StreamMode::Compressed => "compressed",
            StreamMode::Legacy => "legacy",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Minimal complete v172 header (official field order).
    fn minimal_header(magic: [u8; 2]) -> Vec<u8> {
        let mut d = Vec::new();
        d.extend(magic);
        d.extend([0u8, 172, 0, 100]); // version, writer
        d.extend(0u32.to_be_bytes()); // resolution
        d.extend(0u64.to_be_bytes()); // end_time
        d.extend(2u32.to_be_bytes()); // end_delta
        d.extend(1u32.to_be_bytes()); // num_types
        d.extend(0u32.to_be_bytes()); // num_drivers
        d.extend(1u32.to_be_bytes()); // num_signals
        d.extend(0u32.to_be_bytes()); // num_file_decls
        d.extend(0u64.to_be_bytes()); // file_id
        d.extend(0u32.to_be_bytes()); // process_id
        for x in ["u", "h"] {
            d.push(x.len() as u8);
            d.extend(x.as_bytes());
        }
        d.extend(0u64.to_be_bytes()); // time_limit
        d.extend(0u32.to_be_bytes()); // size_limit
        d.extend(0u32.to_be_bytes()); // creation_time
        d.push(3);
        d.extend("mti".as_bytes()); // mti_version
        d.push(6); // platform
        d.extend(262024u32.to_be_bytes()); // channel buffer
        d.push(0); // compression version
        d.push(0); // no compress params
        d.push(3);
        d.extend("api".as_bytes()); // api_user
        d
    }

    #[test]
    fn magic_gate() {
        let d = minimal_header([0x99, 0x99]);
        match WlfFile::from_bytes(d).err() {
            Some(Error::Magic { magic: 0x9999 }) => {}
            other => panic!("expected Magic error, got {other:?}"),
        }
    }

    #[test]
    fn metadata_summary() {
        let f = WlfFile::from_bytes(minimal_header([0x10, 0x76])).unwrap();
        let m = f.metadata();
        assert_eq!(m.format_version, "17.20");
        assert_eq!(m.magic_name, "SE/Questa");
        assert_eq!(m.end_time, (0, 2));
        assert_eq!(m.num_signals, 1);
        assert!(!m.compressed);
        assert_eq!(
            m.creation_time_utc.as_deref(),
            Some("1970-01-01 00:00:00 UTC")
        );
    }

    #[test]
    fn signals_tiny_file_not_implemented() {
        // The header-only container has no parcel 0x2000: the TOC walk
        // finds no CHANNEL records, which is reported, not a crash.
        let f = WlfFile::from_bytes(minimal_header([0x10, 0x76])).unwrap();
        match f.signals().err() {
            Some(Error::NotImplemented(m)) => assert!(m.contains("CONTEXT")),
            other => panic!("expected NotImplemented, got {other:?}"),
        }
    }

    #[test]
    fn signals_legacy_empty_stream() {
        // Legacy files walk the record chain from `header_end`;
        // this header-only container frames an empty stream -> no decls,
        // no crash.
        let mut d = minimal_header([0x10, 0x76]);
        d[2] = 0;
        d[3] = 64; // version 64 -> legacy (G < 0x6e)
        let f = WlfFile::from_bytes(d).unwrap();
        let decls = f.signals().unwrap_or_else(|e| panic!("expected Ok, got {e:?}"));
        assert!(decls.is_empty());
    }
}
