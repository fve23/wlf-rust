//! WLF file header — the metadata portion living in parcel 0.
//!
//! Field order reverse-engineered from the official reader and validated
//! field-for-field on real-world files.
//! Layout (all big-endian, strings = 1-byte length + bytes):
//!
//! ```text
//! off  size  field
//! 0x00  2    magic (0x1076 = SE/Questa, 0x1364 = PE/Student)
//! 0x02  2    wlf format version (172 displayed as "17.20")
//! 0x04  2    writer version                (if version > 10)
//! 0x06  4    resolution (time-resolution enum, 6 = 1 ns)
//! 0x0a  8    end time
//! 0x12  4    end delta
//! 0x16  4    number of types
//! 0x1a  4    number of drivers           (if version > 99)
//! 0x1e  4    number of signals
//! 0x22  4    number of file declarations (if version > 49)
//! 0x26  8    file id                     (if version > 110)
//! 0x2e  4    process id                  (if version > 29)
//! ...   s    user login string
//! ...   s    hostname string
//! ...   8    time limit (-wavtlim, 0 = none)
//! ...   4    size limit (-wavslim, 0 = none)
//! ...   4    creation time (unix timestamp)
//! ...   s    MTI version string ("2024.3")
//! ...   1    platform code (6 = linux)
//! ...   4    channel buffer size
//! ...   1    compression version (0 = none, 1 = wlf proprietary LZ77)
//! ...   1    compression parameter count (+ params)
//! ...   s    API user string
//! ```

use crate::cursor::Cursor;
use crate::error::Result;

/// Magic values seen in the wild: `0x1076` = SE/Questa, `0x1364` = PE/Student.
pub const MAGIC_SE: u16 = 0x1076;
pub const MAGIC_PE: u16 = 0x1364;

/// Parsed header — one field per entry of the official reader's file-info
/// record.
///
/// Version-gated fields are `Option`: `None` when the format version does
/// not carry them (gates: writer `v > 10`, drivers `v > 99`, file decls
/// `v > 49`, file id `v > 110`, string block `v > 29`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    pub magic: u16,
    /// Raw format version, e.g. `172` = "17.20" (see [`Header::format_version`]).
    pub version: u16,
    pub writer_version: Option<u16>,
    /// Time-resolution enum value (`6` = 1 ns), see [`resolution_str`].
    pub resolution_raw: u32,
    pub end_time: u64,
    pub end_delta: u32,
    pub num_types: u32,
    pub num_drivers: Option<u32>,
    pub num_signals: u32,
    pub num_file_decls: Option<u32>,
    pub file_id: Option<u64>,
    pub process_id: Option<u32>,
    pub user_login: Option<String>,
    pub hostname: Option<String>,
    /// `-wavtlim` time limit, 0 = none.
    pub time_limit: Option<u64>,
    /// `-wavslim` size limit, 0 = none.
    pub size_limit: Option<u32>,
    pub creation_time: Option<u32>,
    pub mti_version: Option<String>,
    pub platform_code: Option<u8>,
    pub channel_buffer: Option<u32>,
    /// 0 = uncompressed, 1 = proprietary wlf LZ77 codec.
    pub compression_version: Option<u8>,
    /// `[max buffer 262024, window record 8192, codec param 3]` typical on real files.
    pub compress_params: Option<Vec<u32>>,
    pub api_user: Option<String>,
    /// Byte offset just past the header (files with `v > 29`).
    pub header_end: Option<usize>,
}

impl Header {
    /// `172 -> "17.20"`, `121 -> "12.10"`, `64 -> "6.40"` (official display form).
    pub fn format_version(&self) -> String {
        format!("{}.{:02}", self.version / 10, (self.version % 10) * 10)
    }

    /// Human name of the magic: `"SE/Questa"` / `"PE/Student"` / `"unknown"`.
    pub fn magic_name(&self) -> &'static str {
        match self.magic {
            MAGIC_SE => "SE/Questa",
            MAGIC_PE => "PE/Student",
            _ => "unknown",
        }
    }

    pub fn platform(&self) -> Option<&'static str> {
        self.platform_code.map(|c| match c {
            1 => "hp700",
            3 => "solaris",
            4 => "rs6000",
            5 => "win32",
            6 => "linux",
            _ => "?",
        })
    }

    pub fn compressed(&self) -> bool {
        self.compression_version.unwrap_or(0) > 0
    }
}

/// Time-resolution enum value -> display, `6 -> "1ns"`.
pub fn resolution_str(raw: u32) -> &'static str {
    const NAMES: [&str; 16] = [
        "1fs", "10fs", "100fs", "1ps", "10ps", "100ps", "1ns", "10ns", "100ns", "1us", "10us",
        "100us", "1ms", "10ms", "100ms", "1s",
    ];
    NAMES.get(raw as usize).copied().unwrap_or("?")
}

/// Unix seconds -> UTC civil date/time, `(year, month, day, hour, minute, second)`.
///
/// Uses the days-from-civil algorithm (no date/time dependency). Negative
/// timestamps are handled with Euclidean division, so they convert to the
/// date before 1970 as expected.
pub fn epoch_to_ymd(secs: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mth = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mth <= 2 { y + 1 } else { y };
    (
        y,
        mth as u32, // in 1..=12 / 1..=31 by construction
        d as u32,
        (rem / 3600) as u32,
        (rem / 60 % 60) as u32,
        (rem % 60) as u32,
    )
}

/// Parse the header from the beginning of `data`.
///
/// Parse the full header, validated field-for-field against real-world
/// files. Magic is NOT validated here (files in the wild carry two magics,
/// and neither is paired with a version); use [`Header::magic_name`] to inspect.
/// Crash-truncated files keep a complete header in parcel 0, so this parse
/// succeeds on them as long as parcel 0 is intact.
pub fn parse_header(data: &[u8]) -> Result<Header> {
    let mut r = Cursor::new(data);
    let mut h = Header {
        magic: r.u16()?,
        version: r.u16()?,
        ..Default::default()
    };
    let v = h.version;
    if v > 10 {
        h.writer_version = Some(r.u16()?);
    }
    h.resolution_raw = r.u32()?;
    h.end_time = r.u64()?;
    h.end_delta = r.u32()?;
    h.num_types = r.u32()?;
    if v > 99 {
        h.num_drivers = Some(r.u32()?);
    }
    h.num_signals = r.u32()?;
    if v > 49 {
        h.num_file_decls = Some(r.u32()?);
    }
    if v > 110 {
        h.file_id = Some(r.u64()?);
    }
    if v > 29 {
        h.process_id = Some(r.u32()?);
        h.user_login = Some(r.string()?);
        h.hostname = Some(r.string()?);
        h.time_limit = Some(r.u64()?);
        h.size_limit = Some(r.u32()?);
        h.creation_time = Some(r.u32()?);
        h.mti_version = Some(r.string()?);
        h.platform_code = Some(r.u8()?);
        h.channel_buffer = Some(r.u32()?);
        h.compression_version = Some(r.u8()?);
        let n = r.u8()?;
        let mut params = Vec::with_capacity(n as usize);
        for _ in 0..n {
            params.push(r.u32()?);
        }
        h.compress_params = Some(params);
        h.api_user = Some(r.string()?);
        h.header_end = Some(r.off());
    }
    Ok(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 1-byte length + latin-1 bytes.
    fn s(x: &str) -> Vec<u8> {
        let mut v = vec![x.len() as u8];
        v.extend(x.as_bytes());
        v
    }

    fn be(x: u32) -> Vec<u8> {
        x.to_be_bytes().to_vec()
    }

    fn be64(x: u64) -> Vec<u8> {
        x.to_be_bytes().to_vec()
    }

    #[test]
    fn full_modern_header() {
        let mut d = vec![];
        d.extend([0x10u8, 0x76]); // magic
        d.extend([0, 172]); // version
        d.extend([0, 100]); // writer
        d.extend(be(6)); // resolution 1ns
        d.extend(be64(115)); // end_time
        d.extend(be(2)); // end_delta
        d.extend(be(1)); // num_types
        d.extend(be(0)); // num_drivers (v>99)
        d.extend(be(10)); // num_signals
        d.extend(be(3)); // num_file_decls (v>49)
        d.extend(be64(0x1234)); // file_id (v>110)
        d.extend(be(42)); // process_id (v>29 block)
        d.extend(s("author"));
        d.extend(s("questa"));
        d.extend(be64(0)); // time_limit
        d.extend(be(0)); // size_limit
        d.extend(be(0x6000_0000)); // creation_time
        d.extend(s("2024.3"));
        d.push(6); // platform linux
        d.extend(be(262024)); // channel buffer
        d.push(1); // compression version
        d.push(3); // 3 params
        d.extend(be(262024));
        d.extend(be(8192));
        d.extend(be(3));
        d.extend(s("api_user"));
        let h = parse_header(&d).unwrap();
        assert_eq!(h.magic, MAGIC_SE);
        assert_eq!(h.format_version(), "17.20");
        assert_eq!(h.writer_version, Some(100));
        assert_eq!(resolution_str(h.resolution_raw), "1ns");
        assert_eq!(h.end_time, 115);
        assert_eq!(h.num_drivers, Some(0));
        assert_eq!(h.num_file_decls, Some(3));
        assert_eq!(h.file_id, Some(0x1234));
        assert_eq!(h.mti_version.as_deref(), Some("2024.3"));
        assert_eq!(h.platform(), Some("linux"));
        assert!(h.compressed());
        assert_eq!(h.compress_params.as_deref(), Some(&[262024, 8192, 3][..]));
        let end = h.header_end.unwrap();
        assert_eq!(end, d.len());
    }

    #[test]
    fn legacy_gates() {
        // v=64: no writer gate? (64>10 yes), NO num_drivers (64<=99),
        // num_file_decls (64>49), NO file_id (64<=110), string block (64>29).
        let mut d = vec![0x13u8, 0x64, 0, 64, 0, 100];
        d.extend(be(0)); // resolution reads 0 on pre-0x6e writers
        d.extend(be64(9));
        d.extend(be(0));
        d.extend(be(1));
        d.extend(be(20)); // no drivers field here
        d.extend(be(7));
        d.extend(be(42)); // process_id
        d.extend(s("u"));
        d.extend(s("h"));
        d.extend(be64(0));
        d.extend(be(0));
        d.extend(be(1));
        d.extend(s("5.0d"));
        d.push(6);
        d.extend(be(16384));
        d.push(0); // uncompressed
        d.push(0); // no params
        d.extend(s("api"));
        let h = parse_header(&d).unwrap();
        assert_eq!(h.magic, MAGIC_PE);
        assert_eq!(h.magic_name(), "PE/Student");
        assert_eq!(h.writer_version, Some(100));
        assert_eq!(h.num_drivers, None);
        assert_eq!(h.num_file_decls, Some(7));
        assert_eq!(h.file_id, None);
        assert_eq!(h.compress_params.as_deref(), Some(&[][..]));
        assert!(!h.compressed());
        assert_eq!(h.header_end, Some(d.len()));
    }

    #[test]
    fn epoch_conversion() {
        assert_eq!(epoch_to_ymd(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(epoch_to_ymd(1793389287), (2026, 10, 30, 19, 41, 27));
        assert_eq!(epoch_to_ymd(1282915956), (2010, 8, 27, 13, 32, 36));
        assert_eq!(epoch_to_ymd(-86_400), (1969, 12, 31, 0, 0, 0));
    }

    #[test]
    fn truncated_header_reports_offset() {
        let h = super::super::error::Error::Truncated { at: 4, need: 4 };
        assert!(format!("{h}").contains("0x4"));
    }
}
