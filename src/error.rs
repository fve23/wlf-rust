//! Crate error type.

use std::fmt;

/// All failures produced by this crate.
#[derive(Debug)]
pub enum Error {
    /// I/O failure while opening/reading a file.
    Io(std::io::Error),
    /// The file ended in the middle of a field: `at` is the byte offset where
    /// the read started, `need` the number of bytes the field required.
    Truncated { at: usize, need: usize },
    /// The 2-byte magic is not one of the known wlf magics
    /// (`0x1076` SE/Questa, `0x1364` PE/Student).
    Magic { magic: u16 },
    /// API reserved for a later milestone.
    NotImplemented(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io error: {e}"),
            Error::Truncated { at, need } => {
                write!(f, "file truncated at 0x{at:x}, needed {need} byte(s)")
            }
            Error::Magic { magic } => write!(
                f,
                "unknown wlf magic 0x{magic:04x} (expected 0x1076 or 0x1364)"
            ),
            Error::NotImplemented(what) => write!(f, "not implemented: {what}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

/// Convenience alias used throughout the crate.
pub type Result<T> = std::result::Result<T, Error>;
