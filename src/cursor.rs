//! Minimal big-endian cursor over a byte slice.
//!
//! The whole wlf format is big-endian; strings are 1-byte-length-prefixed
//! latin-1.

use crate::error::{Error, Result};

pub(crate) struct Cursor<'a> {
    d: &'a [u8],
    o: usize,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(d: &'a [u8]) -> Self {
        Cursor { d, o: 0 }
    }

    /// Current offset (end of header once the header parse is done).
    pub(crate) fn off(&self) -> usize {
        self.o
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

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }

    /// 1-byte length + bytes, decoded latin-1 (same as the official reader).
    pub(crate) fn string(&mut self) -> Result<String> {
        let n = self.u8()? as usize;
        let b = self.take(n)?;
        Ok(b.iter().map(|&c| c as char).collect())
    }
}
