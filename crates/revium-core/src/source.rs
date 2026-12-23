//! Safe, bounded-range byte sources (`unsafe_code = "forbid"`).

use std::io::{self, ErrorKind};

/// Maximum bytes read in a single bounded range request (64 MiB).
pub const MAX_BOUNDED_READ: usize = 64 * 1024 * 1024;

/// Maximum supported input file length for bounded-range analysis (512 MiB).
pub const MAX_LARGE_FILE: u64 = 512 * 1024 * 1024;

/// A read-only random-access byte source that serves bounded ranges without
/// requiring the entire input to reside in contiguous memory.
pub trait ByteSource: Send + Sync {
    /// Total logical length of the backing input in bytes.
    fn len(&self) -> u64;

    /// Returns true if the input has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads up to `buf.len()` bytes starting at `offset`, returning the byte
    /// count read (0 only on EOF or empty `buf`).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize>;

    /// Reads exactly `buf.len()` bytes starting at `offset`, failing with
    /// `UnexpectedEof` if the range extends past `self.len()`.
    fn read_exact_at(&self, mut offset: u64, mut buf: &mut [u8]) -> io::Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "range offset overflow"))?;
        if end > self.len() {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "bounded read exceeds source length",
            ));
        }
        while !buf.is_empty() {
            let n = self.read_at(offset, buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "unexpected EOF during bounded read",
                ));
            }
            offset = offset
                .checked_add(n as u64)
                .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "range offset overflow"))?;
            buf = &mut buf[n..];
        }
        Ok(())
    }

    /// Allocates and reads a bounded range `[offset .. offset + len]`, refusing
    /// requests larger than `cap` or extending past `self.len()`.
    fn read_range(&self, offset: u64, len: usize, cap: usize) -> io::Result<Vec<u8>> {
        if len > cap || len > MAX_BOUNDED_READ {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "bounded range exceeds read cap",
            ));
        }
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "range offset overflow"))?;
        if end > self.len() {
            return Err(io::Error::new(
                ErrorKind::UnexpectedEof,
                "bounded range exceeds source length",
            ));
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            self.read_exact_at(offset, &mut buf)?;
        }
        Ok(buf)
    }

    /// Optional zero-copy fast path when the full input already lives in RAM.
    fn as_slice(&self) -> Option<&[u8]> {
        None
    }

    /// Optional precomputed/streaming SHA-256 hex digest fast path (used by
    /// ranged worker pipes to avoid shipping 72+ MiB just to hash).
    fn precomputed_sha256(&self) -> io::Result<Option<String>> {
        Ok(None)
    }
}

/// Borrowed in-memory `ByteSource` for zero-overhead small inputs and tests.
pub struct SliceSource<'a>(pub &'a [u8]);

impl ByteSource for SliceSource<'_> {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        let Ok(start) = usize::try_from(offset) else {
            return Ok(0);
        };
        if start >= self.0.len() {
            return Ok(0);
        }
        let available = &self.0[start..];
        let count = available.len().min(buf.len());
        buf[..count].copy_from_slice(&available[..count]);
        Ok(count)
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(self.0)
    }
}

/// Owned in-memory `ByteSource`.
pub struct OwnedSource(pub Vec<u8>);

impl ByteSource for OwnedSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        SliceSource(&self.0).read_at(offset, buf)
    }

    fn as_slice(&self) -> Option<&[u8]> {
        Some(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slice_source_reads_and_rejects_out_of_bounds() {
        let src = SliceSource(b"revium-bounded");
        assert_eq!(src.len(), 14);
        assert_eq!(src.read_range(0, 6, 16).unwrap(), b"revium");
        assert_eq!(src.read_range(7, 7, 16).unwrap(), b"bounded");
        assert_eq!(
            src.read_range(10, 8, 16).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            src.read_range(0, 8, 4).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(
            src.read_range(u64::MAX, 1, 16).unwrap_err().kind(),
            ErrorKind::InvalidInput
        );
    }
}
