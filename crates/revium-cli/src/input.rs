use std::fs::File;
use std::io::{self, ErrorKind, Read};
use std::path::Path;

const MAX_PREALLOC: usize = 64 * 1024;

pub fn read_bounded(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    // Avoid blocking on a named pipe in the ordinary, non-racing case.
    if !path.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "expected a regular file",
        ));
    }
    let mut file = File::open(path)?;
    let before = file.metadata()?;
    if !before.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let max_u64 = u64::try_from(max)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "max exceeds u64"))?;
    let initial_len = before.len();
    if initial_len > max_u64 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "file exceeds max size",
        ));
    }
    let data = read_bounded_reader(&mut file, max, initial_len)?;
    let after = file.metadata()?;
    let read_len = u64::try_from(data.len())
        .map_err(|_| io::Error::new(ErrorKind::InvalidData, "length overflow"))?;
    if !after.is_file()
        || after.len() != initial_len
        || read_len != after.len()
        || before.modified().ok() != after.modified().ok()
    {
        return Err(io::Error::other("file metadata changed during read"));
    }
    Ok(data)
}

fn read_bounded_reader<R: Read>(reader: R, max: usize, size_hint: u64) -> io::Result<Vec<u8>> {
    let limit_usize = max
        .checked_add(1)
        .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "max length overflow"))?;
    let limit = u64::try_from(limit_usize)
        .map_err(|_| io::Error::new(ErrorKind::InvalidInput, "max length overflow"))?;
    let cap = usize::try_from(size_hint)
        .unwrap_or(MAX_PREALLOC)
        .min(max)
        .min(MAX_PREALLOC);
    let mut buf = Vec::with_capacity(cap);
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "input exceeds max size",
        ));
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn reads_exact_and_smaller() {
        assert_eq!(read_bounded_reader(Cursor::new(b""), 0, 0).unwrap(), b"");
        assert_eq!(
            read_bounded_reader(Cursor::new(b"revium"), 6, 6).unwrap(),
            b"revium"
        );
    }

    #[test]
    fn rejects_oversized_and_overflow() {
        let over = read_bounded_reader(Cursor::new(b"revium!"), 6, 0).unwrap_err();
        assert_eq!(over.kind(), ErrorKind::InvalidData);
        let ovf = read_bounded_reader(Cursor::new(b"a"), usize::MAX, 1).unwrap_err();
        assert_eq!(ovf.kind(), ErrorKind::InvalidInput);
    }

    #[test]
    fn caps_untrusted_preallocation() {
        let buf = read_bounded_reader(Cursor::new(b"ok"), 64, u64::MAX).unwrap();
        assert_eq!(buf, b"ok");
        assert!(buf.capacity() <= 64);
    }
}
