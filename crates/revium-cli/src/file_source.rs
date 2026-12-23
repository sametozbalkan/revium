//! Safe, positioned-read [`ByteSource`] over a regular local file (`unsafe_code = "forbid"`).

use anyhow::{Result, ensure};
use revium_core::{ByteSource, MAX_LARGE_FILE};
use std::{fs::File, io, path::Path, sync::Mutex, time::SystemTime};

#[derive(Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_meta(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            }
        }
    }
}

/// Safe positioned-read file handle with TOCTOU identity verification and lazy
/// streaming SHA-256 hashing.
pub struct BoundedFile {
    file: File,
    identity: FileIdentity,
    cached_sha256: Mutex<Option<String>>,
}

impl BoundedFile {
    pub fn open(path: &Path) -> Result<Self> {
        // Avoid blocking on a named pipe in the ordinary, non-racing case.
        ensure!(path.metadata()?.is_file(), "expected a regular file");
        let file = File::open(path)?;
        let meta = file.metadata()?;
        ensure!(meta.is_file(), "not a regular file");
        let len = meta.len();
        ensure!(len >= 1, "input file is empty");
        ensure!(
            len <= MAX_LARGE_FILE,
            "file exceeds max size (512 MiB bounded ceiling)"
        );
        Ok(Self {
            file,
            identity: FileIdentity::from_meta(&meta),
            cached_sha256: Mutex::new(None),
        })
    }

    pub fn verify_unchanged(&self) -> Result<()> {
        let after = self.file.metadata()?;
        ensure!(
            after.is_file() && FileIdentity::from_meta(&after) == self.identity,
            "file metadata changed during read"
        );
        Ok(())
    }

    pub fn stream_sha256(&self) -> io::Result<String> {
        {
            let guard = self
                .cached_sha256
                .lock()
                .map_err(|_| io::Error::other("sha256 cache mutex poisoned"))?;
            if let Some(hex) = guard.as_ref() {
                return Ok(hex.clone());
            }
        }
        struct RawView<'a>(&'a BoundedFile);
        impl ByteSource for RawView<'_> {
            fn len(&self) -> u64 {
                self.0.len()
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
                self.0.read_at(offset, buf)
            }
        }
        let hex = revium_project::stream_digest(&RawView(self))
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.verify_unchanged()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut guard = self
            .cached_sha256
            .lock()
            .map_err(|_| io::Error::other("sha256 cache mutex poisoned"))?;
        *guard = Some(hex.clone());
        Ok(hex)
    }
}

impl ByteSource for BoundedFile {
    fn len(&self) -> u64 {
        self.identity.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
        if offset >= self.identity.len || buf.is_empty() {
            return Ok(0);
        }
        let limit = ((self.identity.len - offset) as usize).min(buf.len());
        let dst = &mut buf[..limit];
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            let n = self.file.read_at(dst, offset)?;
            Ok(n)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let n = self.file.seek_read(dst, offset)?;
            Ok(n)
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = dst;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "positioned file reads unsupported on this platform",
            ))
        }
    }

    fn precomputed_sha256(&self) -> io::Result<Option<String>> {
        self.stream_sha256().map(Some)
    }
}
