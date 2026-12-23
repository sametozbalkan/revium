//! Crash-safe atomic file publication without clobbering existing paths.

use anyhow::Result;
use std::path::Path;

pub fn write_atomic_noclobber(destination: &Path, bytes: &[u8]) -> Result<()> {
    revium_project::write_atomic_noclobber(destination, bytes)
}
