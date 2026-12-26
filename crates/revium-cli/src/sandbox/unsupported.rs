//! Explicit fail-closed stub for unsupported or untested targets (e.g. macOS arm64).

use super::{ChildIo, SandboxProfile, WorkerExit};
use anyhow::{Result, bail};
use std::io;

pub(super) struct PlatformChild;

impl PlatformChild {
    pub(super) fn try_wait(&mut self) -> io::Result<Option<WorkerExit>> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sandbox unsupported on this host",
        ))
    }

    pub(super) fn kill_tree(&mut self) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sandbox unsupported on this host",
        ))
    }

    pub(super) fn wait(&mut self) -> io::Result<WorkerExit> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sandbox unsupported on this host",
        ))
    }
}

pub(super) fn is_supported() -> bool {
    false
}

pub(super) fn active_mechanisms() -> Vec<String> {
    vec!["unsupported".into()]
}

pub(super) fn spawn_enforced(
    _flag: &str,
    _profile: SandboxProfile,
) -> Result<(PlatformChild, ChildIo, u32)> {
    bail!(
        "OS worker sandbox is not yet implemented or tested on {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}

pub(super) fn apply_child(_profile: SandboxProfile) -> Result<()> {
    bail!(
        "OS worker sandbox is not yet implemented or tested on {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    )
}
