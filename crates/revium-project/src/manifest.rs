use anyhow::{Context, Result, ensure};
use revium_core::{ByteSource, FileOffset, MAX_LARGE_FILE, Mapping, Resolution, Va, resolve};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_ARTIFACT: usize = 64 * 1024 * 1024;
const RECIPE: &str = "revium/elf64-le-x86_64/load-map/1";
const PE_RECIPE: &str = "revium/pe32plus-x86_64/preferred-map/1";
fn recipe(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(b"MZ") {
        PE_RECIPE
    } else {
        RECIPE
    }
}
fn recipe_for_pe(is_pe: bool) -> &'static str {
    if is_pe { PE_RECIPE } else { RECIPE }
}
const MAX_MANIFEST: usize = 256 * 1024;

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Load {
    pub offset: u64,
    pub va: u64,
    pub stored: u64,
    pub mapped: u64,
    pub executable: bool,
}

impl Load {
    fn checked(&self, len: u64) -> Result<Mapping> {
        Mapping::new(
            FileOffset(self.offset),
            Va(self.va),
            self.stored,
            self.mapped,
            len,
        )
        .context("invalid segment in snapshot manifest")
    }
}

/// An immutable, deterministic map. Only the loader is materialized in R1.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    recipe: String,
    pub artifact: String,
    size: u64,
    pub entry: Option<u64>,
    pub loads: Vec<Load>,
}

impl Manifest {
    pub fn new(bytes: &[u8], entry: Option<u64>, loads: Vec<Load>) -> Self {
        Self {
            recipe: recipe(bytes).into(),
            artifact: format!("{:x}", Sha256::digest(bytes)),
            size: bytes.len() as u64,
            entry,
            loads,
        }
    }

    pub fn from_parts(
        is_pe: bool,
        artifact: String,
        size: u64,
        entry: Option<u64>,
        loads: Vec<Load>,
    ) -> Self {
        Self {
            recipe: recipe_for_pe(is_pe).into(),
            artifact,
            size,
            entry,
            loads,
        }
    }

    pub fn recipe_str(&self) -> &str {
        &self.recipe
    }

    pub fn is_pe(&self) -> bool {
        self.recipe == PE_RECIPE
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn decode_meta(data: &[u8]) -> Result<Self> {
        ensure!(data.len() <= MAX_MANIFEST, "manifest limit exceeded");
        let m: Self = serde_json::from_slice(data)?;
        m.validate_structure()?;
        Ok(m)
    }

    pub fn decode(data: &[u8], bytes: &[u8]) -> Result<Self> {
        ensure!(data.len() <= MAX_MANIFEST, "manifest limit exceeded");
        let m: Self = serde_json::from_slice(data)?;
        m.validate(bytes)?;
        Ok(m)
    }

    pub fn decode_source(data: &[u8], source: &dyn ByteSource) -> Result<Self> {
        ensure!(data.len() <= MAX_MANIFEST, "manifest limit exceeded");
        let m: Self = serde_json::from_slice(data)?;
        m.validate_source(source)?;
        Ok(m)
    }

    pub(crate) fn validate_structure(&self) -> Result<()> {
        ensure!(
            self.recipe == RECIPE || self.recipe == PE_RECIPE,
            "unsupported analysis recipe"
        );
        ensure!(
            self.artifact.len() == 64 && self.artifact.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid artifact digest"
        );
        ensure!(
            (1..=MAX_LARGE_FILE).contains(&self.size),
            "artifact length out of bounds"
        );
        ensure!(
            (1..=1024).contains(&self.loads.len()),
            "invalid number of mappings"
        );
        for s in &self.loads {
            s.checked(self.size)?;
        }
        Ok(())
    }

    pub(crate) fn validate_source(&self, source: &dyn ByteSource) -> Result<()> {
        self.validate_structure()?;
        let len = source.len();
        ensure!(
            (1..=MAX_LARGE_FILE).contains(&len) && self.size == len,
            "artifact length mismatch"
        );
        let head = source.read_range(0, (len as usize).min(2), 2)?;
        ensure!(self.recipe == recipe(&head), "unsupported analysis recipe");
        let digest = match source.precomputed_sha256()? {
            Some(d) => d,
            None => crate::chunks::stream_digest(source)?,
        };
        ensure!(self.artifact == digest, "artifact digest mismatch");
        Ok(())
    }

    pub(crate) fn validate(&self, bytes: &[u8]) -> Result<()> {
        ensure!(self.recipe == recipe(bytes), "unsupported analysis recipe");
        ensure!(
            (1..=MAX_ARTIFACT).contains(&bytes.len()) && self.size == bytes.len() as u64,
            "artifact length mismatch"
        );
        ensure!(
            self.artifact == format!("{:x}", Sha256::digest(bytes)),
            "artifact digest mismatch"
        );
        ensure!(
            (1..=1024).contains(&self.loads.len()),
            "invalid number of mappings"
        );
        for s in &self.loads {
            s.checked(self.size)?;
        }
        Ok(())
    }

    pub fn id(&self) -> Result<String> {
        // Schema order, integer serialization and the domain tag are part of v1.
        let mut h = Sha256::new();
        h.update(b"revium.snapshot.v1\0");
        h.update(serde_json::to_vec(self)?);
        Ok(format!("{:x}", h.finalize()))
    }

    pub(crate) fn file_offset(&self, va: u64) -> Option<u64> {
        match resolve(
            self.loads
                .iter()
                .filter_map(|s| s.checked(self.size).ok()?.backing(Va(va))),
        ) {
            Resolution::Unique(revium_core::Backing::File(f)) => Some(f.0),
            _ => None,
        }
    }
    pub(crate) fn accepts(&self, va: Va) -> bool {
        matches!(
            resolve(
                self.loads
                    .iter()
                    .filter_map(|s| s.checked(self.size).ok()?.backing(va))
            ),
            Resolution::Unique(_)
        )
    }
}
