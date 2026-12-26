use super::*;
use std::{io::Read, time::Duration};
use wasmtime::{
    Config, Engine, Store, StoreLimitsBuilder,
    component::{Component, Linker},
};

const FLAG: &str = "--revium-component-v1";
const MAX_COMPONENT: usize = 256 * 1024;
const MAX_ROWS: usize = 4096;

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../sdk/provider.wit",
        world: "provider",
    });
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    id: String,
    version: String,
    world: String,
    license: String,
    capability: String,
    sha256: String,
    deterministic: bool,
    max_rows: usize,
}

pub struct Provider {
    spec: Manifest,
    code: Vec<u8>,
}
impl Provider {
    pub fn load(path: &Path) -> Result<Self> {
        let spec: Manifest = serde_json::from_slice(&input::read_bounded(path, 4096)?)?;
        ensure!(
            spec.world == "revium:analysis/provider@0.1.0"
                && spec.version == "0.1.0"
                && matches!(spec.capability.as_str(), "origins" | "fields")
                && spec.deterministic
                && (1..=MAX_ROWS).contains(&spec.max_rows)
                && !spec.license.is_empty()
                && (1..=48).contains(&spec.id.len())
                && spec
                    .id
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-".contains(&b)),
            "unsupported package"
        );
        // A manifest cannot redirect the loader to an arbitrary path.
        ensure!(
            path.extension().is_some_and(|s| s == "json"),
            "expected a .json manifest"
        );
        let code =
            input::read_bounded(&path.with_extension("wasm"), MAX_COMPONENT).or_else(|e| {
                if e.kind() == io::ErrorKind::NotFound {
                    input::read_bounded(&path.with_extension("wat"), MAX_COMPONENT)
                } else {
                    Err(e)
                }
            })?;
        ensure!(digest(&code) == spec.sha256, "provider digest mismatch");
        Ok(Self { spec, code })
    }
    fn accepts(&self, c: u32) -> bool {
        matches!(
            (self.spec.capability.as_str(), c),
            ("origins", 1 | 2) | ("fields", 3 | 4)
        )
    }
    pub fn evaluate(&self, classes: &[u32], stats: bool) -> Result<Vec<u32>> {
        ensure!(
            classes.len() <= self.spec.max_rows && classes.iter().all(|&c| self.accepts(c)),
            "batch outside capability"
        );
        let reply = worker::invoke(
            FLAG,
            &serde_json::to_vec(classes)?,
            &self.code,
            stats,
            Duration::from_secs(5),
            16384,
        )?;
        let tags: Vec<u32> = serde_json::from_slice(&reply)?;
        ensure!(
            tags.len() == classes.len()
                && tags
                    .iter()
                    .zip(classes)
                    .all(|(&t, &c)| t == 0
                        || matches!((c, t), (1, 11) | (2, 12) | (3, 21) | (4, 22))),
            "invalid provider output"
        );
        Ok(tags)
    }
    pub fn apply(&self, v: &mut View, stats: bool) -> Result<()> {
        let producer = format!(
            "{}@{}#{}",
            self.spec.id, self.spec.version, self.spec.sha256
        );
        ensure!(
            !v.providers
                .iter()
                .any(|s| s.split('@').next() == Some(&self.spec.id)),
            "duplicate provider"
        );
        let mut classes = vec![];
        let mut sources = vec![];
        for (i, r) in v.records.iter().enumerate() {
            let c = match r.kind.as_str() {
                "symbol" => 1,
                "candidate" => 2,
                "word" => 3,
                "unresolved" => 4,
                _ => continue,
            };
            if self.accepts(c) {
                classes.push(c);
                sources.push(i)
            }
        }
        let tags = self.evaluate(&classes, stats)?;
        for (i, t) in sources.into_iter().zip(tags) {
            let label = match t {
                11 => "Symbol-backed candidate",
                12 => "Inferred candidate",
                21 => "Four-byte field",
                22 => "Unresolved read",
                _ => continue,
            };
            let source = &v.records[i];
            v.records.push(revium_view::Record {
                id: format!("{}:{}", self.spec.id, source.id),
                kind: "proposal".into(),
                text: label.into(),
                va: source.va.clone(),
                parents: vec![source.id.clone()],
                producer: producer.clone(),
                span: None,
                target: None,
            });
        }
        v.providers.push(producer);
        Ok(())
    }
}
pub fn child() -> Result<bool> {
    if std::env::args_os().nth(1).as_deref() != Some(std::ffi::OsStr::new(FLAG)) {
        return Ok(false);
    }
    crate::sandbox::apply_child_sandbox_if_required(crate::sandbox::SandboxProfile::Component)?;
    let mut stream = io::stdin().lock();
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let len = u32::from_le_bytes(size) as usize;
    ensure!(len <= 16384, "batch limit");
    let mut raw = vec![0; len];
    stream.read_exact(&mut raw)?;
    let rows: Vec<u32> = serde_json::from_slice(&raw)?;
    ensure!(rows.len() <= MAX_ROWS, "row limit");
    let mut code = vec![];
    stream
        .take(MAX_COMPONENT as u64 + 1)
        .read_to_end(&mut code)?;
    ensure!(code.len() <= MAX_COMPONENT, "component limit");
    let mut config = Config::new();
    config
        .consume_fuel(true)
        .wasm_component_model(true)
        .memory_reservation(0)
        .memory_reservation_for_growth(0)
        .memory_guard_size(0)
        .max_wasm_stack(128 * 1024);
    let engine = Engine::new(&config)?;
    let component = Component::new(&engine, &code)?;
    ensure!(
        component.component_type().imports(&engine).next().is_none(),
        "imports denied"
    );
    let limits = StoreLimitsBuilder::new()
        .memory_size(65536)
        .memories(1)
        .instances(4)
        .tables(0)
        .build();
    let mut store = Store::new(&engine, limits);
    store.limiter(|s| s);
    store.set_fuel(1_000_000)?;
    let instance = bindings::Provider::instantiate(&mut store, &component, &Linker::new(&engine))?;
    let tags = instance.call_classify(&mut store, &rows)?;
    ensure!(tags.len() <= MAX_ROWS, "result limit");
    serde_json::to_writer(io::stdout().lock(), &tags)?;
    Ok(true)
}
