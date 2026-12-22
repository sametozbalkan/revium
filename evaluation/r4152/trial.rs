//! Passive fixed inputs only. Run outside the Revium workspace.
use sleigh::{Compiler, Decoder, SourceDb};

const MODE: [(&str, u8); 3] = [("longMode", 1), ("addrsize", 2), ("opsize", 1)];
const CASES: &[(&str, &[u8])] = &[
    ("copy64", &[0x48, 0x89, 0xd8]),
    ("add32", &[0x01, 0xd8]),
    ("sub64", &[0x48, 0x29, 0xd8]),
    ("compare32", &[0x39, 0xd8]),
    ("load64", &[0x48, 0x8b, 0x47, 0x08]),
    ("store32", &[0x89, 0x47, 0x04]),
    ("address64", &[0x48, 0x8d, 0x44, 0xf7, 0x18]),
    ("negative32", &[0x8b, 0x47, 0xfc]),
    ("prefix", &[0x48]),
];

fn main() {
    let mut cases = CASES.to_vec();
    if std::env::args().any(|v| v == "--reverse") {
        cases.reverse();
    }
    let path = if std::env::args().any(|v| v == "--icicle-spec") {
        "ig/Ghidra/Processors/x86/data/languages/x86-64.slaspec"
    } else {
        "spec/src/x86/x86-64.slaspec"
    };
    let mut db = SourceDb::new();
    let root = db.add_file_from_path(path).expect("read specification");
    let spec = Compiler::new(&mut db)
        .compile(root)
        .expect("Wazabin compile");
    let decoder = Decoder::new(&spec);
    let mut context = spec.new_context();
    for (name, value) in MODE {
        spec.set_context_field(&mut context, spec.field(name).unwrap().id, value.into())
            .unwrap();
    }
    for &(name, bytes) in &cases {
        match decoder.decode_one(0x1000, bytes, &context) {
            Ok(inst) if inst.len() == bytes.len() => {
                let display = inst.display().unwrap_or_else(|_| "ERROR".into());
                let ops = inst.pcode_ops().map(|p| p.ops.len()).unwrap_or_default();
                println!("Wazabin|{name}|{}|{display}|{ops}", inst.len());
            }
            Ok(inst) => println!("Wazabin|{name}|{}|length mismatch|0", inst.len()),
            Err(_) => println!("Wazabin|{name}|0|rejected|0"),
        }
    }
    let data = sleigh_compile::from_path(path).unwrap_or_else(|error| {
        eprintln!("Icicle compile failed: {error}");
        std::process::exit(2)
    });
    let mut initial = 0;
    for (key, value) in MODE {
        data.get_context_field(key)
            .unwrap()
            .field
            .set(&mut initial, value.into());
    }
    for &(name, bytes) in &cases {
        let mut rt = sleigh_runtime::Runtime::new(initial);
        let Some(inst) = rt.decode(&data, 0x1000, bytes) else {
            println!("Icicle|{name}|0|rejected|0");
            continue;
        };
        let len = inst.num_bytes() as usize;
        if len != bytes.len() {
            println!("Icicle|{name}|{len}|length mismatch|0");
            continue;
        }
        let display = rt.disasm(&data).unwrap_or("ERROR").to_owned();
        let ops = rt
            .lift(&data)
            .map(|p| p.instructions.len())
            .unwrap_or_default();
        println!("Icicle|{name}|{len}|{display}|{ops}");
    }
}
