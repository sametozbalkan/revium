//! Write a fresh passive fixture without replacing existing data.
#[path = "../tests/support/mod.rs"]
mod support;

use std::io::Write;

fn main() -> std::io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    let path = args
        .next()
        .ok_or_else(|| std::io::Error::other("expected a new output path"))?;
    let bytes = match (args.next(), args.next()) {
        (None, None) => support::specimen(),
        (Some(flag), None) if flag == "--stripped" => support::stripped_specimen(),
        (Some(flag), None) if flag == "--preview-elf" => support::preview::elf_specimen(),
        (Some(flag), None) if flag == "--preview-pe" => support::preview::pe_specimen(),
        _ => {
            return Err(std::io::Error::other(
                "usage: make_fixture OUTPUT [--stripped|--preview-elf|--preview-pe]",
            ));
        }
    };
    std::fs::File::create_new(path)?.write_all(&bytes)
}
