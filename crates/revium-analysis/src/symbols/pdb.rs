//! Bounded pure-Rust MSF v7.00 PDB reader (PDB Info GUID/Age + DBI `S_PUB32` public symbols).
use super::{MAX_SYMBOLS, SymbolRecord, escape_symbol_name};
use anyhow::{Context, Result, ensure};

const MSF7_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
const MAX_STREAMS: usize = 4096;
const MAX_STREAM_BYTES: usize = 16 * 1024 * 1024;
const S_PUB32: u16 = 0x110e;

#[derive(Debug, Clone)]
pub(super) struct PdbIdentity {
    pub guid_raw: [u8; 16],
    pub age: u32,
}

pub(super) struct ParsedPdb {
    pub identity: PdbIdentity,
    sym_stream: Option<Vec<u8>>,
}

pub(super) fn parse_msf7_pdb(bytes: &[u8]) -> Result<ParsedPdb> {
    ensure!(
        bytes.len() >= 56 && &bytes[..32] == MSF7_MAGIC,
        "not an MSF 7.00 PDB"
    );
    let block_size = u32::from_le_bytes(bytes[32..36].try_into()?) as usize;
    let num_blocks = u32::from_le_bytes(bytes[40..44].try_into()?) as usize;
    let num_dir_bytes = u32::from_le_bytes(bytes[44..48].try_into()?) as usize;
    let block_map_addr = u32::from_le_bytes(bytes[52..56].try_into()?) as usize;

    ensure!(
        matches!(block_size, 512 | 1024 | 2048 | 4096 | 8192 | 16384 | 32768),
        "unsupported MSF block size"
    );
    let expected_len = block_size
        .checked_mul(num_blocks)
        .context("MSF file size overflow")?;
    ensure!(
        num_blocks >= 2 && expected_len <= bytes.len(),
        "truncated MSF container"
    );
    ensure!(
        (4..=MAX_STREAM_BYTES).contains(&num_dir_bytes),
        "invalid MSF stream directory size"
    );

    let read_block = |idx: usize| -> Result<&[u8]> {
        ensure!(idx < num_blocks, "MSF block index out of range");
        let off = idx
            .checked_mul(block_size)
            .context("MSF block offset overflow")?;
        bytes
            .get(off..off + block_size)
            .context("MSF block out of bounds")
    };

    let dir_blocks = num_dir_bytes.div_ceil(block_size);
    ensure!(
        dir_blocks * 4 <= block_size,
        "MSF directory block map overflow"
    );
    let map_block = read_block(block_map_addr)?;
    let mut dir_data = Vec::with_capacity(num_dir_bytes);
    for i in 0..dir_blocks {
        let blk_idx = u32::from_le_bytes(map_block[i * 4..(i + 1) * 4].try_into()?) as usize;
        let blk = read_block(blk_idx)?;
        let remain = num_dir_bytes - dir_data.len();
        dir_data.extend_from_slice(&blk[..remain.min(block_size)]);
    }

    let num_streams = u32::from_le_bytes(dir_data[0..4].try_into()?) as usize;
    ensure!(
        (2..=MAX_STREAMS).contains(&num_streams),
        "invalid MSF stream count"
    );
    let sizes_end = 4usize
        .checked_add(
            num_streams
                .checked_mul(4)
                .context("stream sizes overflow")?,
        )
        .context("stream sizes end overflow")?;
    ensure!(sizes_end <= dir_data.len(), "truncated MSF stream sizes");

    let mut stream_sizes = Vec::with_capacity(num_streams);
    for i in 0..num_streams {
        let sz = u32::from_le_bytes(dir_data[4 + i * 4..8 + i * 4].try_into()?);
        stream_sizes.push(sz);
    }

    let mut stream_blocks: Vec<Vec<usize>> = Vec::with_capacity(num_streams);
    let mut cursor = sizes_end;
    for &sz in &stream_sizes {
        let nblocks = if sz == 0 || sz == u32::MAX {
            0usize
        } else {
            (sz as usize).div_ceil(block_size)
        };
        let byte_len = nblocks
            .checked_mul(4)
            .context("stream block list overflow")?;
        ensure!(
            cursor + byte_len <= dir_data.len(),
            "truncated MSF stream block list"
        );
        let mut blks = Vec::with_capacity(nblocks);
        for i in 0..nblocks {
            let b = u32::from_le_bytes(dir_data[cursor + i * 4..cursor + (i + 1) * 4].try_into()?)
                as usize;
            blks.push(b);
        }
        cursor += byte_len;
        stream_blocks.push(blks);
    }

    let read_stream = |idx: usize| -> Result<Vec<u8>> {
        let sz = *stream_sizes.get(idx).context("missing MSF stream")?;
        ensure!(sz != u32::MAX, "nil MSF stream {idx}");
        let sz = sz as usize;
        ensure!(sz <= MAX_STREAM_BYTES, "MSF stream exceeds budget");
        let mut out = Vec::with_capacity(sz);
        for &blk_idx in &stream_blocks[idx] {
            let blk = read_block(blk_idx)?;
            let remain = sz - out.len();
            out.extend_from_slice(&blk[..remain.min(block_size)]);
        }
        ensure!(out.len() == sz, "incomplete MSF stream");
        Ok(out)
    };

    // Stream 1: PDB Info Stream (version: u32, signature: u32, age: u32, guid: [u8; 16]).
    let pdbi = read_stream(1)?;
    ensure!(pdbi.len() >= 28, "truncated PDB Info stream");
    let age = u32::from_le_bytes(pdbi[8..12].try_into()?);
    let guid_raw: [u8; 16] = pdbi[12..28].try_into()?;
    let identity = PdbIdentity { guid_raw, age };

    // Stream 3: DBI Stream (optional if absent; SymRecordStream is u16 at offset 20).
    let sym_stream = if num_streams > 3 && stream_sizes[3] != u32::MAX && stream_sizes[3] >= 64 {
        let dbi = read_stream(3)?;
        let sym_stream_idx = usize::from(u16::from_le_bytes(dbi[20..22].try_into()?));
        if sym_stream_idx != usize::from(u16::MAX)
            && sym_stream_idx != 1
            && sym_stream_idx != 3
            && sym_stream_idx < num_streams
            && stream_sizes[sym_stream_idx] != u32::MAX
        {
            Some(read_stream(sym_stream_idx)?)
        } else {
            None
        }
    } else {
        None
    };

    Ok(ParsedPdb {
        identity,
        sym_stream,
    })
}

impl ParsedPdb {
    pub(super) fn public_symbols(
        &self,
        image_base: u64,
        pe_sections: &[(u64, u64)],
    ) -> Result<(Vec<SymbolRecord>, bool)> {
        let Some(data) = &self.sym_stream else {
            return Ok((Vec::new(), false));
        };
        let mut out = Vec::new();
        let mut truncated = false;
        let mut pos = 0usize;
        while pos + 4 <= data.len() {
            let rec_len = u16::from_le_bytes(data[pos..pos + 2].try_into()?) as usize;
            ensure!(rec_len >= 2, "invalid PDB symbol record length");
            let rec_end = pos + 2 + rec_len;
            ensure!(rec_end <= data.len(), "truncated PDB symbol record");
            let rec_typ = u16::from_le_bytes(data[pos + 2..pos + 4].try_into()?);
            if rec_typ == S_PUB32 {
                // flags: u32, offset: u32, segment: u16 (1-based PE section), name: cstr
                ensure!(rec_len >= 12, "truncated S_PUB32 record");
                let offset = u32::from_le_bytes(data[pos + 8..pos + 12].try_into()?);
                let segment = u16::from_le_bytes(data[pos + 12..pos + 14].try_into()?);
                let name_bytes = &data[pos + 14..rec_end];
                let nul = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                if segment >= 1
                    && nul > 0
                    && let Some(&(sec_rva, sec_len)) = pe_sections.get(usize::from(segment - 1))
                    && u64::from(offset) < sec_len
                    && let Some(va) = image_base
                        .checked_add(sec_rva)
                        .and_then(|v| v.checked_add(u64::from(offset)))
                {
                    if out.len() >= MAX_SYMBOLS {
                        truncated = true;
                        break;
                    }
                    let (name, truncated_name) = escape_symbol_name(&name_bytes[..nul]);
                    out.push(SymbolRecord {
                        va,
                        name,
                        source: "pdb_public".into(),
                        size: None,
                        binding: Some("public".into()),
                        truncated_name,
                    });
                }
            }
            pos = rec_end;
        }
        Ok((out, truncated))
    }
}
