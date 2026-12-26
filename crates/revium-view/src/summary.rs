//! Reserved view metadata records (`image_identity`, `function_summary`) and
//! compact bounded `describe_view.summary` derivation for `revium.view/1`.
use super::{MAX_VIEW, Record, View, addr, instruction, truncate_text};
use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const IMAGE_DIGEST_ID: &str = "image:digest";
pub const IMAGE_IDENTITY_KIND: &str = "image_identity";
pub const FUNCTION_SUMMARY_KIND: &str = "function_summary";

/// Parse a strictly `0x`/`0X`-prefixed hexadecimal virtual address (`1..=16` hex digits).
pub fn parse_canonical_hex_va(raw: &str) -> Option<u64> {
    let hex = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X"))?;
    if hex.is_empty() || hex.len() > 16 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(hex, 16).ok()
}

pub(super) fn is_hex64_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_span_json(r: &Record) -> Option<Value> {
    let s = r.span.as_ref()?;
    let file_u64 = parse_canonical_hex_va(&s.file)?;
    Some(json!({
        "file": file_u64,
        "length": u64::from(s.length),
    }))
}

fn extract_kv_token<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for tok in text.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ')') {
        let tok = tok.trim_start_matches('(');
        if let Some(val) = tok.strip_prefix(key)
            && !val.is_empty()
        {
            return Some(val);
        }
    }
    None
}

fn parse_unresolved_indirect_from_summary_record(view: &View) -> Vec<String> {
    let mut out = BTreeSet::new();
    for r in &view.records {
        if r.kind == FUNCTION_SUMMARY_KIND
            && let Ok(val) = serde_json::from_str::<Value>(&r.text)
            && let Some(arr) = val
                .get("unresolved_indirect_calls")
                .and_then(Value::as_array)
        {
            for item in arr {
                if let Some(s) = item.as_str()
                    && let Some(va) = parse_canonical_hex_va(s)
                {
                    out.insert(addr(va));
                }
            }
        }
    }
    out.into_iter().collect()
}

fn parse_imported_libs_from_records(view: &View) -> Vec<String> {
    let mut libs = BTreeSet::new();
    for r in &view.records {
        if r.kind == FUNCTION_SUMMARY_KIND
            && let Ok(val) = serde_json::from_str::<Value>(&r.text)
            && let Some(arr) = val.get("imported_call_libs").and_then(Value::as_array)
        {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.is_empty()
                    && s != "-"
                {
                    libs.insert(s.to_owned());
                }
            }
        }
        if matches!(
            r.kind.as_str(),
            "import" | "call_provenance" | "call_assumption" | "imported_sig"
        ) && let Some(lib) = extract_kv_token(&r.text, "lib=")
            && lib != "-"
        {
            libs.insert(lib.to_owned());
        }
    }
    libs.into_iter().collect()
}

/// Metadata attached to a prepared function view from the project/image context.
#[derive(Debug, Clone, Default)]
pub struct FunctionSummaryMeta {
    pub root_status: String,
    pub flow_strategy: String,
    pub partial_pseudocode_truncated: bool,
    pub stack_memory_truncated: bool,
    pub imported_call_libs: Vec<String>,
    pub unresolved_indirect_calls: Vec<u64>,
    pub unverified_internal_abi_calls: usize,
}

impl View {
    /// Read the embedded 64-hex input binary SHA-256 (`image:digest` record), if present.
    pub fn image_digest(&self) -> Option<&str> {
        self.records
            .iter()
            .find(|r| r.id == IMAGE_DIGEST_ID && r.kind == IMAGE_IDENTITY_KIND)
            .map(|r| r.text.as_str())
    }

    /// Attach (or replace) the reserved `image:digest` record carrying the
    /// 64-hex lowercase input binary SHA-256, distinct from `snapshot` and `view`.
    pub fn attach_image_digest(&mut self, digest_hex: &str) -> Result<()> {
        let lower = digest_hex.to_ascii_lowercase();
        ensure!(is_hex64_lower(&lower), "invalid image SHA-256 digest");
        let rec = Record {
            id: IMAGE_DIGEST_ID.into(),
            kind: IMAGE_IDENTITY_KIND.into(),
            text: lower,
            va: String::new(),
            producer: "native".into(),
            parents: Vec::new(),
            target: None,
            span: None,
        };
        if let Some(pos) = self.records.iter().position(|r| r.id == IMAGE_DIGEST_ID) {
            let old = &self.records[pos];
            let delta =
                serde_json::to_vec(&rec)?.len() as isize - serde_json::to_vec(old)?.len() as isize;
            let cur = serde_json::to_vec(self)?.len() as isize;
            ensure!(cur + delta <= MAX_VIEW as isize, "view exceeds MAX_VIEW");
            self.records[pos] = rec;
            return Ok(());
        }
        ensure!(self.records.len() < 20_000, "view record cap reached");
        let mut encoded_size = serde_json::to_vec(self)?.len();
        encoded_size += serde_json::to_vec(&rec)?.len() + 2;
        ensure!(encoded_size <= MAX_VIEW, "view exceeds MAX_VIEW");
        self.records.insert(0, rec);
        Ok(())
    }

    /// Enrich `call_provenance`, `call_assumption`, and `imported_sig` records
    /// with `lib=<DLL>` when an import-slot library name is known, without
    /// altering `reference.text == "call"`.
    pub fn annotate_import_libraries(&mut self, slot_libs: &BTreeMap<u64, String>) {
        if slot_libs.is_empty() {
            return;
        }
        let mut target_libs: BTreeMap<String, String> = BTreeMap::new();
        for (&slot_va, lib) in slot_libs {
            if !lib.is_empty() {
                target_libs.insert(addr(slot_va), lib.clone());
            }
        }
        // Map call-site VAs whose outgoing `reference` targets a known import slot.
        let mut site_libs: BTreeMap<String, String> = BTreeMap::new();
        for r in &self.records {
            if r.kind == "reference"
                && let Some(ref tgt) = r.target
                && let Some(lib) = target_libs.get(tgt)
            {
                site_libs.insert(r.va.clone(), lib.clone());
            }
        }
        for r in &mut self.records {
            if !matches!(
                r.kind.as_str(),
                "call_provenance" | "call_assumption" | "imported_sig"
            ) || r.text.contains("lib=")
            {
                continue;
            }
            let lib_opt = site_libs
                .get(&r.va)
                .or_else(|| r.target.as_ref().and_then(|t| target_libs.get(t)));
            if let Some(lib) = lib_opt {
                let candidate = format!("{} lib={lib}", r.text);
                r.text = truncate_text(candidate, 4096);
            }
        }
    }

    /// Attach a compact, deterministic `function_summary` record referencing
    /// the root instruction (if emitted).
    pub fn attach_function_summary(&mut self, meta: &FunctionSummaryMeta) -> Result<()> {
        let Some(root_va) = parse_canonical_hex_va(&self.root) else {
            return Ok(());
        };
        let summary_id = format!("summary:{root_va:x}");
        let root_insn_id = instruction(root_va);
        let (parents, root_span) =
            if let Some(insn) = self.records.iter().find(|r| r.id == root_insn_id) {
                (vec![root_insn_id], insn.span.clone())
            } else {
                (Vec::new(), None)
            };
        let mut libs: Vec<String> = meta
            .imported_call_libs
            .iter()
            .filter(|s| !s.is_empty() && s.as_str() != "-")
            .cloned()
            .collect();
        libs.sort();
        libs.dedup();
        let mut unresolved: Vec<String> = meta
            .unresolved_indirect_calls
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(addr)
            .collect();
        let mut payload = json!({
            "root": self.root,
            "root_status": meta.root_status,
            "flow_strategy": meta.flow_strategy,
            "partial_pseudocode_truncated": meta.partial_pseudocode_truncated,
            "stack_memory_truncated": meta.stack_memory_truncated,
            "unverified_internal_abi_calls": meta.unverified_internal_abi_calls,
            "imported_call_libs": libs,
            "unresolved_indirect_calls": unresolved,
        });
        let mut text = payload.to_string();
        if text.len() > 4096 {
            unresolved.truncate(16);
            libs.truncate(16);
            payload["unresolved_indirect_calls"] = json!(unresolved);
            payload["imported_call_libs"] = json!(libs);
            payload["summary_trimmed"] = json!(true);
            text = truncate_text(payload.to_string(), 4096);
        }
        let rec = Record {
            id: summary_id.clone(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text,
            va: self.root.clone(),
            producer: "native".into(),
            parents,
            target: None,
            span: root_span,
        };
        if let Some(pos) = self.records.iter().position(|r| r.id == summary_id) {
            let delta = serde_json::to_vec(&rec)?.len() as isize
                - serde_json::to_vec(&self.records[pos])?.len() as isize;
            let cur = serde_json::to_vec(self)?.len() as isize;
            ensure!(cur + delta <= MAX_VIEW as isize, "view exceeds MAX_VIEW");
            self.records[pos] = rec;
            return Ok(());
        }
        if self.records.len() >= 20_000 {
            return Ok(());
        }
        let projected = serde_json::to_vec(self)?.len() + serde_json::to_vec(&rec)?.len() + 2;
        if projected <= MAX_VIEW {
            self.records.push(rec);
        }
        Ok(())
    }

    /// Attach a compact summary record for non-function projections (`catalog` or `symbols`).
    pub fn attach_collection_summary(&mut self, collection_kind: &str) -> Result<()> {
        let summary_id = format!("summary:{collection_kind}");
        let view_capped = self
            .records
            .iter()
            .any(|r| r.text.contains("view_capped=true"));
        let libs = parse_imported_libs_from_records(self);
        let mut payload = json!({
            "root": self.root,
            "root_status": collection_kind,
            "view_capped": view_capped,
            "imported_call_libs": libs,
        });
        let mut text = payload.to_string();
        if text.len() > 4096 {
            payload["imported_call_libs"] = json!([]);
            payload["summary_trimmed"] = json!(true);
            text = truncate_text(payload.to_string(), 4096);
        }
        let rec = Record {
            id: summary_id.clone(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text,
            va: self.root.clone(),
            producer: "native".into(),
            parents: Vec::new(),
            target: None,
            span: None,
        };
        if let Some(pos) = self.records.iter().position(|r| r.id == summary_id) {
            let delta = serde_json::to_vec(&rec)?.len() as isize
                - serde_json::to_vec(&self.records[pos])?.len() as isize;
            let cur = serde_json::to_vec(self)?.len() as isize;
            ensure!(cur + delta <= MAX_VIEW as isize, "view exceeds MAX_VIEW");
            self.records[pos] = rec;
            return Ok(());
        }
        if self.records.len() >= 20_000 {
            return Ok(());
        }
        let projected = serde_json::to_vec(self)?.len() + serde_json::to_vec(&rec)?.len() + 2;
        if projected <= MAX_VIEW {
            self.records.push(rec);
        }
        Ok(())
    }
}

/// Derive the compact read-only `describe_view.summary` JSON object from validated view records.
pub(super) fn build_describe_summary(view: &View) -> Value {
    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut insns: BTreeMap<&str, &Record> = BTreeMap::new();
    let mut ret_contract_id: Option<String> = None;
    let mut call_assumption_count = 0usize;
    let mut view_capped = false;
    let mut partial_truncated = view.coverage.contains("(truncated)");
    let mut stack_truncated = false;
    let mut root_status: Option<String> = None;

    for r in &view.records {
        *counts.entry(r.kind.clone()).or_default() += 1;
        match r.kind.as_str() {
            "instruction" => {
                insns.insert(r.id.as_str(), r);
            }
            "return_contract" => {
                if ret_contract_id.is_none() {
                    ret_contract_id = Some(r.id.clone());
                }
            }
            "call_assumption" => {
                call_assumption_count += 1;
            }
            "symbols_summary" | "catalog" => {
                if r.text.contains("view_capped=true") {
                    view_capped = true;
                }
                if root_status.is_none() {
                    root_status = Some(if r.kind == "catalog" {
                        "catalog".to_owned()
                    } else {
                        "symbols".to_owned()
                    });
                }
            }
            FUNCTION_SUMMARY_KIND => {
                if let Ok(val) = serde_json::from_str::<Value>(&r.text) {
                    if let Some(st) = val.get("root_status").and_then(Value::as_str) {
                        root_status = Some(st.to_owned());
                    }
                    if val
                        .get("partial_pseudocode_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        partial_truncated = true;
                    }
                    if val
                        .get("stack_memory_truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        stack_truncated = true;
                    }
                    if val
                        .get("view_capped")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                    {
                        view_capped = true;
                    }
                }
            }
            _ => {}
        }
    }

    if root_status.is_none() {
        root_status = Some(
            if view.coverage.contains("partial:")
                || counts.contains_key("diagnostic")
                || counts.contains_key("partial_pseudocode")
            {
                "partial".to_owned()
            } else {
                "ready".to_owned()
            },
        );
    }

    // Collect ONLY genuine `diagnostic` records (`diag:first`, `diag:summary`, `diag:abi`).
    // `partial_notice` records are truncation notices and must NEVER appear here.
    let mut diagnostics = Vec::new();
    for r in &view.records {
        if r.kind != "diagnostic" {
            continue;
        }
        let strategy = r.id.strip_prefix("diag:").unwrap_or("unknown");
        let reason = r
            .text
            .strip_prefix(&format!("{strategy}: "))
            .unwrap_or(&r.text);
        let va_val = parse_canonical_hex_va(&r.va);
        let va_str = va_val.map(addr);
        let insn_id = va_val
            .map(instruction)
            .filter(|id| insns.contains_key(id.as_str()));
        let span = insn_id
            .as_deref()
            .and_then(|id| insns.get(id))
            .and_then(|insn| parse_span_json(insn));
        diagnostics.push(json!({
            "strategy": strategy,
            "id": r.id,
            "reason": truncate_text(reason.to_owned(), 512),
            "va": va_str,
            "insn_id": insn_id,
            "span": span,
        }));
    }

    let imported_call_libs = parse_imported_libs_from_records(view);
    let unresolved_indirect_calls = parse_unresolved_indirect_from_summary_record(view);

    let mut counts_obj = Map::new();
    for (k, v) in counts {
        counts_obj.insert(k, json!(v));
    }

    json!({
        "root": view.root,
        "root_status": root_status.unwrap_or_else(|| "ready".into()),
        "diagnostics": diagnostics,
        "counts": Value::Object(counts_obj),
        "truncated": {
            "view_capped": view_capped,
            "partial_pseudocode_truncated": partial_truncated,
            "stack_memory_truncated": stack_truncated,
        },
        "assumptions": {
            "return_contract_id": ret_contract_id,
            "call_assumption_count": call_assumption_count,
            "imported_call_libs": imported_call_libs,
            "unresolved_indirect_calls": unresolved_indirect_calls,
        },
    })
}

/// Ensure `describe_view` JSON stays strictly within 20,000 bytes by trimming
/// optional lists inside `summary` and flagging `summary.truncated.summary_trimmed = true`.
pub(super) fn fit_describe_budget(out: &mut Value) {
    if out.to_string().len() <= 20_000 {
        return;
    }
    if let Some(summary) = out.get_mut("summary").and_then(Value::as_object_mut) {
        if let Some(assumptions) = summary
            .get_mut("assumptions")
            .and_then(Value::as_object_mut)
        {
            assumptions.insert("imported_call_libs".into(), json!([]));
            assumptions.insert("unresolved_indirect_calls".into(), json!([]));
        }
        if let Some(truncated) = summary.get_mut("truncated").and_then(Value::as_object_mut) {
            truncated.insert("summary_trimmed".into(), json!(true));
        }
    }
    if out.to_string().len() <= 20_000 {
        return;
    }
    if let Some(summary) = out.get_mut("summary").and_then(Value::as_object_mut) {
        if let Some(diags) = summary.get_mut("diagnostics").and_then(Value::as_array_mut) {
            for d in diags.iter_mut() {
                if let Some(reason) = d.get("reason").and_then(Value::as_str) {
                    d["reason"] = json!(truncate_text(reason.to_owned(), 160));
                }
            }
        }
        if let Some(truncated) = summary.get_mut("truncated").and_then(Value::as_object_mut) {
            truncated.insert("summary_trimmed".into(), json!(true));
        }
    }
    while out.to_string().len() > 20_000 {
        let popped = out
            .get_mut("summary")
            .and_then(Value::as_object_mut)
            .and_then(|s| s.get_mut("diagnostics"))
            .and_then(Value::as_array_mut)
            .and_then(Vec::pop)
            .is_some();
        if !popped {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Span, digest};

    fn base_partial_view() -> View {
        View {
            schema: "revium.view/1".into(),
            snapshot: "b".repeat(64),
            revision: "1".into(),
            root: "0x4046c0".into(),
            coverage: "1 / 2 modeled, 0 gaps, partial: test (truncated)".into(),
            records: vec![
                Record {
                    id: "insn:4046c0".into(),
                    kind: "instruction".into(),
                    text: "push rbp".into(),
                    va: "0x4046c0".into(),
                    producer: "native".into(),
                    parents: vec![],
                    target: None,
                    span: Some(Span {
                        file: "0x100".into(),
                        length: 1,
                    }),
                },
                Record {
                    id: "insn:404760".into(),
                    kind: "instruction".into(),
                    text: "call r8".into(),
                    va: "0x404760".into(),
                    producer: "native".into(),
                    parents: vec![],
                    target: None,
                    span: Some(Span {
                        file: "0x1a0".into(),
                        length: 3,
                    }),
                },
                Record {
                    id: "diag:abi".into(),
                    kind: "diagnostic".into(),
                    text: "abi: unverified ABI call".into(),
                    va: "0x404760".into(),
                    producer: "native".into(),
                    parents: vec!["insn:404760".into()],
                    target: None,
                    span: None,
                },
                Record {
                    id: "partial_notice:0".into(),
                    kind: "partial_notice".into(),
                    text: "/* truncated */".into(),
                    va: String::new(),
                    producer: "native".into(),
                    parents: vec![],
                    target: None,
                    span: None,
                },
            ],
            providers: vec![],
        }
    }

    #[test]
    fn image_identity_and_summary_validate_and_expose_integer_spans() {
        let mut view = base_partial_view();
        let img_hex = "a".repeat(64);
        view.attach_image_digest(&img_hex).unwrap();
        view.attach_function_summary(&FunctionSummaryMeta {
            root_status: "partial".into(),
            flow_strategy: "none".into(),
            partial_pseudocode_truncated: true,
            stack_memory_truncated: false,
            imported_call_libs: vec!["TESTDLL.dll".into()],
            unresolved_indirect_calls: vec![0x404760],
            unverified_internal_abi_calls: 0,
        })
        .unwrap();

        let bytes = view.encode().unwrap();
        let grant = digest(&bytes);
        let session = crate::Session::open(&bytes, &grant, 60).unwrap();

        // Call 1: describe_view
        let desc = session.call("describe_view", json!({})).unwrap();
        assert_eq!(desc["view_id"], grant);
        assert_eq!(desc["snapshot_id"], "b".repeat(64));
        assert_eq!(desc["image_digest"], img_hex);
        assert_eq!(desc["summary"]["root_status"], "partial");
        assert_eq!(
            desc["summary"]["truncated"]["partial_pseudocode_truncated"],
            true
        );
        assert_eq!(
            desc["summary"]["assumptions"]["imported_call_libs"],
            json!(["TESTDLL.dll"])
        );
        assert_eq!(
            desc["summary"]["assumptions"]["unresolved_indirect_calls"],
            json!(["0x404760"])
        );

        let diags = desc["summary"]["diagnostics"].as_array().unwrap();
        assert_eq!(
            diags.len(),
            1,
            "partial_notice must never enter diagnostics"
        );
        assert_eq!(diags[0]["id"], "diag:abi");
        assert_eq!(diags[0]["va"], "0x404760");
        assert_eq!(diags[0]["insn_id"], "insn:404760");
        assert_eq!(diags[0]["span"]["file"], 0x1a0u64);
        assert_eq!(diags[0]["span"]["length"], 3u64);

        // Call 2 & 3: reopen diagnostic and instruction directly
        let d_ev = session
            .call(
                "get_evidence",
                json!({"view": grant, "snapshot": "b".repeat(64), "fact": "diag:abi"}),
            )
            .unwrap();
        assert_eq!(d_ev["records"][0]["va"], "0x404760");
        let i_ev = session
            .call(
                "get_evidence",
                json!({"view": grant, "snapshot": "b".repeat(64), "fact": "insn:404760"}),
            )
            .unwrap();
        assert_eq!(i_ev["records"][0]["span"]["file"], "0x1a0");

        // Exact va & id lookup in list_entities
        let by_va = session
            .call(
                "list_entities",
                json!({"view": grant, "snapshot": "b".repeat(64), "va": "0X404760"}),
            )
            .unwrap();
        assert_eq!(by_va["records"].as_array().unwrap().len(), 2);

        let by_id = session
            .call(
                "list_entities",
                json!({"view": grant, "snapshot": "b".repeat(64), "id": "insn:404760"}),
            )
            .unwrap();
        assert_eq!(by_id["records"].as_array().unwrap().len(), 1);
        assert_eq!(by_id["records"][0]["id"], "insn:404760");

        // Malformed VA rejected cleanly
        for bad in ["404760", "0x", "0xzzz", "0x1234567890abcdef1"] {
            assert_eq!(
                session.call(
                    "list_entities",
                    json!({"view": grant, "snapshot": "b".repeat(64), "va": bad})
                ),
                Err("INVALID_ARGUMENTS"),
                "expected INVALID_ARGUMENTS for {bad:?}"
            );
        }

        // Nonexistent valid VA/ID returns empty records (not error)
        let miss = session
            .call(
                "list_entities",
                json!({"view": grant, "snapshot": "b".repeat(64), "va": "0x999999"}),
            )
            .unwrap();
        assert_eq!(miss["records"], json!([]));
        assert_eq!(miss["truncated"], false);
        let miss_id = session
            .call(
                "list_entities",
                json!({"view": grant, "snapshot": "b".repeat(64), "id": "insn:999999"}),
            )
            .unwrap();
        assert_eq!(miss_id["records"], json!([]));
    }

    #[test]
    fn reject_forged_image_identity_record() {
        let mut view = base_partial_view();
        view.records.push(Record {
            id: "wrong:id".into(),
            kind: IMAGE_IDENTITY_KIND.into(),
            text: "a".repeat(64),
            va: String::new(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(view.encode().is_err());

        let mut view2 = base_partial_view();
        view2.records.push(Record {
            id: IMAGE_DIGEST_ID.into(),
            kind: IMAGE_IDENTITY_KIND.into(),
            text: "not-a-digest".into(),
            va: String::new(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(view2.encode().is_err());

        // M4: kind-squatting on reserved image:digest ID
        let mut view3 = base_partial_view();
        view3.records.push(Record {
            id: IMAGE_DIGEST_ID.into(),
            kind: "symbol".into(),
            text: "a".repeat(64),
            va: String::new(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(view3.encode().is_err());
    }

    #[test]
    fn reject_forged_duplicate_or_non_json_function_summary() {
        // Duplicate function_summary
        let mut dup = base_partial_view();
        dup.attach_function_summary(&FunctionSummaryMeta {
            root_status: "partial".into(),
            ..Default::default()
        })
        .unwrap();
        dup.records.push(Record {
            id: "summary:other".into(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text: "{}".into(),
            va: "0x4046c0".into(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(dup.encode().is_err());

        // Non-JSON text
        let mut non_json = base_partial_view();
        non_json.records.push(Record {
            id: "summary:4046c0".into(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text: "not json".into(),
            va: "0x4046c0".into(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(non_json.encode().is_err());

        // Non-object JSON text
        let mut arr_json = base_partial_view();
        arr_json.records.push(Record {
            id: "summary:4046c0".into(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text: "[]".into(),
            va: "0x4046c0".into(),
            producer: "native".into(),
            parents: vec![],
            target: None,
            span: None,
        });
        assert!(arr_json.encode().is_err());

        // Forged target
        let mut with_target = base_partial_view();
        with_target.records.push(Record {
            id: "summary:4046c0".into(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text: "{}".into(),
            va: "0x4046c0".into(),
            producer: "native".into(),
            parents: vec![],
            target: Some("0x404760".into()),
            span: None,
        });
        assert!(with_target.encode().is_err());

        // Multi-parent
        let mut multi_p = base_partial_view();
        multi_p.records.push(Record {
            id: "summary:4046c0".into(),
            kind: FUNCTION_SUMMARY_KIND.into(),
            text: "{}".into(),
            va: "0x4046c0".into(),
            producer: "native".into(),
            parents: vec!["insn:4046c0".into(), "insn:404760".into()],
            target: None,
            span: None,
        });
        assert!(multi_p.encode().is_err());
    }

    #[test]
    fn fit_describe_budget_trims_diagnostics_when_over_limit() {
        let mut out = json!({
            "pad": "x".repeat(19_500),
            "summary": {
                "diagnostics": (0..10).map(|i| json!({
                    "strategy": "abi",
                    "id": format!("diag:{i}"),
                    "reason": "r".repeat(200),
                })).collect::<Vec<_>>(),
                "assumptions": {
                    "imported_call_libs": ["A.dll", "B.dll"],
                    "unresolved_indirect_calls": ["0x1000"],
                },
                "truncated": {
                    "view_capped": false,
                    "partial_pseudocode_truncated": false,
                    "stack_memory_truncated": false,
                }
            }
        });
        assert!(out.to_string().len() > 20_000);
        fit_describe_budget(&mut out);
        assert!(out.to_string().len() <= 20_000);
        assert_eq!(out["summary"]["truncated"]["summary_trimmed"], true);
    }
}
