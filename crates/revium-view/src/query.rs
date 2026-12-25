use super::*;
#[cfg(test)]
mod tests;
use hmac::{Hmac, Mac};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{collections::BTreeMap, sync::OnceLock};

pub const TOOLS: [&str; 5] = [
    "describe_view",
    "list_entities",
    "get_evidence",
    "get_listing",
    "list_references",
];
pub struct Session {
    index: OnceLock<BTreeMap<String, usize>>,
    #[cfg(test)]
    builds: std::sync::atomic::AtomicUsize,
    view: View,
    id: String,
    key: [u8; 32],
    deadline: Instant,
    expires: String,
    revoked: AtomicBool,
}
type QueryResult<T> = std::result::Result<T, &'static str>;

impl Session {
    pub fn open(bytes: &[u8], grant: &str, seconds: u64) -> Result<Self> {
        let id = digest(bytes);
        ensure!(id == grant && (1..=900).contains(&seconds), "grant denied");
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(|_| anyhow::anyhow!("no entropy"))?;
        Ok(Self {
            index: OnceLock::new(),
            #[cfg(test)]
            builds: Default::default(),
            view: View::decode(bytes)?,
            id,
            key,
            deadline: Instant::now() + Duration::from_secs(seconds),
            expires: (SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + seconds)
                .to_string(),
            revoked: AtomicBool::new(false),
        })
    }
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::Release)
    }
    fn check(&self) -> QueryResult<()> {
        if self.revoked.load(Ordering::Acquire) || Instant::now() >= self.deadline {
            return Err("VIEW_EXPIRED");
        }
        Ok(())
    }
    fn mac(&self, name: &str, args: &Value, start: usize) -> Hmac<Sha256> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("fixed key");
        mac.update(
            json!(["policy/1", self.id, name, args, start])
                .to_string()
                .as_bytes(),
        );
        mac
    }
    fn cursor(&self, name: &str, args: &Value, start: usize) -> String {
        let tag = self.mac(name, args, start).finalize().into_bytes();
        format!("{start:08x}{tag:x}")
    }
    fn offset(&self, name: &str, args: &Value, cursor: &str) -> Option<usize> {
        if cursor.len() != 72 || !cursor.bytes().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let start = usize::from_str_radix(&cursor[..8], 16).ok()?;
        let mut tag = [0; 32];
        for (i, b) in tag.iter_mut().enumerate() {
            *b = u8::from_str_radix(&cursor[8 + i * 2..10 + i * 2], 16).ok()?;
        }
        self.mac(name, args, start).verify_slice(&tag).ok()?;
        Some(start)
    }
    pub fn call(&self, name: &str, args: Value) -> QueryResult<Value> {
        self.call_while(name, args, || false)
    }
    pub fn call_while(
        &self,
        name: &str,
        mut args: Value,
        cancelled: impl Fn() -> bool,
    ) -> QueryResult<Value> {
        self.check()?;
        if cancelled() {
            return Err("CANCELLED");
        }
        let began = Instant::now();
        let check = || {
            self.check()?;
            if cancelled() {
                return Err("CANCELLED");
            }
            if began.elapsed() > Duration::from_secs(1) {
                return Err("BUDGET_EXCEEDED");
            }
            Ok(())
        };
        let schema = input_schema(name).ok_or("UNSUPPORTED")?;
        let obj = args.as_object_mut().ok_or("INVALID_ARGUMENTS")?;
        for k in schema["required"].as_array().unwrap() {
            if !obj.contains_key(k.as_str().unwrap()) {
                return Err("INVALID_ARGUMENTS");
            }
        }
        for (k, v) in obj.iter() {
            let def = &schema["properties"][k];
            if let Some(choices) = def["enum"].as_array() {
                if !choices.contains(v) {
                    return Err("INVALID_ARGUMENTS");
                }
            } else if k == "limit" && !def.is_null() {
                if !(1..=100).contains(&v.as_u64().unwrap_or(0)) {
                    return Err("INVALID_ARGUMENTS");
                }
            } else if !v.as_str().is_some_and(|s| {
                !def.is_null() && s.len() <= def["maxLength"].as_u64().unwrap_or(0) as usize
            }) {
                return Err("INVALID_ARGUMENTS");
            }
        }
        let cursor = obj.remove("cursor");
        let v = &self.view;
        if name != "describe_view" && (args["view"] != self.id || args["snapshot"] != v.snapshot) {
            return Err("OUT_OF_SCOPE");
        }
        let has_decisions = v.records.iter().any(|r| r.kind == "type_decision");
        let omitted = if has_decisions {
            json!(["raw_bytes", "notes", "paths"])
        } else {
            json!(["raw_bytes", "notes", "edit_history", "paths"])
        };
        let mut out = json!({
            "schema":"revium.page/1", "view":self.id, "snapshot":v.snapshot, "revision":v.revision,
            "coverage":v.coverage, "expires_unix":self.expires, "truncated":false,
            "next_cursor":null, "omitted":omitted,"records":[]
        });
        if name == "describe_view" {
            out["tools"] = json!(TOOLS);
            out["providers"] = json!(v.providers);
            out["groups"] = json!(v.groups());
            out["root"] = json!(v.root);
            out["count"] = json!(v.records.len());
            if out.to_string().len() > 20000 {
                return Err("BUDGET_EXCEEDED");
            }
            check()?;
            return Ok(out);
        }
        let start = match cursor {
            Some(c) => self
                .offset(name, &args, c.as_str().unwrap())
                .ok_or("INVALID_CURSOR")?,
            None => 0,
        };
        let limit = args["limit"].as_u64().unwrap_or(25) as usize;
        let mut rows = vec![];
        let mut cost = 0;
        let lookup = |key: &str| {
            self.index
                .get_or_init(|| {
                    #[cfg(test)]
                    self.builds.fetch_add(1, Ordering::Relaxed);
                    v.records
                        .iter()
                        .enumerate()
                        .map(|(i, r)| (r.id.clone(), i))
                        .collect()
                })
                .get(key)
                .copied()
                .ok_or("OUT_OF_SCOPE")
        };
        let va = if name == "list_references" {
            Some(&v.records[lookup(args["entity"].as_str().unwrap())?].va)
        } else {
            None
        };
        let range = if name == "get_evidence" {
            let i = lookup(args["fact"].as_str().unwrap())?;
            i..i + 1
        } else {
            start..v.records.len()
        };
        for i in range {
            let r = &v.records[i];
            if i % 64 == 0 {
                check()?
            }
            let matches = match name {
                "get_evidence" => r.id == args["fact"],
                "get_listing" => r.kind == args["representation"],
                "list_references" => {
                    r.kind == "reference"
                        && (if args["direction"] == "in" {
                            r.target.as_ref() == va
                        } else {
                            Some(&r.va) == va
                        })
                        && (args["kind"].is_null() || args["kind"] == r.text)
                }
                _ => {
                    (args["kind"].is_null() || args["kind"] == r.kind)
                        && r.text.starts_with(args["prefix"].as_str().unwrap_or(""))
                }
            };
            if !matches {
                continue;
            }
            cost += serde_json::to_vec(r).map_err(|_| "BUDGET_EXCEEDED")?.len();
            if rows.len() == limit || cost > 16000 {
                out["truncated"] = json!(true);
                out["next_cursor"] = json!(self.cursor(name, &args, i));
                break;
            }
            rows.push(r);
        }
        if name == "get_evidence" && rows.is_empty() {
            return Err("OUT_OF_SCOPE");
        }
        if name == "get_listing"
            && matches!(
                args["representation"].as_str(),
                Some("pseudocode" | "partial_pseudocode" | "c_valid")
            )
            && rows.is_empty()
        {
            return Err("UNSUPPORTED");
        }
        out["records"] = json!(rows);
        if out.to_string().len() > 20000 {
            return Err("BUDGET_EXCEEDED");
        }
        check()?;
        Ok(out)
    }
}

pub fn input_schema(name: &str) -> Option<Value> {
    let text = |len: usize| json!({"type":"string","maxLength":len});
    let mut p = json!({});
    let mut req = vec![];
    if name != "describe_view" {
        p["view"] = text(64);
        p["snapshot"] = text(64);
        req.extend(["view", "snapshot"]);
        if name != "get_evidence" {
            p["limit"] = json!({"type":"integer","minimum":1,"maximum":100});
            p["cursor"] = text(72);
        }
    }
    match name {
        "describe_view" => (),
        "list_entities" => {
            p["kind"] = text(32);
            p["prefix"] = text(256);
        }
        "get_evidence" => {
            p["fact"] = text(128);
            req.push("fact");
        }
        "get_listing" => {
            p["representation"] = json!({"type":"string","enum":["instruction","pseudocode","partial_pseudocode","c_valid"]});
            req.push("representation");
        }
        "list_references" => {
            p["entity"] = text(128);
            p["direction"] = json!({"type":"string","enum":["in","out"]});
            p["kind"] = text(32);
            req.extend(["entity", "direction"]);
        }
        _ => return None,
    }
    Some(json!({"type":"object","properties":p,"required":req,"additionalProperties":false}))
}
