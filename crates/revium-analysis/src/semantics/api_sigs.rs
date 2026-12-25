//! Imported API signature records and non-destructive mismatch detection (R4.18.8).
//!
//! Matches verified external imports (PLT/GOT/IAT) strictly against a bounded,
//! read-only offline C/POSIX/WinCRT signature table. Unknown imports never
//! receive guessed signatures, and contradicting observed call arguments are
//! preserved untouched while emitting `imported_vs_observed_mismatch` conflicts.

use super::{
    CallProvenance, Flow, Op, Report, TypeConflict, display,
    flow::{Type, Use},
};
use crate::Image;
use crate::structure::Kind;
use crate::symbols::ImportEntry;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Register};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const SYSV_ARG_SLOTS: [u8; 6] = [7, 6, 2, 1, 8, 9]; // rdi, rsi, rdx, rcx, r8, r9
const WIN64_ARG_SLOTS: [u8; 4] = [1, 2, 8, 9]; // rcx, rdx, r8, r9

/// Declared parameter from a known imported library function signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedParamSig {
    pub slot: u32,
    pub register: String,
    pub name: String,
    pub declared_type: String,
}

/// Observed call-site argument evidence preserved without overwriting by imports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCallArg {
    pub slot: u32,
    pub register: String,
    pub observed_type: String,
    /// `"observed"`.
    pub provenance: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub string_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constant_value: Option<i64>,
}

/// Known imported API signature matched at a direct PLT/IAT call site.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedCallSignature {
    pub call_site: u64,
    pub target_va: u64,
    pub import_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    /// `"imported"`.
    pub provenance: String,
    /// `"sysv_amd64"` | `"win64"`.
    pub abi: String,
    pub parameters: Vec<ImportedParamSig>,
    pub return_type: String,
    pub variadic: bool,
    pub observed_args: Vec<ObservedCallArg>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<TypeConflict>,
}

struct ApiParamSpec {
    name: &'static str,
    declared_type: &'static str,
    expects_pointer: bool,
}

struct ApiSigSpec {
    name: &'static str,
    params: &'static [ApiParamSpec],
    return_type: &'static str,
    variadic: bool,
}

const P_PUTS: &[ApiParamSpec] = &[ApiParamSpec {
    name: "s",
    declared_type: "const char *",
    expects_pointer: true,
}];
const P_PRINTF: &[ApiParamSpec] = &[ApiParamSpec {
    name: "fmt",
    declared_type: "const char *",
    expects_pointer: true,
}];
const P_FPRINTF: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "stream",
        declared_type: "FILE *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "fmt",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_SPRINTF: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "str",
        declared_type: "char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "fmt",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_SNPRINTF: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "str",
        declared_type: "char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "size",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "fmt",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_STR_ONE: &[ApiParamSpec] = &[ApiParamSpec {
    name: "s",
    declared_type: "const char *",
    expects_pointer: true,
}];
const P_STR_TWO: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "s1",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "s2",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_STRNCMP: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "s1",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "s2",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "n",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_STRCHR: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "s",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "c",
        declared_type: "int",
        expects_pointer: false,
    },
];
const P_STRSTR: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "haystack",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "needle",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_STRCPY: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "dst",
        declared_type: "char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "src",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_STRNCPY: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "dst",
        declared_type: "char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "src",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "n",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_MEMCPY: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "dst",
        declared_type: "void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "src",
        declared_type: "const void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "n",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_MEMSET: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "s",
        declared_type: "void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "c",
        declared_type: "int",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "n",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_MEMCMP: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "s1",
        declared_type: "const void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "s2",
        declared_type: "const void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "n",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_MALLOC: &[ApiParamSpec] = &[ApiParamSpec {
    name: "size",
    declared_type: "size_t",
    expects_pointer: false,
}];
const P_CALLOC: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "nmemb",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "size",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_REALLOC: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "ptr",
        declared_type: "void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "size",
        declared_type: "size_t",
        expects_pointer: false,
    },
];
const P_FREE: &[ApiParamSpec] = &[ApiParamSpec {
    name: "ptr",
    declared_type: "void *",
    expects_pointer: true,
}];
const P_FOPEN: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "path",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "mode",
        declared_type: "const char *",
        expects_pointer: true,
    },
];
const P_FCLOSE: &[ApiParamSpec] = &[ApiParamSpec {
    name: "stream",
    declared_type: "FILE *",
    expects_pointer: true,
}];
const P_FREAD: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "ptr",
        declared_type: "void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "size",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "nmemb",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "stream",
        declared_type: "FILE *",
        expects_pointer: true,
    },
];
const P_FWRITE: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "ptr",
        declared_type: "const void *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "size",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "nmemb",
        declared_type: "size_t",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "stream",
        declared_type: "FILE *",
        expects_pointer: true,
    },
];
const P_ATOI: &[ApiParamSpec] = &[ApiParamSpec {
    name: "nptr",
    declared_type: "const char *",
    expects_pointer: true,
}];
const P_STRTOL: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "nptr",
        declared_type: "const char *",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "endptr",
        declared_type: "char **",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "base",
        declared_type: "int",
        expects_pointer: false,
    },
];
const P_EXIT: &[ApiParamSpec] = &[ApiParamSpec {
    name: "status",
    declared_type: "int",
    expects_pointer: false,
}];
const P_HEAP_ALLOC: &[ApiParamSpec] = &[
    ApiParamSpec {
        name: "hHeap",
        declared_type: "HANDLE",
        expects_pointer: true,
    },
    ApiParamSpec {
        name: "dwFlags",
        declared_type: "DWORD",
        expects_pointer: false,
    },
    ApiParamSpec {
        name: "dwBytes",
        declared_type: "SIZE_T",
        expects_pointer: false,
    },
];
const P_NONE: &[ApiParamSpec] = &[];

const KNOWN_APIS: &[ApiSigSpec] = &[
    ApiSigSpec {
        name: "puts",
        params: P_PUTS,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "printf",
        params: P_PRINTF,
        return_type: "int",
        variadic: true,
    },
    ApiSigSpec {
        name: "fprintf",
        params: P_FPRINTF,
        return_type: "int",
        variadic: true,
    },
    ApiSigSpec {
        name: "sprintf",
        params: P_SPRINTF,
        return_type: "int",
        variadic: true,
    },
    ApiSigSpec {
        name: "snprintf",
        params: P_SNPRINTF,
        return_type: "int",
        variadic: true,
    },
    ApiSigSpec {
        name: "strlen",
        params: P_STR_ONE,
        return_type: "size_t",
        variadic: false,
    },
    ApiSigSpec {
        name: "strcmp",
        params: P_STR_TWO,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "strncmp",
        params: P_STRNCMP,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "strchr",
        params: P_STRCHR,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "strstr",
        params: P_STRSTR,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "strcpy",
        params: P_STRCPY,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "strncpy",
        params: P_STRNCPY,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "strcat",
        params: P_STRCPY,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "strncat",
        params: P_STRNCPY,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "memcpy",
        params: P_MEMCPY,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "memmove",
        params: P_MEMCPY,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "memset",
        params: P_MEMSET,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "memcmp",
        params: P_MEMCMP,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "malloc",
        params: P_MALLOC,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "calloc",
        params: P_CALLOC,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "realloc",
        params: P_REALLOC,
        return_type: "void *",
        variadic: false,
    },
    ApiSigSpec {
        name: "free",
        params: P_FREE,
        return_type: "void",
        variadic: false,
    },
    ApiSigSpec {
        name: "fopen",
        params: P_FOPEN,
        return_type: "FILE *",
        variadic: false,
    },
    ApiSigSpec {
        name: "fclose",
        params: P_FCLOSE,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "fread",
        params: P_FREAD,
        return_type: "size_t",
        variadic: false,
    },
    ApiSigSpec {
        name: "fwrite",
        params: P_FWRITE,
        return_type: "size_t",
        variadic: false,
    },
    ApiSigSpec {
        name: "atoi",
        params: P_ATOI,
        return_type: "int",
        variadic: false,
    },
    ApiSigSpec {
        name: "strtol",
        params: P_STRTOL,
        return_type: "long",
        variadic: false,
    },
    ApiSigSpec {
        name: "exit",
        params: P_EXIT,
        return_type: "void",
        variadic: false,
    },
    ApiSigSpec {
        name: "_exit",
        params: P_EXIT,
        return_type: "void",
        variadic: false,
    },
    ApiSigSpec {
        name: "abort",
        params: P_NONE,
        return_type: "void",
        variadic: false,
    },
    ApiSigSpec {
        name: "__stack_chk_fail",
        params: P_NONE,
        return_type: "void",
        variadic: false,
    },
    ApiSigSpec {
        name: "strdup",
        params: P_STR_ONE,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "_strdup",
        params: P_STR_ONE,
        return_type: "char *",
        variadic: false,
    },
    ApiSigSpec {
        name: "GetLastError",
        params: P_NONE,
        return_type: "DWORD",
        variadic: false,
    },
    ApiSigSpec {
        name: "HeapAlloc",
        params: P_HEAP_ALLOC,
        return_type: "LPVOID",
        variadic: false,
    },
];

fn normalize_import_name(raw: &str) -> &str {
    let s = raw.strip_suffix("@plt").unwrap_or(raw);
    let s = s.split("@@").next().unwrap_or(s);
    let s = s.split('@').next().unwrap_or(s);
    s.strip_prefix("__imp_").unwrap_or(s)
}

fn lookup_api_sig(raw_name: &str) -> Option<&'static ApiSigSpec> {
    let clean = normalize_import_name(raw_name);
    if let Some(spec) = KNOWN_APIS.iter().find(|a| a.name == clean) {
        return Some(spec);
    }
    if let Some(stripped) = clean.strip_prefix('_') {
        return KNOWN_APIS.iter().find(|a| a.name == stripped);
    }
    None
}

fn classify_address(
    va: u64,
    report: &Report,
    image: Option<&Image>,
) -> (String, Option<u64>, Option<u64>) {
    for d in &report.data_refs {
        if d.target_va == va {
            if d.kind == "ro_string" && d.read_only && d.terminated == Some(true) {
                return ("const char *".into(), Some(va), None);
            }
            if matches!(d.kind.as_str(), "ro_data" | "rw_global" | "bss_global") {
                return ("ptr64".into(), None, Some(va));
            }
        }
    }
    if let Some(img) = image {
        if super::data_ref::read_ro_cstr(img, va, 256).is_some() {
            return ("const char *".into(), Some(va), None);
        }
        let (backing, _) = super::data_ref::classify_va(img, va, 1);
        if matches!(
            backing,
            super::DataBacking::RoFile | super::DataBacking::RwFile | super::DataBacking::ZeroFill
        ) {
            return ("ptr64".into(), None, Some(va));
        }
    }
    ("address64".into(), None, None)
}

fn resolve_const32(mut id: usize, def_map: &BTreeMap<usize, &Op<Use>>) -> Option<u32> {
    for _ in 0..8 {
        match def_map.get(&id)? {
            Op::Constant32(v) => return Some(*v),
            Op::Xor32(a, b) | Op::Sub32(a, b) if a == b => return Some(0),
            Op::Copy32(Use::Def(inner)) => id = *inner,
            _ => return None,
        }
    }
    None
}

fn observed_from_ssa_use(
    slot: u32,
    register: &str,
    arg_use: Option<Use>,
    def_map: &BTreeMap<usize, &Op<Use>>,
    binding_types: &BTreeMap<usize, Type>,
    report: &Report,
    image: Option<&Image>,
) -> ObservedCallArg {
    let mut string_va = None;
    let mut global_va = None;
    let mut constant_value = None;
    let observed_type = match arg_use {
        Some(Use::Def(mut id)) => {
            let mut result = None;
            for _ in 0..8 {
                let Some(op) = def_map.get(&id) else {
                    break;
                };
                match **op {
                    Op::Address64(va) => {
                        let (ty, sva, gva) = classify_address(va, report, image);
                        string_va = sva;
                        global_va = gva;
                        result = Some(ty);
                        break;
                    }
                    Op::Constant32(v) => {
                        let iv = v as i32;
                        constant_value = Some(i64::from(iv));
                        result = Some(format!("int32({iv})"));
                        break;
                    }
                    Op::Constant64(v) => {
                        let iv = v as i64;
                        constant_value = Some(iv);
                        result = Some(format!("int64({iv})"));
                        break;
                    }
                    Op::Xor32(a, b) | Op::Sub32(a, b) if a == b => {
                        constant_value = Some(0);
                        result = Some("int32(0)".into());
                        break;
                    }
                    Op::Xor64(a, b) | Op::Sub64(a, b) if a == b => {
                        constant_value = Some(0);
                        result = Some("int64(0)".into());
                        break;
                    }
                    Op::Copy32(inner) => {
                        // Never chase Address64 / Constant64 through a 32-bit truncation.
                        if let Use::Def(inner_id) = inner
                            && let Some(v) = resolve_const32(inner_id, def_map)
                        {
                            let iv = v as i32;
                            constant_value = Some(i64::from(iv));
                            result = Some(format!("int32({iv})"));
                        } else {
                            result = Some("word32".into());
                        }
                        break;
                    }
                    Op::ZeroExtend(inner, width) => {
                        // Mask integer constants by `width`; never chase Address64 through ZeroExtend.
                        let mask = width.mask();
                        let masked = match inner {
                            Use::Def(inner_id) => match def_map.get(&inner_id) {
                                Some(Op::Constant32(v)) => Some(v & mask),
                                Some(Op::Constant64(v)) => Some((*v as u32) & mask),
                                Some(
                                    Op::Xor32(a, b)
                                    | Op::Sub32(a, b)
                                    | Op::Xor64(a, b)
                                    | Op::Sub64(a, b),
                                ) if a == b => Some(0),
                                Some(Op::Copy32(Use::Def(sub_id))) => {
                                    resolve_const32(*sub_id, def_map).map(|v| v & mask)
                                }
                                _ => None,
                            },
                            Use::Input(_) => None,
                        };
                        if let Some(m) = masked {
                            constant_value = Some(i64::from(m));
                            result = Some(format!("int32({m})"));
                        } else {
                            result = Some("word32".into());
                        }
                        break;
                    }
                    Op::CopyWide(Use::Def(inner)) | Op::Move64(Use::Def(inner)) => {
                        id = inner;
                    }
                    _ => {
                        result = Some(match binding_types.get(&id) {
                            Some(Type::Address64) => "ptr64".into(),
                            Some(Type::Word32) => "word32".into(),
                            _ => "unknown".into(),
                        });
                        break;
                    }
                }
            }
            result.unwrap_or_else(|| match binding_types.get(&id) {
                Some(Type::Address64) => "ptr64".into(),
                Some(Type::Word32) => "word32".into(),
                _ => "unknown".into(),
            })
        }
        _ => "unknown".into(),
    };

    ObservedCallArg {
        slot,
        register: register.into(),
        observed_type,
        provenance: "observed".into(),
        string_va,
        global_va,
        constant_value,
    }
}

fn observed_from_block_scan(
    slot: u32,
    reg_slot: u8,
    register: &str,
    block_start: u64,
    call_va: u64,
    report: &Report,
    image: Option<&Image>,
) -> ObservedCallArg {
    let mut factory = InstructionInfoFactory::new();
    let mut tracked_slot = reg_slot;
    let mut copy_hops = 0usize;

    for (&va, line) in report.graph.lines.range(block_start..call_va).rev() {
        let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
        if ins.is_invalid() || ins.len() != line.bytes.len() {
            break;
        }
        if matches!(
            ins.flow_control(),
            FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::ConditionalBranch
                | FlowControl::UnconditionalBranch
                | FlowControl::IndirectBranch
                | FlowControl::Return
        ) {
            break;
        }
        let info = factory.info(&ins);
        let writes_tracked = info.used_registers().iter().any(|u| {
            let r = u.register();
            r.is_gpr()
                && r.full_register().number() as u8 == tracked_slot
                && super::frames::writes(u.access())
        });
        if !writes_tracked {
            continue;
        }

        // Check exact producer patterns for `tracked_slot`.
        let op0 = ins.op0_register();
        match ins.code() {
            Code::Lea_r64_m
                if ins.memory_base() == Register::RIP
                    && ins.memory_index() == Register::None
                    && op0.is_gpr64() =>
            {
                let target_va = ins.ip_rel_memory_address();
                let (observed_type, string_va, global_va) =
                    classify_address(target_va, report, image);
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type,
                    provenance: "observed".into(),
                    string_va,
                    global_va,
                    constant_value: None,
                };
            }
            Code::Mov_r32_imm32 | Code::Mov_rm32_imm32 if op0.is_gpr32() => {
                let iv = ins.immediate32() as i32;
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: format!("int32({iv})"),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: Some(i64::from(iv)),
                };
            }
            Code::Mov_r64_imm64 if op0.is_gpr64() => {
                let iv = ins.immediate64() as i64;
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: format!("int64({iv})"),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: Some(iv),
                };
            }
            Code::Mov_rm64_imm32 if op0.is_gpr64() => {
                let iv = ins.immediate32to64();
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: format!("int64({iv})"),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: Some(iv),
                };
            }
            Code::Xor_rm32_r32 | Code::Xor_r32_rm32 | Code::Sub_rm32_r32 | Code::Sub_r32_rm32
                if op0.is_gpr32() && op0 == ins.op1_register() =>
            {
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: "int32(0)".into(),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: Some(0),
                };
            }
            Code::Xor_rm64_r64 | Code::Xor_r64_rm64 | Code::Sub_rm64_r64 | Code::Sub_r64_rm64
                if op0.is_gpr64() && op0 == ins.op1_register() =>
            {
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: "int64(0)".into(),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: Some(0),
                };
            }
            Code::Mov_r64_rm64 | Code::Mov_rm64_r64
                if op0.is_gpr64() && ins.op1_register().is_gpr64() && copy_hops < 4 =>
            {
                tracked_slot = ins.op1_register().full_register().number() as u8;
                copy_hops += 1;
                continue;
            }
            _ => {
                let observed_type = if op0.is_gpr32() { "word32" } else { "unknown" };
                return ObservedCallArg {
                    slot,
                    register: register.into(),
                    observed_type: observed_type.into(),
                    provenance: "observed".into(),
                    string_va: None,
                    global_va: None,
                    constant_value: None,
                };
            }
        }
    }

    ObservedCallArg {
        slot,
        register: register.into(),
        observed_type: "unknown".into(),
        provenance: "observed".into(),
        string_va: None,
        global_va: None,
        constant_value: None,
    }
}

fn build_signature_record(
    call_site: u64,
    target_va: u64,
    spec: &'static ApiSigSpec,
    library: Option<String>,
    pe: bool,
    observed_args: Vec<ObservedCallArg>,
) -> ImportedCallSignature {
    let abi_name = if pe { "win64" } else { "sysv_amd64" };
    let arg_slots: &[u8] = if pe {
        &WIN64_ARG_SLOTS
    } else {
        &SYSV_ARG_SLOTS
    };

    let mut parameters = Vec::new();
    let mut conflicts = Vec::new();

    for (idx, param) in spec.params.iter().enumerate() {
        let Some(&reg_slot) = arg_slots.get(idx) else {
            break;
        };
        let slot_num = (idx + 1) as u32;
        let reg_name = display::slot(super::Slot(reg_slot));
        parameters.push(ImportedParamSig {
            slot: slot_num,
            register: reg_name.into(),
            name: param.name.into(),
            declared_type: param.declared_type.into(),
        });

        // Strict fail-closed conflict rule:
        // Only flag when the imported param expects a pointer AND the observed
        // argument is a proven non-zero integer constant (0 == NULL is allowed)
        // or a proven 32-bit Word32 expression. Never overwrite observed evidence.
        if param.expects_pointer
            && let Some(obs) = observed_args.iter().find(|o| o.slot == slot_num)
        {
            let is_nonzero_int = matches!(obs.constant_value, Some(v) if v != 0);
            let is_word32 = obs.observed_type == "word32";
            if is_nonzero_int || is_word32 {
                conflicts.push(TypeConflict {
                    kind: "imported_vs_observed_mismatch".into(),
                    sites: vec![call_site],
                    detail: format!(
                        "Imported {} expects {} for param #{} ({}), but observed argument is {}",
                        spec.name, param.declared_type, slot_num, param.name, obs.observed_type
                    ),
                });
            }
        }
    }

    ImportedCallSignature {
        call_site,
        target_va,
        import_name: spec.name.into(),
        library,
        provenance: "imported".into(),
        abi: abi_name.into(),
        parameters,
        return_type: spec.return_type.into(),
        variadic: spec.variadic,
        observed_args,
        conflicts,
    }
}

/// Collect imported API call signatures and compare them against observed call arguments.
pub fn collect_imported_signatures(
    report: &Report,
    image: Option<&Image>,
    pe: bool,
) -> Vec<ImportedCallSignature> {
    let arg_slots: &[u8] = if pe {
        &WIN64_ARG_SLOTS
    } else {
        &SYSV_ARG_SLOTS
    };

    let imports: Vec<ImportEntry> = image
        .and_then(|img| img.symbols_report().ok())
        .map(|sr| sr.imports)
        .unwrap_or_default();

    let mut by_thunk: BTreeMap<u64, &ImportEntry> = BTreeMap::new();
    let mut by_slot: BTreeMap<u64, &ImportEntry> = BTreeMap::new();
    let mut by_name: BTreeMap<String, &ImportEntry> = BTreeMap::new();
    for imp in &imports {
        if let Some(tva) = imp.thunk_va {
            by_thunk.insert(tva, imp);
        }
        if imp.slot_va != 0 {
            by_slot.insert(imp.slot_va, imp);
        }
        if let Some(ref name) = imp.name {
            by_name.insert(normalize_import_name(name).to_owned(), imp);
        }
    }

    let mut out = Vec::new();
    let mut seen_sites = BTreeSet::new();

    // 1. Preferred path when closed SSA `Flow::Ready` is available.
    if let Flow::Ready(program) = &report.flow {
        let mut def_map: BTreeMap<usize, &Op<Use>> = BTreeMap::new();
        let mut binding_types: BTreeMap<usize, Type> = BTreeMap::new();
        for node in &program.nodes {
            for phi in &node.phis {
                binding_types.insert(phi.output.id, phi.output.ty);
            }
            for assign in &node.body {
                def_map.insert(assign.output.id, &assign.expr);
                binding_types.insert(assign.output.id, assign.output.ty);
            }
        }

        for node in &program.nodes {
            for assign in &node.body {
                let Op::AbiCall {
                    target,
                    args,
                    provenance: CallProvenance::ExternalAbiImport,
                    import_name,
                    fp_args,
                    ..
                } = &assign.expr
                else {
                    continue;
                };
                let raw_name = import_name.as_ref().map(|s| s.as_str()).or_else(|| {
                    by_thunk
                        .get(target)
                        .or_else(|| by_slot.get(target))
                        .and_then(|e| e.name.as_deref())
                });
                let Some(raw_name) = raw_name else {
                    continue;
                };
                let Some(spec) = lookup_api_sig(raw_name) else {
                    continue;
                };
                let library = by_thunk
                    .get(target)
                    .or_else(|| by_slot.get(target))
                    .or_else(|| by_name.get(spec.name))
                    .and_then(|e| e.library.clone());

                let mut observed_args = Vec::new();
                for (idx, _param) in spec.params.iter().enumerate() {
                    if idx < 8 && (fp_args & (1u8 << idx)) != 0 {
                        continue;
                    }
                    let Some(&reg_slot) = arg_slots.get(idx) else {
                        break;
                    };
                    let reg_name = display::slot(super::Slot(reg_slot));
                    observed_args.push(observed_from_ssa_use(
                        (idx + 1) as u32,
                        reg_name,
                        args.get(idx).copied().flatten(),
                        &def_map,
                        &binding_types,
                        report,
                        image,
                    ));
                }

                let call_site = assign.source.va;
                seen_sites.insert(call_site);
                out.push(build_signature_record(
                    call_site,
                    *target,
                    spec,
                    library,
                    pe,
                    observed_args,
                ));
            }
        }
    }

    // 2. Fallback path for `Flow::Partial` (or any imported call inside `root` not emitted in SSA).
    // Scans only instructions owned by `report.graph.root`, skipping PLT thunk stubs.
    for block in &report.graph.blocks {
        if by_thunk.contains_key(&block.start) {
            continue;
        }
        let trace_calls: BTreeMap<u64, (u64, Option<String>)> = report
            .traces
            .get(&block.start)
            .map(|t| {
                t.steps
                    .iter()
                    .filter_map(|s| match s.raw {
                        Op::DirectCall(target) => Some((s.source.va, (target, None))),
                        Op::ImportCallSlot {
                            slot_va,
                            import_name,
                        }
                        | Op::ImportTailSlot {
                            slot_va,
                            import_name,
                        } => Some((
                            s.source.va,
                            (slot_va, Some(import_name.as_str().to_owned())),
                        )),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();

        for (&va, line) in report.graph.lines.range(block.start..=block.last) {
            if seen_sites.contains(&va) || !line.owners.contains(&report.graph.root) {
                continue;
            }
            let (target_va, matched_entry, trace_name) =
                if let Some((tva, tname)) = trace_calls.get(&va) {
                    let entry = by_thunk.get(tva).or_else(|| by_slot.get(tva)).copied();
                    (*tva, entry, tname.as_deref())
                } else {
                    let ins = Decoder::with_ip(64, &line.bytes, va, DecoderOptions::NONE).decode();
                    if ins.is_invalid() || ins.len() != line.bytes.len() {
                        continue;
                    }
                    match ins.code() {
                        Code::Call_rel32_64 | Code::Jmp_rel32_64 => {
                            let tva = ins.near_branch_target();
                            let Some(&entry) = by_thunk.get(&tva) else {
                                continue;
                            };
                            (tva, Some(entry), None)
                        }
                        Code::Call_rm64 | Code::Jmp_rm64
                            if ins.memory_base() == Register::RIP
                                && ins.memory_index() == Register::None =>
                        {
                            let slot_va = ins.ip_rel_memory_address();
                            let Some(&entry) = by_slot.get(&slot_va) else {
                                continue;
                            };
                            (slot_va, Some(entry), None)
                        }
                        _ => continue,
                    }
                };

            let raw_name = trace_name.or_else(|| matched_entry.and_then(|e| e.name.as_deref()));
            let Some(raw_name) = raw_name else {
                continue;
            };
            // Verify the call target is actually a known external import (never internal/stripped).
            let is_verified_import = matched_entry.is_some()
                || trace_name.is_some()
                || report.graph.outgoing(va).any(|e| {
                    e.kind == Kind::Call
                        && e.to == Some(target_va)
                        && by_thunk.contains_key(&target_va)
                });
            if !is_verified_import {
                continue;
            }
            let Some(spec) = lookup_api_sig(raw_name) else {
                continue;
            };
            let library = matched_entry
                .or_else(|| by_name.get(spec.name).copied())
                .and_then(|e| e.library.clone());

            let mut observed_args = Vec::new();
            for (idx, _param) in spec.params.iter().enumerate() {
                let Some(&reg_slot) = arg_slots.get(idx) else {
                    break;
                };
                let reg_name = display::slot(super::Slot(reg_slot));
                observed_args.push(observed_from_block_scan(
                    (idx + 1) as u32,
                    reg_slot,
                    reg_name,
                    block.start,
                    va,
                    report,
                    image,
                ));
            }

            seen_sites.insert(va);
            out.push(build_signature_record(
                va,
                target_va,
                spec,
                library,
                pe,
                observed_args,
            ));
        }
    }

    out.sort_by_key(|s| (s.call_site, s.target_va));
    out
}
