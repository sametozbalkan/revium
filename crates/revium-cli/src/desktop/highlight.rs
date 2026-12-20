use super::{GOLD, MUTED, PAPER, TEAL};
use eframe::egui::text::LayoutJob;
use eframe::egui::{FontId, TextFormat};

pub(super) fn code(text: &str) -> eframe::egui::text::LayoutJob {
    let mut job = LayoutJob::default();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let (end, color) = if bytes[i].is_ascii_whitespace() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            (j, PAPER)
        } else if rest.starts_with(b"//") {
            let end = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
            (end, MUTED)
        } else if rest.starts_with(b"/*") {
            let end = text[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| i + 2 + n + 2);
            (end, MUTED)
        } else if matches!(bytes[i], b'"' | b'\'') {
            (scan_quoted(text, i, bytes[i]), GOLD)
        } else if bytes[i].is_ascii_digit() {
            (scan_number(bytes, i), GOLD)
        } else if is_ident_start(bytes[i]) {
            let mut j = i + 1;
            while j < bytes.len() && is_ident_continue(bytes[j]) {
                j += 1;
            }
            let color = if is_keyword_or_type(&text[i..j]) || is_builtin_helper(&text[i..j]) {
                TEAL
            } else {
                PAPER
            };
            (j, color)
        } else {
            let op = operator_len(rest);
            if op > 0 {
                (i + op, MUTED)
            } else {
                let Some(ch) = text[i..].chars().next() else {
                    break;
                };
                (i + ch.len_utf8(), PAPER)
            }
        };
        debug_assert!(end > i);
        job.append(
            &text[i..end],
            0.0,
            TextFormat::simple(FontId::monospace(14.), color),
        );
        i = end;
    }
    job
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_keyword_or_type(ident: &str) -> bool {
    matches!(
        ident,
        "if" | "else"
            | "switch"
            | "case"
            | "default"
            | "while"
            | "for"
            | "do"
            | "loop"
            | "break"
            | "continue"
            | "return"
            | "goto"
            | "call"
            | "const"
            | "static"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "sizeof"
            | "true"
            | "false"
            | "bool"
            | "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "signed"
            | "unsigned"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "intptr_t"
            | "uintptr_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
    )
}

fn is_builtin_helper(ident: &str) -> bool {
    matches!(
        ident,
        "rotate_left32"
            | "rotate_right32"
            | "mul_wide32"
            | "upper32"
            | "select32"
            | "read_byte"
            | "div32"
    )
}

fn scan_quoted(text: &str, start: usize, quote: u8) -> usize {
    let bytes = text.as_bytes();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                i += 1;
                if let Some(ch) = text[i..].chars().next() {
                    i += ch.len_utf8();
                }
            }
            b if b == quote => return i + 1,
            b'\n' => return i,
            _ => match text[i..].chars().next() {
                Some(ch) => i += ch.len_utf8(),
                None => break,
            },
        }
    }
    bytes.len()
}

fn scan_number(bytes: &[u8], start: usize) -> usize {
    if bytes[start] == b'0'
        && matches!(bytes.get(start + 1), Some(b'x' | b'X'))
        && bytes.get(start + 2).is_some_and(u8::is_ascii_hexdigit)
    {
        let mut i = start + 3;
        while i < bytes.len() && bytes[i].is_ascii_hexdigit() {
            i += 1;
        }
        return i + int_suffix_len(&bytes[i..]);
    }
    if bytes[start] == b'0'
        && matches!(bytes.get(start + 1), Some(b'b' | b'B'))
        && matches!(bytes.get(start + 2), Some(b'0' | b'1'))
    {
        let mut i = start + 3;
        while i < bytes.len() && matches!(bytes[i], b'0' | b'1') {
            i += 1;
        }
        return i + int_suffix_len(&bytes[i..]);
    }
    let mut i = start + 1;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i + int_suffix_len(&bytes[i..])
}

fn int_suffix_len(rest: &[u8]) -> usize {
    let len = match rest {
        [b'u' | b'U', b'l' | b'L', b'l' | b'L', ..]
        | [b'l' | b'L', b'l' | b'L', b'u' | b'U', ..] => 3,
        [b'u' | b'U', b'l' | b'L', ..]
        | [b'l' | b'L', b'u' | b'U', ..]
        | [b'l' | b'L', b'l' | b'L', ..] => 2,
        [b'u' | b'U' | b'l' | b'L', ..] => 1,
        _ => 0,
    };
    if len > 0 && rest.get(len).is_some_and(|&b| is_ident_continue(b)) {
        0
    } else {
        len
    }
}

fn operator_len(rest: &[u8]) -> usize {
    match rest {
        [b'<', b'<', b'=', ..] | [b'>', b'>', b'=', ..] => 3,
        [b'=', b'=', ..]
        | [b'!', b'=', ..]
        | [b'<', b'=', ..]
        | [b'>', b'=', ..]
        | [b'<', b'<', ..]
        | [b'>', b'>', ..]
        | [b'&', b'&', ..]
        | [b'|', b'|', ..]
        | [b'-', b'>', ..]
        | [
            b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^',
            b'=',
            ..,
        ]
        | [b'+', b'+', ..]
        | [b'-', b'-', ..] => 2,
        [
            b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^' | b'~' | b'!' | b'<' | b'>'
            | b'=' | b'?' | b':' | b'(' | b')' | b'[' | b']' | b'{' | b'}' | b',' | b';' | b'.',
            ..,
        ] => 1,
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_contiguous_mono(job: &LayoutJob, expected: &str) {
        assert_eq!(job.text, expected);
        let mut pos = 0;
        for section in &job.sections {
            assert_eq!(section.byte_range.start, pos);
            assert!(section.byte_range.end > section.byte_range.start);
            assert_eq!(section.format.font_id, FontId::monospace(14.));
            pos = section.byte_range.end;
        }
        assert_eq!(pos, expected.len());
    }

    #[test]
    fn highlights_c_arithmetic_tokens_with_mono_font() {
        let src = "if ((bool)(arg1 != 0u)) { uint32_t value2 = (uint32_t)((uintptr_t)arg1 + 0x10u) ^ 42ULL; } // wrap λ";
        let job = code(src);
        assert_contiguous_mono(&job, src);

        let color_of = |token: &str| {
            job.sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == token)
                .map(|s| s.format.color)
                .unwrap_or_else(|| panic!("missing token {token:?}"))
        };

        assert_eq!(color_of("if"), TEAL);
        assert_eq!(color_of("bool"), TEAL);
        assert_eq!(color_of("uint32_t"), TEAL);
        assert_eq!(color_of("uintptr_t"), TEAL);
        assert_eq!(color_of("arg1"), PAPER);
        assert_eq!(color_of("value2"), PAPER);
        assert_eq!(color_of("0u"), GOLD);
        assert_eq!(color_of("0x10u"), GOLD);
        assert_eq!(color_of("42ULL"), GOLD);
        assert_eq!(color_of("!="), MUTED);
        assert_eq!(color_of("+"), MUTED);
        assert_eq!(color_of("^"), MUTED);
        assert_eq!(color_of("// wrap λ"), MUTED);

        assert_ne!(color_of("uint32_t"), color_of("arg1"));
        assert_ne!(color_of("arg1"), color_of("0x10u"));
        assert_ne!(color_of("0x10u"), color_of("+"));
        assert_ne!(color_of("if"), color_of("// wrap λ"));
        assert_ne!(color_of("value2"), color_of("// wrap λ"));
    }

    #[test]
    fn preserves_unicode_unknown_chars_and_unterminated_tokens() {
        let samples = [
            "",
            "/* block */ arg1 · value2 @ $ ` ~ 🚀 /* unterminated 日本語",
            "\"str \\\"esc\\\"\" + 'x' + 0x + /*/",
        ];
        for sample in samples {
            let job = code(sample);
            assert_contiguous_mono(&job, sample);
        }

        let job = code(samples[1]);
        assert_eq!(
            job.sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == "/* block */")
                .map(|s| s.format.color),
            Some(MUTED)
        );
        assert_eq!(
            job.sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == "arg1")
                .map(|s| s.format.color),
            Some(PAPER)
        );
    }

    #[test]
    fn highlights_r49_types_and_helper_intrinsics() {
        let src = concat!(
            "uint64_t value1 = mul_wide32(arg1, arg2);\n",
            "uint32_t value2 = upper32(value1);\n",
            "uint32_t value3 = rotate_left32(value2, 5u) ^ rotate_right32(value2, 3u);\n",
            "uint32_t value4 = select32(test0, read_byte(arg1, 0u), div32(value3, 7u));\n",
            "uint32_t my_div32 = div32_extra + uint64_t_val;",
        );
        let job = code(src);
        assert_contiguous_mono(&job, src);

        let color_of = |token: &str| {
            job.sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == token)
                .map(|s| s.format.color)
                .unwrap_or_else(|| panic!("missing token {token:?}"))
        };

        for token in [
            "uint64_t",
            "rotate_left32",
            "rotate_right32",
            "mul_wide32",
            "upper32",
            "select32",
            "read_byte",
            "div32",
        ] {
            assert_eq!(color_of(token), TEAL, "expected TEAL for {token}");
        }

        for ident in [
            "value1",
            "value2",
            "value3",
            "value4",
            "arg1",
            "arg2",
            "test0",
            "my_div32",
            "div32_extra",
            "uint64_t_val",
        ] {
            assert_eq!(color_of(ident), PAPER, "expected PAPER for {ident}");
        }

        for literal in ["5u", "3u", "0u", "7u"] {
            assert_eq!(color_of(literal), GOLD, "expected GOLD for {literal}");
        }
    }
}
