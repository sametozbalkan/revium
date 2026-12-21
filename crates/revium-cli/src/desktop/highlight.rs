use super::{GOLD, MUTED, PAPER, TEAL};
use eframe::egui::text::LayoutJob;
use eframe::egui::{Color32, FontId, Stroke, TextFormat};

const DEF_BG: Color32 = Color32::from_rgb(92, 64, 24);
const DEF_FG: Color32 = Color32::from_rgb(255, 226, 168);
const USE_BG: Color32 = Color32::from_rgb(22, 92, 102);
const USE_FG: Color32 = Color32::from_rgb(228, 250, 248);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdentRole {
    Def,
    Use,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct IdentHit<'a> {
    pub name: &'a str,
    pub start: usize,
    pub end: usize,
    pub char_start: usize,
    pub char_end: usize,
    pub role: IdentRole,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TokenKind {
    Whitespace,
    Comment,
    Literal,
    Keyword,
    Type,
    UncertainType,
    Builtin,
    Identifier,
    Operator,
    Other,
}

#[derive(Clone, Copy, Debug)]
struct Token {
    start: usize,
    end: usize,
    kind: TokenKind,
    in_cast: bool,
    role: Option<IdentRole>,
}

#[cfg(test)]
fn code(text: &str) -> LayoutJob {
    code_with_selection(text, None)
}

pub(super) fn code_with_selection(text: &str, selected_ident: Option<&str>) -> LayoutJob {
    let tokens = tokenize(text);
    let mut job = LayoutJob::default();
    for tok in tokens {
        let slice = &text[tok.start..tok.end];
        let mut format = TextFormat::simple(FontId::monospace(14.), token_color(tok));
        if let (Some(target), Some(role)) = (selected_ident, tok.role)
            && slice == target
        {
            match role {
                IdentRole::Def => {
                    format.color = DEF_FG;
                    format.background = DEF_BG;
                    format.underline = Stroke::new(1.5_f32, GOLD);
                }
                IdentRole::Use => {
                    format.color = USE_FG;
                    format.background = USE_BG;
                }
            }
        }
        job.append(slice, 0.0, format);
    }
    job
}

pub(super) fn ident_hits(text: &str) -> Vec<IdentHit<'_>> {
    let tokens = tokenize(text);
    let mut hits = Vec::new();
    let mut byte_pos = 0;
    let mut char_pos = 0;
    for tok in tokens {
        let Some(role) = tok.role else {
            continue;
        };
        char_pos += text[byte_pos..tok.start].chars().count();
        let char_start = char_pos;
        let name = &text[tok.start..tok.end];
        char_pos += name.chars().count();
        byte_pos = tok.end;
        hits.push(IdentHit {
            name,
            start: tok.start,
            end: tok.end,
            char_start,
            char_end: char_pos,
            role,
        });
    }
    hits
}

#[cfg(test)]
fn ident_at_byte(text: &str, byte_index: usize) -> Option<IdentHit<'_>> {
    if byte_index >= text.len() {
        return None;
    }
    ident_hits(text)
        .into_iter()
        .find(|hit| hit.start <= byte_index && byte_index < hit.end)
}

fn token_color(tok: Token) -> Color32 {
    if tok.in_cast {
        return TEAL;
    }
    match tok.kind {
        TokenKind::Whitespace | TokenKind::Identifier | TokenKind::Other => PAPER,
        TokenKind::Comment | TokenKind::Operator => MUTED,
        TokenKind::Literal | TokenKind::UncertainType => GOLD,
        TokenKind::Keyword | TokenKind::Type | TokenKind::Builtin => TEAL,
    }
}

fn tokenize(text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let rest = &bytes[i..];
        let (end, kind) = if bytes[i].is_ascii_whitespace() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            (j, TokenKind::Whitespace)
        } else if rest.starts_with(b"//") {
            let end = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
            (end, TokenKind::Comment)
        } else if rest.starts_with(b"/*") {
            let end = text[i + 2..]
                .find("*/")
                .map_or(bytes.len(), |n| i + 2 + n + 2);
            (end, TokenKind::Comment)
        } else if matches!(bytes[i], b'"' | b'\'') {
            (scan_quoted(text, i, bytes[i]), TokenKind::Literal)
        } else if bytes[i].is_ascii_digit() {
            (scan_number(bytes, i), TokenKind::Literal)
        } else if is_ident_start(bytes[i]) {
            let mut j = i + 1;
            while j < bytes.len() && is_ident_continue(bytes[j]) {
                j += 1;
            }
            let ident = &text[i..j];
            let kind = if is_type(ident) {
                TokenKind::Type
            } else if is_keyword(ident) {
                TokenKind::Keyword
            } else if is_builtin_helper(ident) {
                TokenKind::Builtin
            } else {
                TokenKind::Identifier
            };
            (j, kind)
        } else {
            let op = operator_len(rest);
            if op > 0 {
                (i + op, TokenKind::Operator)
            } else {
                let Some(ch) = text[i..].chars().next() else {
                    break;
                };
                (i + ch.len_utf8(), TokenKind::Other)
            }
        };
        debug_assert!(end > i);
        tokens.push(Token {
            start: i,
            end,
            kind,
            in_cast: false,
            role: None,
        });
        i = end;
    }

    classify_uncertain_types(text, &mut tokens);
    mark_casts(text, &mut tokens);
    classify_identifiers(text, &mut tokens);
    tokens
}

fn non_ws_indices(tokens: &[Token]) -> Vec<usize> {
    tokens
        .iter()
        .enumerate()
        .filter_map(|(idx, tok)| {
            (!matches!(tok.kind, TokenKind::Whitespace | TokenKind::Comment)).then_some(idx)
        })
        .collect()
}

fn classify_uncertain_types(text: &str, tokens: &mut [Token]) {
    let visible = non_ws_indices(tokens);
    for (pos, &idx) in visible.iter().enumerate() {
        let tok = tokens[idx];
        if tok.kind != TokenKind::Identifier || &text[tok.start..tok.end] != "unknown" {
            continue;
        }
        let next = visible.get(pos + 1).map(|&n| tokens[n]);
        let prev = pos.checked_sub(1).map(|p| tokens[visible[p]]);
        let starts_signature = prev.is_none()
            && next.is_some_and(|n| n.kind == TokenKind::Identifier)
            && visible
                .get(pos + 2)
                .is_some_and(|&n2| &text[tokens[n2].start..tokens[n2].end] == "(");
        let in_cast_like = prev.is_some_and(|p| &text[p.start..p.end] == "(")
            && next.is_some_and(|n| &text[n.start..n.end] == ")");
        if starts_signature || in_cast_like {
            tokens[idx].kind = TokenKind::UncertainType;
        }
    }
}

fn mark_casts(text: &str, tokens: &mut [Token]) {
    let visible = non_ws_indices(tokens);
    let mut pos = 0;
    while pos < visible.len() {
        let open_idx = visible[pos];
        if tokens[open_idx].kind != TokenKind::Operator
            || &text[tokens[open_idx].start..tokens[open_idx].end] != "("
        {
            pos += 1;
            continue;
        }
        let prev = pos.checked_sub(1).map(|p| tokens[visible[p]]);
        let blocked_prev = prev.is_some_and(|p| {
            matches!(p.kind, TokenKind::Identifier | TokenKind::Builtin)
                || (p.kind == TokenKind::Keyword && &text[p.start..p.end] == "sizeof")
        });
        if blocked_prev {
            pos += 1;
            continue;
        }
        let mut cursor = pos + 1;
        let mut saw_type = false;
        let mut valid_cast = true;
        while cursor < visible.len() {
            let tok = tokens[visible[cursor]];
            let s = &text[tok.start..tok.end];
            if tok.kind == TokenKind::Operator && s == ")" {
                break;
            }
            if matches!(tok.kind, TokenKind::Type | TokenKind::UncertainType) {
                saw_type = true;
            } else if (tok.kind == TokenKind::Keyword
                && matches!(
                    s,
                    "const" | "volatile" | "struct" | "union" | "enum" | "signed" | "unsigned"
                ))
                || (tok.kind == TokenKind::Operator && s == "*")
            {
                // Valid cast qualifier or pointer indirection.
            } else {
                valid_cast = false;
                break;
            }
            cursor += 1;
        }
        if !valid_cast || !saw_type || cursor >= visible.len() {
            pos += 1;
            continue;
        }
        let close_tok = tokens[visible[cursor]];
        if close_tok.kind != TokenKind::Operator || &text[close_tok.start..close_tok.end] != ")" {
            pos += 1;
            continue;
        }
        let after = visible.get(cursor + 1).map(|&idx| tokens[idx]);
        let starts_operand = after.is_some_and(|a| {
            let s = &text[a.start..a.end];
            matches!(
                a.kind,
                TokenKind::Identifier | TokenKind::Literal | TokenKind::Builtin
            ) || (a.kind == TokenKind::Operator
                && matches!(s, "(" | "!" | "~" | "-" | "+" | "*" | "&"))
                || (a.kind == TokenKind::Keyword && matches!(s, "true" | "false" | "sizeof"))
        });
        if starts_operand {
            for &vis_idx in &visible[pos..=cursor] {
                if tokens[vis_idx].kind != TokenKind::UncertainType {
                    tokens[vis_idx].in_cast = true;
                }
            }
            pos = cursor + 1;
        } else {
            pos += 1;
        }
    }
}

fn classify_identifiers(text: &str, tokens: &mut [Token]) {
    let visible = non_ws_indices(tokens);
    let mut saw_question = false;
    for (pos, &idx) in visible.iter().enumerate() {
        let tok = tokens[idx];
        let s = &text[tok.start..tok.end];
        if tok.kind == TokenKind::Operator {
            if s == "?" {
                saw_question = true;
            } else if s == ";" || s == ":" {
                saw_question = false;
            }
        }
        if tok.kind != TokenKind::Identifier {
            continue;
        }
        let prev = pos.checked_sub(1).map(|p| tokens[visible[p]]);
        let next = visible.get(pos + 1).map(|&n| tokens[n]);
        let next_text = next.map(|n| &text[n.start..n.end]);
        let prev_text = prev.map(|p| &text[p.start..p.end]);

        // Exclude function declarations / calls (`name(...)`).
        if next.is_some_and(|n| n.kind == TokenKind::Operator) && next_text == Some("(") {
            continue;
        }
        // Exclude goto targets (`goto block_1000;`) and labels (`block_1000:` / `phi(block_1000: v)`).
        if prev.is_some_and(|p| p.kind == TokenKind::Keyword) && prev_text == Some("goto") {
            continue;
        }
        if next.is_some_and(|n| n.kind == TokenKind::Operator)
            && next_text == Some(":")
            && !saw_question
        {
            continue;
        }

        let is_assign_lhs = next.is_some_and(|n| n.kind == TokenKind::Operator)
            && matches!(
                next_text,
                Some("=" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | "<<=" | ">>=")
            );

        let preceded_by_decl_type = preceded_by_type(text, tokens, &visible, pos);
        let is_uninit_or_param_decl =
            preceded_by_decl_type && matches!(next_text, Some(";" | "," | ")"));

        tokens[idx].role = Some(if is_assign_lhs || is_uninit_or_param_decl {
            IdentRole::Def
        } else {
            IdentRole::Use
        });
    }
}

fn preceded_by_type(text: &str, tokens: &[Token], visible: &[usize], pos: usize) -> bool {
    let Some(mut p) = pos.checked_sub(1) else {
        return false;
    };
    while tokens[visible[p]].kind == TokenKind::Operator
        && &text[tokens[visible[p]].start..tokens[visible[p]].end] == "*"
    {
        if tokens[visible[p]].in_cast {
            return false;
        }
        let Some(prev) = p.checked_sub(1) else {
            return false;
        };
        p = prev;
    }
    let tok = tokens[visible[p]];
    !tok.in_cast && matches!(tok.kind, TokenKind::Type | TokenKind::UncertainType)
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_keyword(ident: &str) -> bool {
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
            | "volatile"
            | "static"
            | "struct"
            | "union"
            | "enum"
            | "typedef"
            | "sizeof"
            | "true"
            | "false"
    )
}

fn is_type(ident: &str) -> bool {
    matches!(
        ident,
        "bool"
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
            | "select64"
            | "read_byte"
            | "read_le8"
            | "read_le16"
            | "read_le32"
            | "read_le64"
            | "read_u8"
            | "read_u16"
            | "read_u32"
            | "store_le8"
            | "store_le16"
            | "store_le32"
            | "store_le64"
            | "sign_extend_i8"
            | "sign_extend_i16"
            | "sign_extend_i32"
            | "zero_extend_u8"
            | "zero_extend_u16"
            | "zero_extend_u32"
            | "div32"
            | "sdiv32"
            | "rem32"
            | "srem32"
            | "sar32"
            | "phi"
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

    #[test]
    fn highlights_int32_casts_and_extended_helpers_without_selecting_types() {
        let src =
            "bool test1 = ((int32_t)arg1 <= (int32_t)sign_extend_i16(read_le16(base + 0x2u)));";
        let job = code(src);
        assert_contiguous_mono(&job, src);

        // Outer grouping parens stay MUTED; cast parens and int32_t take TEAL.
        let cast_open = src.find("(int32_t)").unwrap();
        let cast_close = cast_open + "(int32_t)".len() - 1;
        let outer_open = cast_open - 1;
        let section_at = |byte: usize| {
            job.sections
                .iter()
                .find(|s| s.byte_range.start == byte)
                .unwrap_or_else(|| panic!("missing section at {byte}"))
        };
        assert_eq!(section_at(outer_open).format.color, MUTED);
        assert_eq!(section_at(cast_open).format.color, TEAL);
        assert_eq!(section_at(cast_open + 1).format.color, TEAL);
        assert_eq!(section_at(cast_close).format.color, TEAL);

        for helper in ["sign_extend_i16", "read_le16"] {
            let color = job
                .sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == helper)
                .map(|s| s.format.color);
            assert_eq!(color, Some(TEAL), "expected TEAL for {helper}");
        }

        // `int32_t` inside cast is not a variable; `arg1` after `(int32_t)` is a Use, not a Def.
        let hits = ident_hits(src);
        let summary: Vec<_> = hits.iter().map(|h| (h.name, h.role)).collect();
        assert_eq!(
            summary,
            vec![
                ("test1", IdentRole::Def),
                ("arg1", IdentRole::Use),
                ("base", IdentRole::Use),
            ]
        );
        assert!(ident_at_byte(src, cast_open + 2).is_none());
    }

    #[test]
    fn highlights_selected_identifier_definitions_and_uses_distinctly() {
        let src = "value5 = ((int32_t)value5 < (int32_t)arg1) ? value5 : arg1; // value5";
        let job = code_with_selection(src, Some("value5"));
        assert_contiguous_mono(&job, src);

        let matching: Vec<_> = job
            .sections
            .iter()
            .filter(|s| &job.text[s.byte_range.clone()] == "value5")
            .collect();
        assert_eq!(matching.len(), 3);

        // First occurrence is the assignment LHS (Def): warm pill + gold underline.
        assert_eq!(matching[0].format.color, DEF_FG);
        assert_eq!(matching[0].format.background, DEF_BG);
        assert_eq!(matching[0].format.underline.color, GOLD);

        // Second and third occurrences are Uses: cool pill without underline.
        for used in &matching[1..] {
            assert_eq!(used.format.color, USE_FG);
            assert_eq!(used.format.background, USE_BG);
            assert_eq!(used.format.underline, Stroke::NONE);
        }

        // Unselected identifiers and comments keep normal syntax formatting.
        let arg1 = job
            .sections
            .iter()
            .find(|s| &job.text[s.byte_range.clone()] == "arg1")
            .unwrap();
        assert_eq!(arg1.format.color, PAPER);
        assert_eq!(arg1.format.background, Color32::TRANSPARENT);

        let comment = job
            .sections
            .iter()
            .find(|s| &job.text[s.byte_range.clone()] == "// value5")
            .unwrap();
        assert_eq!(comment.format.color, MUTED);
        assert_eq!(comment.format.background, Color32::TRANSPARENT);
    }

    #[test]
    fn classifies_signatures_decls_phis_labels_and_unicode_comments() {
        let sig = "unknown sub_1000(uint32_t parcel_count, const uint8_t *buf) {";
        let sig_job = code(sig);
        assert_contiguous_mono(&sig_job, sig);
        assert_eq!(
            sig_job
                .sections
                .iter()
                .find(|s| &sig_job.text[s.byte_range.clone()] == "unknown")
                .map(|s| s.format.color),
            Some(GOLD)
        );
        let sig_hits: Vec<_> = ident_hits(sig).iter().map(|h| (h.name, h.role)).collect();
        assert_eq!(
            sig_hits,
            vec![("parcel_count", IdentRole::Def), ("buf", IdentRole::Def),]
        );

        let phi_row = "uint32_t value5 = phi(block_1000: value1, block_1010: value2); // λ value1";
        let phi_hits: Vec<_> = ident_hits(phi_row)
            .iter()
            .map(|h| (h.name, h.role))
            .collect();
        assert_eq!(
            phi_hits,
            vec![
                ("value5", IdentRole::Def),
                ("value1", IdentRole::Use),
                ("value2", IdentRole::Use),
            ]
        );

        assert!(ident_hits("block_1000:").is_empty());
        assert!(ident_hits("goto block_1000;").is_empty());
        assert_eq!(
            ident_hits("uint32_t value5;")
                .iter()
                .map(|h| (h.name, h.role))
                .collect::<Vec<_>>(),
            vec![("value5", IdentRole::Def)]
        );
    }

    #[test]
    fn distinguishes_casts_from_sizeof_and_covers_r412_helpers() {
        let src = concat!(
            "uint32_t n = sizeof(int32_t) + (int32_t)0x80000000u;\n",
            "uint32_t v = read_u32(read_le8(p) + zero_extend_u8(x) + zero_extend_u16(y));\n",
            "store_le32(p + 0x4u, sign_extend_i8(v) ^ sign_extend_i32(read_le32(p)));",
        );
        let job = code(src);
        assert_contiguous_mono(&job, src);

        let sizeof_open = src.find("sizeof(").unwrap() + "sizeof".len();
        let cast_open = src.find("(int32_t)0x80000000u").unwrap();
        let section_at = |byte: usize| {
            job.sections
                .iter()
                .find(|s| s.byte_range.start == byte)
                .unwrap_or_else(|| panic!("missing section at {byte}"))
        };
        // `sizeof(int32_t)` keeps grouping parens MUTED; `(int32_t)0x80000000u` styles cast TEAL.
        assert_eq!(section_at(sizeof_open).format.color, MUTED);
        assert_eq!(section_at(cast_open).format.color, TEAL);
        assert_eq!(section_at(cast_open + 1).format.color, TEAL);
        assert_eq!(section_at(cast_open + "(int32_t)".len()).format.color, GOLD);

        for helper in [
            "read_u32",
            "read_le8",
            "read_le32",
            "zero_extend_u8",
            "zero_extend_u16",
            "sign_extend_i8",
            "sign_extend_i32",
            "store_le32",
        ] {
            let color = job
                .sections
                .iter()
                .find(|s| &job.text[s.byte_range.clone()] == helper)
                .map(|s| s.format.color);
            assert_eq!(color, Some(TEAL), "expected TEAL for {helper}");
        }
    }
}
