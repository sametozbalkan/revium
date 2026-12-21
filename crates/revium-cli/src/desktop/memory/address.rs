//! Compact address-components view for a selected memory access.
//! Displays decoded operand parts without inferring extents or runtime values.
use super::super::*;
use revium_analysis::semantics::AddressParts;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct AddressChip {
    pub label: &'static str,
    pub value: String,
    pub tone: Color32,
}

pub(super) fn format_signed_disp(displacement: i64) -> String {
    if displacement < 0 {
        format!("-{:#x}", displacement.unsigned_abs())
    } else {
        format!("+{displacement:#x}")
    }
}

pub(super) fn address_chips(parts: &AddressParts) -> Vec<AddressChip> {
    let segment = parts.segment.as_deref().filter(|s| !s.is_empty());
    let base = parts.base.as_deref().filter(|s| !s.is_empty());
    let index = parts.index.as_deref().filter(|s| !s.is_empty());
    let mut chips = Vec::with_capacity(6);

    if let Some(seg) = segment {
        chips.push(AddressChip {
            label: "SEG",
            value: seg.to_owned(),
            tone: TEAL,
        });
    }
    if let Some(base) = base {
        chips.push(AddressChip {
            label: "BASE",
            value: base.to_owned(),
            tone: PAPER,
        });
    }
    if let Some(idx) = index {
        chips.push(AddressChip {
            label: "INDEX",
            value: idx.to_owned(),
            tone: PAPER,
        });
        chips.push(AddressChip {
            label: "SCALE",
            value: format!("×{}", parts.scale),
            tone: TEAL,
        });
    }
    if parts.displacement != 0 || (segment.is_none() && base.is_none() && index.is_none()) {
        chips.push(AddressChip {
            label: "DISP",
            value: format_signed_disp(parts.displacement),
            tone: PAPER,
        });
    }
    if parts.bits > 0 {
        chips.push(AddressChip {
            label: "WIDTH",
            value: format!("{}-bit", parts.bits),
            tone: MUTED,
        });
    }
    chips
}

pub(super) fn format_formula(parts: &AddressParts) -> Option<String> {
    let segment = parts.segment.as_deref().filter(|s| !s.is_empty());
    let base = parts.base.as_deref().filter(|s| !s.is_empty());
    let index = parts.index.as_deref().filter(|s| !s.is_empty());
    let mut expr = String::new();

    if let Some(base) = base {
        expr.push_str(base);
    }
    if let Some(idx) = index {
        if !expr.is_empty() {
            expr.push_str(" + ");
        }
        expr.push_str(idx);
        if parts.scale > 1 {
            expr.push_str(&format!("*{}", parts.scale));
        }
    }
    if parts.displacement != 0 {
        if expr.is_empty() {
            expr.push_str(&format_signed_disp(parts.displacement));
        } else if parts.displacement > 0 {
            expr.push_str(&format!(" + {:#x}", parts.displacement));
        } else {
            expr.push_str(&format!(" - {:#x}", parts.displacement.unsigned_abs()));
        }
    } else if expr.is_empty() {
        expr.push_str("0x0");
    }

    let prefix = segment.map_or_else(String::new, |seg| format!("{seg}:"));
    Some(format!("{prefix}[{expr}]"))
}

fn chip(ui: &mut Ui, item: &AddressChip, border: Color32) {
    Frame::new()
        .fill(PANEL)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(3.)
        .inner_margin(Margin::symmetric(6, 2))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 5.;
                ui.label(RichText::new(item.label).size(10.).monospace().color(MUTED));
                ui.label(mono(item.value.as_str(), item.tone));
            });
        });
}

pub(super) fn render_address_components(ui: &mut Ui, parts: Option<&AddressParts>, verified: bool) {
    if parts.is_none() && verified {
        return;
    }
    let symbolic_note = "Symbolic address only. The runtime value and extent are unknown.";
    let components_note = "Decoded operand components only. No inferred extent or runtime value.";
    let accent = if verified { ACTIVE } else { GOLD };
    let border = if verified {
        ACTIVE
    } else {
        Color32::from_rgb(96, 82, 54)
    };

    // Nested frames don't wrap as a unit in narrow layouts. Reserve one
    // line per pair and keep the whole label/value group on that line.
    if ui.available_width() < 540. {
        ui.vertical(|ui| {
            ui.spacing_mut().item_spacing.y = 1.;
            ui.horizontal_wrapped(|ui| {
                ui.label(mono("ADDRESS", MUTED))
                    .on_hover_text(components_note);
                if !verified {
                    ui.label(mono("SYMBOLIC ADDRESS", GOLD))
                        .on_hover_text(symbolic_note);
                }
            });
            if let Some(parts) = parts {
                let chips = address_chips(parts);
                let per_row = if chips.iter().any(|item| item.value.len() > 6)
                    && ui.available_width() < 310.
                {
                    1
                } else {
                    2
                };
                for row in chips.chunks(per_row) {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 4.;
                        for item in row {
                            ui.label(RichText::new(item.label).size(10.).monospace().color(MUTED));
                            ui.label(mono(item.value.as_str(), item.tone));
                        }
                    });
                }
            }
        });
        return;
    }

    let framed = Frame::new()
        .fill(INK)
        .stroke(Stroke::new(1.0_f32, border))
        .corner_radius(4.)
        .inner_margin(Margin::symmetric(9, 6))
        .show(ui, |ui| {
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.;
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.;
                    ui.label(mono("ADDRESS", MUTED))
                        .on_hover_text(components_note);
                    if !verified {
                        Frame::new()
                            .fill(Color32::from_rgb(44, 37, 25))
                            .stroke(Stroke::new(1.0_f32, GOLD))
                            .corner_radius(3.)
                            .inner_margin(Margin::symmetric(5, 1))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("SYMBOLIC ADDRESS")
                                        .size(10.)
                                        .monospace()
                                        .color(GOLD),
                                )
                                .on_hover_text(symbolic_note);
                            });
                    }
                    if let Some(parts) = parts
                        && let Some(formula) = format_formula(parts)
                    {
                        ui.label(mono(formula, TEAL)).on_hover_text(components_note);
                    }
                });
                if let Some(parts) = parts {
                    let chips = address_chips(parts);
                    if !chips.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            ui.spacing_mut().item_spacing = vec2(5., 4.);
                            for item in &chips {
                                chip(ui, item, ACTIVE);
                            }
                        });
                    }
                } else {
                    ui.colored_label(
                        MUTED,
                        "No decoded operand components. No inferred extent or runtime value.",
                    );
                }
            });
        });

    let rect = framed.response.rect;
    ui.painter().line_segment(
        [
            rect.left_top() + vec2(1., 3.),
            rect.left_bottom() + vec2(1., -3.),
        ],
        Stroke::new(2.0_f32, accent),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(
        segment: Option<&str>,
        base: Option<&str>,
        index: Option<&str>,
        scale: u32,
        displacement: i64,
        bits: u32,
    ) -> AddressParts {
        AddressParts {
            base: base.map(str::to_owned),
            index: index.map(str::to_owned),
            scale,
            displacement,
            segment: segment.map(str::to_owned),
            bits,
        }
    }

    #[test]
    fn scale_only_shown_when_index_is_present() {
        let no_index = parts(None, Some("rdi"), None, 8, 0x10, 64);
        let chips = address_chips(&no_index);
        assert!(chips.iter().any(|c| c.label == "BASE" && c.value == "rdi"));
        assert!(
            chips
                .iter()
                .any(|c| c.label == "DISP" && c.value == "+0x10")
        );
        assert!(
            chips
                .iter()
                .any(|c| c.label == "WIDTH" && c.value == "64-bit")
        );
        assert!(!chips.iter().any(|c| c.label == "INDEX"));
        assert!(!chips.iter().any(|c| c.label == "SCALE"));
        assert!(!chips.iter().any(|c| c.label == "SEG"));
        assert_eq!(format_formula(&no_index).as_deref(), Some("[rdi + 0x10]"));

        let indexed = parts(None, Some("arg1"), Some("arg2"), 8, 0x18, 64);
        let chips = address_chips(&indexed);
        assert!(chips.iter().any(|c| c.label == "BASE" && c.value == "arg1"));
        assert!(
            chips
                .iter()
                .any(|c| c.label == "INDEX" && c.value == "arg2")
        );
        assert!(chips.iter().any(|c| c.label == "SCALE" && c.value == "×8"));
        assert!(
            chips
                .iter()
                .any(|c| c.label == "DISP" && c.value == "+0x18")
        );
        assert!(
            chips
                .iter()
                .any(|c| c.label == "WIDTH" && c.value == "64-bit")
        );
        assert!(!chips.iter().any(|c| c.label == "SEG"));
        assert_eq!(
            format_formula(&indexed).as_deref(),
            Some("[arg1 + arg2*8 + 0x18]")
        );
    }

    #[test]
    fn signed_displacement_handles_extrema_and_zero() {
        assert_eq!(format_signed_disp(0x18), "+0x18");
        assert_eq!(format_signed_disp(-0x20), "-0x20");
        assert_eq!(format_signed_disp(0), "+0x0");
        assert_eq!(format_signed_disp(i64::MIN), "-0x8000000000000000");

        let neg = parts(None, Some("rsp"), None, 1, -0x20, 64);
        let chips = address_chips(&neg);
        assert!(
            chips
                .iter()
                .any(|c| c.label == "DISP" && c.value == "-0x20")
        );
        assert_eq!(format_formula(&neg).as_deref(), Some("[rsp - 0x20]"));

        let zero_with_base = parts(None, Some("rdi"), None, 1, 0, 32);
        assert!(
            !address_chips(&zero_with_base)
                .iter()
                .any(|c| c.label == "DISP")
        );
        assert_eq!(format_formula(&zero_with_base).as_deref(), Some("[rdi]"));

        let zero_absolute = parts(None, None, None, 1, 0, 16);
        assert!(
            address_chips(&zero_absolute)
                .iter()
                .any(|c| c.label == "DISP" && c.value == "+0x0")
        );
        assert_eq!(format_formula(&zero_absolute).as_deref(), Some("[0x0]"));
    }

    #[test]
    fn segment_and_width_only_shown_when_present() {
        let seg = parts(Some("fs"), None, None, 4, 0x28, 64);
        let chips = address_chips(&seg);
        assert!(chips.iter().any(|c| c.label == "SEG" && c.value == "fs"));
        assert!(!chips.iter().any(|c| c.label == "BASE"));
        assert!(!chips.iter().any(|c| c.label == "INDEX"));
        assert!(!chips.iter().any(|c| c.label == "SCALE"));
        assert!(
            chips
                .iter()
                .any(|c| c.label == "DISP" && c.value == "+0x28")
        );
        assert!(
            chips
                .iter()
                .any(|c| c.label == "WIDTH" && c.value == "64-bit")
        );
        assert_eq!(format_formula(&seg).as_deref(), Some("fs:[+0x28]"));

        let no_width = parts(None, Some("rbx"), None, 1, 8, 0);
        assert!(!address_chips(&no_width).iter().any(|c| c.label == "WIDTH"));
    }

    #[test]
    fn narrow_and_unresolved_render_cleanly() {
        let ctx = Context::default();
        theme(&ctx);
        let indexed = parts(Some("gs"), Some("arg1"), Some("arg2"), 8, -0x18, 64);
        let input = RawInput {
            screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(260., 220.))),
            ..Default::default()
        };
        let out = ctx.run(input, |ctx| {
            CentralPanel::default().frame(frame(PANEL)).show(ctx, |ui| {
                render_address_components(ui, Some(&indexed), false);
            });
        });
        let mut texts = Vec::new();
        fn walk(shape: &Shape, out: &mut Vec<String>) {
            match shape {
                Shape::Text(t) => out.push(t.galley.text().to_owned()),
                Shape::Vec(v) => v.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        for c in &out.shapes {
            walk(&c.shape, &mut texts);
        }
        for expected in [
            "ADDRESS",
            "SYMBOLIC ADDRESS",
            "SEG",
            "gs",
            "BASE",
            "arg1",
            "INDEX",
            "arg2",
            "SCALE",
            "×8",
            "DISP",
            "-0x18",
            "WIDTH",
            "64-bit",
        ] {
            assert!(
                texts.iter().any(|t| t == expected),
                "missing {expected} in {texts:?}"
            );
        }
    }
}
