//! Visual tokens approximating the provided mockup: a warm, paper-like light mode and a
//! near-black dark mode, a single rust/terracotta accent reserved for the primary action,
//! and numbered sidebar entries (the content really is a sequence of setting pages, so the
//! 01..14 numbering encodes real navigation order, not decoration).

use egui::{Color32, FontId, Rounding, Stroke, TextStyle, Visuals};

// Sampled from the Javid crown-and-J mark: a vivid violet, matching the real logo.
pub const ACCENT: Color32 = Color32::from_rgb(0x77, 0x23, 0xEF); // start-tunnel button
pub const ACCENT_HOVER: Color32 = Color32::from_rgb(0x66, 0x1D, 0xD1);

pub fn install_fonts(ctx: &egui::Context) {
    // The UI is bilingual (fa/en), but egui's built-in fonts have no Persian/Arabic
    // glyphs, so Persian text rendered as empty boxes. Vazirmatn (OFL-1.1, bundled in
    // assets/fonts/) covers Persian/Arabic plus Latin, so it replaces the default
    // proportional font outright rather than being added only as a fallback -- that
    // keeps fa and en text visually consistent instead of switching typefaces mid-UI.
    // Note: egui does not shape Arabic-script text (no letter joining/reordering), so
    // Persian renders with disconnected letter forms; it is at least fully legible now.
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "vazirmatn".to_owned(),
        egui::FontData::from_static(include_bytes!("../assets/fonts/Vazirmatn-Regular.ttf")),
    );
    fonts
        .families
        .entry(egui::FontFamily::Proportional)
        .or_default()
        .insert(0, "vazirmatn".to_owned());
    fonts
        .families
        .entry(egui::FontFamily::Monospace)
        .or_default()
        .push("vazirmatn".to_owned());
    ctx.set_fonts(fonts);

    let mut style = (*ctx.style()).clone();
    style.text_styles = [
        (TextStyle::Heading, FontId::proportional(22.0)),
        (TextStyle::Body, FontId::proportional(14.0)),
        (TextStyle::Button, FontId::proportional(14.0)),
        (TextStyle::Small, FontId::proportional(11.5)),
        (TextStyle::Monospace, FontId::monospace(13.5)),
    ]
    .into();
    style.spacing.item_spacing = egui::vec2(10.0, 8.0);
    style.spacing.button_padding = egui::vec2(14.0, 7.0);
    ctx.set_style(style);
}

pub fn apply(ctx: &egui::Context, dark: bool) {
    let mut v = if dark { Visuals::dark() } else { Visuals::light() };
    if dark {
        v.panel_fill = Color32::from_rgb(0x15, 0x14, 0x12);
        v.window_fill = Color32::from_rgb(0x1b, 0x1a, 0x17);
        v.extreme_bg_color = Color32::from_rgb(0x0f, 0x0e, 0x0c);
        v.widgets.noninteractive.bg_fill = Color32::from_rgb(0x1b, 0x1a, 0x17);
        v.widgets.inactive.bg_fill = Color32::from_rgb(0x24, 0x22, 0x1f);
        v.widgets.hovered.bg_fill = Color32::from_rgb(0x2c, 0x2a, 0x26);
        v.widgets.active.bg_fill = Color32::from_rgb(0x33, 0x30, 0x2b);
        v.override_text_color = Some(Color32::from_rgb(0xE9, 0xE4, 0xDA));
    } else {
        v.panel_fill = Color32::from_rgb(0xF6, 0xF3, 0xEC);
        v.window_fill = Color32::from_rgb(0xFB, 0xFA, 0xF6);
        v.extreme_bg_color = Color32::from_rgb(0xEC, 0xE8, 0xDE);
        v.widgets.noninteractive.bg_fill = Color32::from_rgb(0xF6, 0xF3, 0xEC);
        v.widgets.inactive.bg_fill = Color32::from_rgb(0xEE, 0xEA, 0xE1);
        v.widgets.hovered.bg_fill = Color32::from_rgb(0xE4, 0xDF, 0xD3);
        v.widgets.active.bg_fill = Color32::from_rgb(0xDA, 0xD4, 0xC5);
        v.override_text_color = Some(Color32::from_rgb(0x2A, 0x27, 0x22));
    }
    v.window_rounding = Rounding::same(4.0);
    v.menu_rounding = Rounding::same(4.0);
    for w in [
        &mut v.widgets.inactive,
        &mut v.widgets.hovered,
        &mut v.widgets.active,
        &mut v.widgets.noninteractive,
    ] {
        w.rounding = Rounding::same(3.0);
    }
    v.selection.bg_fill = ACCENT.linear_multiply(0.35);
    v.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    ctx.set_visuals(v);
}

pub fn muted(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0x9a, 0x94, 0x87)
    } else {
        Color32::from_rgb(0x7a, 0x74, 0x68)
    }
}

pub fn divider(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(0x2c, 0x2a, 0x26)
    } else {
        Color32::from_rgb(0xDE, 0xD9, 0xCB)
    }
}
