// crates/keyroost/src/ui/theme.rs
//
// Device-centric redesign — palette, fonts, and small egui paint helpers.
// Self-contained: depends only on egui/eframe 0.35 + std. Compiles without any
// hardware present, so it is safe to land on the branch ahead of the
// device-model work. Values mirror the HTML prototype exactly.
//
// Wire-up (in main.rs):
//   mod ui;                          // -> ui/mod.rs
//   use ui::theme::{Palette, Mode, install_fonts, f_bold, f_sb, f_reg, f_mono};
//   // in App::new(cc):  install_fonts(&cc.egui_ctx);
//   // each frame (or on change):  self.palette().apply(ctx);

use egui::{Color32, CornerRadius, FontFamily, FontId, Margin, Response, Stroke, StrokeKind};

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Dark,
    Light,
}

#[derive(Clone, Copy)]
pub struct Palette {
    // part of the palette API; not yet used
    #[allow(dead_code)]
    pub stage: Color32, // window backdrop / behind cards
    pub surface: Color32, // main + central panel fill
    pub bar: Color32,     // top bar / log drawer
    pub side: Color32,    // device sidebar
    pub panel: Color32,   // cards
    pub raised: Color32,  // inputs
    pub raised2: Color32, // chips / hover
    pub pop: Color32,     // popovers / callouts
    pub line: Color32,
    pub line_soft: Color32,
    pub txt: Color32,
    pub txt2: Color32,
    pub txt3: Color32,
    pub accent: Color32,
    pub accent_ink: Color32,
    pub brand: Color32, // logo / Molto2 token
    pub ok: Color32,
    pub warn: Color32,
    pub err: Color32,
}

/// rgba tint at the given alpha (0..=255) — replaces CSS color-mix / rgba().
pub fn tint(c: Color32, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

/// Blend `c` toward white by `t` (0..1). Used for button hover states.
pub fn lighten(c: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8| (x as f32 + (255.0 - x as f32) * t).round() as u8;
    Color32::from_rgb(mix(c.r()), mix(c.g()), mix(c.b()))
}

/// Blend `c` toward black by `t` (0..1). Used for button pressed states.
pub fn darken(c: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let mix = |x: u8| (x as f32 * (1.0 - t)).round() as u8;
    Color32::from_rgb(mix(c.r()), mix(c.g()), mix(c.b()))
}

impl Palette {
    pub fn new(mode: Mode, accent: Color32, colorblind: bool) -> Self {
        let mut p = match mode {
            Mode::Dark => Palette {
                stage: Color32::from_rgb(0x0f, 0x11, 0x15),
                surface: Color32::from_rgb(0x18, 0x1b, 0x21),
                bar: Color32::from_rgb(0x13, 0x16, 0x1b),
                side: Color32::from_rgb(0x15, 0x18, 0x1d),
                panel: Color32::from_rgb(0x1c, 0x20, 0x26),
                raised: Color32::from_rgb(0x23, 0x28, 0x30),
                raised2: Color32::from_rgb(0x2a, 0x31, 0x3a),
                pop: Color32::from_rgb(0x2c, 0x33, 0x3d),
                line: Color32::from_rgb(0x2b, 0x32, 0x3c),
                line_soft: Color32::from_rgb(0x22, 0x28, 0x31),
                txt: Color32::from_rgb(0xe8, 0xea, 0xee),
                txt2: Color32::from_rgb(0x9a, 0xa2, 0xad),
                txt3: Color32::from_rgb(0x64, 0x6c, 0x78),
                accent,
                accent_ink: Color32::WHITE,
                brand: Color32::from_rgb(0xf0, 0x8c, 0x3c),
                ok: Color32::from_rgb(0x5f, 0xcf, 0x83),
                warn: Color32::from_rgb(0xe3, 0xb5, 0x52),
                err: Color32::from_rgb(0xe7, 0x6d, 0x6d),
            },
            Mode::Light => Palette {
                stage: Color32::from_rgb(0xda, 0xdd, 0xe3),
                surface: Color32::from_rgb(0xf6, 0xf7, 0xf9),
                bar: Color32::from_rgb(0xec, 0xee, 0xf2),
                side: Color32::from_rgb(0xee, 0xf0, 0xf4),
                panel: Color32::from_rgb(0xff, 0xff, 0xff),
                raised: Color32::from_rgb(0xf1, 0xf3, 0xf7),
                raised2: Color32::from_rgb(0xe7, 0xea, 0xf0),
                pop: Color32::from_rgb(0xff, 0xff, 0xff),
                line: Color32::from_rgb(0xdd, 0xe1, 0xe8),
                line_soft: Color32::from_rgb(0xe9, 0xec, 0xf1),
                txt: Color32::from_rgb(0x1b, 0x1f, 0x26),
                txt2: Color32::from_rgb(0x5a, 0x62, 0x6d),
                txt3: Color32::from_rgb(0x94, 0x9b, 0xa6),
                accent,
                accent_ink: Color32::WHITE,
                brand: Color32::from_rgb(0xe0, 0x80, 0x1c),
                ok: Color32::from_rgb(0x1f, 0x9b, 0x54),
                warn: Color32::from_rgb(0xc0, 0x85, 0x0f),
                err: Color32::from_rgb(0xd3, 0x45, 0x36),
            },
        };
        p.accent = accent;
        if colorblind {
            // Color Universal Design (Okabe & Ito; Wong, Nature Methods 2011):
            // the common deficiency is red-green, so replace the green<->red
            // success/error pair with a blue<->vermillion pair that stays
            // distinguishable under deuteran, protan and tritan vision. Warn
            // (amber), backgrounds, accent and brand are left as-is.
            match mode {
                Mode::Dark => {
                    p.ok = Color32::from_rgb(0x56, 0xb4, 0xe9); // sky blue
                    p.err = Color32::from_rgb(0xe8, 0x59, 0x0c); // vermillion
                }
                Mode::Light => {
                    p.ok = Color32::from_rgb(0x00, 0x72, 0xb2); // blue
                    p.err = Color32::from_rgb(0xd5, 0x5e, 0x00); // vermillion
                }
            }
        }
        p
    }

    /// Accent options offered in the prototype (same lightness/chroma, hue only).
    pub const ACCENTS: [Color32; 3] = [
        Color32::from_rgb(0x4f, 0x90, 0xff), // blue (default)
        Color32::from_rgb(0x2b, 0xb3, 0xa3), // teal
        Color32::from_rgb(0x8b, 0x7c, 0xf0), // violet
    ];

    // Derived accent tints (replace CSS --kr-accent-soft / --kr-accent-line).
    pub fn accent_soft(&self) -> Color32 {
        tint(self.accent, 38)
    }
    // part of the palette API; not yet used
    #[allow(dead_code)]
    pub fn accent_line(&self) -> Color32 {
        tint(self.accent, 115)
    }
    pub fn brand_soft(&self) -> Color32 {
        tint(self.brand, 38)
    }
    pub fn ok_soft(&self) -> Color32 {
        tint(self.ok, 36)
    }
    pub fn warn_soft(&self) -> Color32 {
        tint(self.warn, 38)
    }
    pub fn err_soft(&self) -> Color32 {
        tint(self.err, 36)
    }

    /// Make the box of an unticked checkbox show in a dialog, whose
    /// background is `pop`. In the dark palette the idle widget fill and
    /// outline (`raised2`, `line`) are within a shade of `pop`, so the box
    /// couldn't be seen there and the option read as plain text. The box
    /// gets a fill a little lighter than `pop` there. Not `raised`: a
    /// scrollbar's handle is drawn in this same fill over a track of
    /// `raised`, so that choice hid the handle of a dialog that scrolls.
    /// The light palette keeps `raised2`, which already shows on white.
    pub fn checkboxes_on_pop(&self, ui: &mut egui::Ui) {
        let (fill, hover) = self.checkbox_fills_on_pop();
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.bg_fill = fill;
        w.hovered.bg_fill = hover;
    }

    /// The same visible fill for `DragValue` fields on a dialog's `pop` fill,
    /// where their default background (`raised2`) all but disappears. They
    /// paint with the widgets' `weak_bg_fill`, not the `bg_fill` checkboxes use.
    pub fn drag_values_on_pop(&self, ui: &mut egui::Ui) {
        let (fill, hover) = self.checkbox_fills_on_pop();
        let w = &mut ui.visuals_mut().widgets;
        w.inactive.weak_bg_fill = fill;
        w.hovered.weak_bg_fill = hover;
    }

    /// The idle and hovered fill [`Self::checkboxes_on_pop`] uses.
    fn checkbox_fills_on_pop(&self) -> (Color32, Color32) {
        let dark =
            u16::from(self.pop.r()) + u16::from(self.pop.g()) + u16::from(self.pop.b()) < 3 * 128;
        if dark {
            (lighten(self.pop, 0.10), lighten(self.pop, 0.16))
        } else {
            (self.raised2, self.raised2)
        }
    }

    /// Push the palette into egui Visuals so built-in widgets/text inherit it.
    /// Call whenever Mode/accent changes (cheap enough to call every frame).
    pub fn apply(&self, ctx: &egui::Context, mode: Mode) {
        let mut v = match mode {
            Mode::Dark => egui::Visuals::dark(),
            Mode::Light => egui::Visuals::light(),
        };
        v.override_text_color = Some(self.txt);
        v.window_fill = self.surface;
        v.panel_fill = self.surface;
        v.extreme_bg_color = self.raised; // text-edit backgrounds
        v.faint_bg_color = self.raised;
        v.hyperlink_color = self.accent;
        v.selection.bg_fill = tint(self.accent, 60);
        v.selection.stroke = Stroke::new(1.0, self.accent);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, self.line);
        v.widgets.inactive.bg_fill = self.raised2;
        v.widgets.inactive.weak_bg_fill = self.raised2;
        v.widgets.hovered.bg_fill = self.raised2;
        // Give text inputs a visible boundary. Without an explicit stroke the
        // field fill (`raised`) sits only a few shades off the card behind it,
        // so the box edge disappears and a password field looks like floating
        // dots. A 1px border on the inactive/hovered/active states fixes that in
        // every text field (PIN dialogs, PIV, config inputs) at once.
        v.widgets.inactive.bg_stroke = Stroke::new(1.0, self.line);
        v.widgets.hovered.bg_stroke = Stroke::new(1.0, lighten(self.line, 0.25));
        v.widgets.active.bg_stroke = Stroke::new(1.0, self.accent);
        v.window_corner_radius = CornerRadius::same(14);
        v.window_stroke = Stroke::new(1.0, self.line);
        keep_egui_0_35_widget_look(&mut v, mode);
        ctx.set_visuals(v);
        // Solid (space-reserving) scroll bars everywhere, not just wherever a
        // pane happens to opt in locally. egui's default "floating" bars
        // reserve no layout space and instead grow their own hit-rect on
        // hover (`floating_width` -> the wider `bar_width`), overlapping
        // whatever is drawn underneath; the underlying widget and the bar then
        // fight over hover each frame the pointer sits on that boundary,
        // which reads as a rapidly flickering scrollbar (and, short of that,
        // can clip the last pixels of whatever the bar sits on top of). A
        // `ui.spacing_mut()` override only reaches that one `Ui` and its
        // children — it can't fix a `ComboBox`/menu popup, since `Popup`
        // always rebuilds its content `Ui` from this ambient context style
        // rather than inheriting the caller's local one. Setting it here,
        // once, for both themes, is what actually reaches every dropdown.
        ctx.all_styles_mut(|s| {
            s.spacing.scroll = egui::style::ScrollStyle::solid();
            // egui 0.37 doubled the button padding and raised the minimum
            // widget height from 18 to 20, which made every row and card a
            // few pixels taller; keyroost's layout was designed on 0.35's.
            s.spacing.button_padding = egui::vec2(4.0, 1.0);
            s.spacing.interact_size = egui::vec2(40.0, 18.0);
            // egui 0.37 also made scrolling kinetic (lists coast and
            // rubber-band after a touchpad fling); 0.35 stopped where the
            // input stopped.
            s.spacing.scroll.kinetic.decay_time = 0.0;
            s.spacing.scroll.kinetic.rubber_band = false;
        });
    }
}

/// A text box's inner margin as egui 0.35 had it by default. egui 0.37
/// derives it from the button padding instead, which keyroost keeps at 0.35's
/// tighter value, so its text boxes would come out 2 px shorter than before;
/// every text box sets this explicitly.
pub const TEXT_EDIT_MARGIN: egui::Margin = egui::Margin::symmetric(4, 2);

/// The parts of egui's built-in widget look that egui 0.37 changed and the
/// palette above doesn't set itself, put back to their 0.35 values: corner
/// rounding for every widget state, and (dark only) the text/icon color of
/// idle and hovered widgets and the hover / press fills of the lighter
/// buttons. keyroost's look was designed on 0.35.
fn keep_egui_0_35_widget_look(v: &mut egui::Visuals, mode: Mode) {
    let w = &mut v.widgets;
    w.noninteractive.corner_radius = CornerRadius::same(2);
    w.inactive.corner_radius = CornerRadius::same(2);
    w.hovered.corner_radius = CornerRadius::same(3);
    w.active.corner_radius = CornerRadius::same(2);
    w.open.corner_radius = CornerRadius::same(2);
    if mode == Mode::Dark {
        w.inactive.fg_stroke.color = Color32::from_gray(180);
        w.hovered.weak_bg_fill = Color32::from_gray(70);
        w.hovered.fg_stroke.color = Color32::from_gray(240);
        w.active.weak_bg_fill = Color32::from_gray(55);
    }
}

// ---- font weight families ----
pub fn f_reg(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}
pub fn f_sb(size: f32) -> FontId {
    // Cached: these run dozens of times per frame, and `FontFamily::Name`
    // allocates an Arc<str> each call; cloning the cached family is one
    // refcount bump.
    static FAM: std::sync::OnceLock<FontFamily> = std::sync::OnceLock::new();
    FontId::new(
        size,
        FAM.get_or_init(|| FontFamily::Name("semibold".into()))
            .clone(),
    )
}
pub fn f_bold(size: f32) -> FontId {
    static FAM: std::sync::OnceLock<FontFamily> = std::sync::OnceLock::new();
    FontId::new(
        size,
        FAM.get_or_init(|| FontFamily::Name("bold".into())).clone(),
    )
}
pub fn f_mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}

/// Register IBM Plex Sans (Regular/SemiBold/Bold) + JetBrains Mono. Call once in
/// App::new. Vendor the four TTFs under crates/keyroost/assets/ (subset to Latin
/// to keep the binary small — adds ~1-2MB unsubsetted). If you'd rather not
/// bundle fonts yet, skip this call and the app uses egui's defaults; the layout
/// still works, only the typeface differs.
pub fn install_fonts(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::default();
    f.font_data.insert(
        "plex".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../../assets/IBMPlexSans-Regular.ttf"
        ))),
    );
    f.font_data.insert(
        "plex_sb".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../../assets/IBMPlexSans-SemiBold.ttf"
        ))),
    );
    f.font_data.insert(
        "plex_b".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../../assets/IBMPlexSans-Bold.ttf"
        ))),
    );
    f.font_data.insert(
        "jb".into(),
        std::sync::Arc::new(egui::FontData::from_static(include_bytes!(
            "../../assets/JetBrainsMono-Regular.ttf"
        ))),
    );
    f.families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "plex".into());
    f.families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "jb".into());
    // JetBrains Mono is the only bundled face carrying the geometric glyphs the
    // UI draws — the ▸/▾ disclosure carets and the ▲ naming the Molto2's own
    // confirm button. IBM Plex has none of them, and neither do egui's built-in
    // fallbacks, so until it is reachable from proportional text those render as
    // tofu: the caret shipped looking like a literal "?" next to "Retired slots".
    // Appended last, so it only ever supplies what Plex is missing.
    f.families
        .entry(FontFamily::Proportional)
        .or_default()
        .push("jb".into());
    // The named weights are built from the proportional chain rather than a bare
    // pair, so they inherit the same fallbacks. Spelled `plex_sb`/`plex_b` first,
    // then everything Proportional resolves to — previously these two families
    // had no fallback at all, so any glyph missing from one Plex face was tofu in
    // every semibold or bold string.
    let proportional = f
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    let weighted = |face: &str| {
        let mut chain = vec![face.to_string()];
        chain.extend(proportional.iter().cloned());
        chain
    };
    f.families
        .insert(FontFamily::Name("semibold".into()), weighted("plex_sb"));
    f.families
        .insert(FontFamily::Name("bold".into()), weighted("plex_b"));
    ctx.set_fonts(f);
}

// ---- card frame ----
pub fn card_frame(p: &Palette) -> egui::Frame {
    egui::Frame {
        inner_margin: Margin::same(18),
        corner_radius: CornerRadius::same(14),
        fill: p.panel,
        stroke: Stroke::new(1.0, p.line),
        ..Default::default()
    }
}

// ---- status dot ----
pub fn status_dot(ui: &mut egui::Ui, color: Color32, d: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(d, d), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), d / 2.0, color);
}

// ---- pill / badge ----
/// [`pill`]'s label size (semibold).
pub const PILL_FONT_SIZE: f32 = 11.0;
/// [`pill`]'s padding on each side of its label.
pub const PILL_PAD_X: i8 = 8;

/// A rounded badge; its response takes a hover text.
pub fn pill(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32) -> egui::Response {
    egui::Frame {
        inner_margin: Margin::symmetric(PILL_PAD_X, 2),
        corner_radius: CornerRadius::same(255),
        fill: bg,
        ..Default::default()
    }
    .show(ui, |ui| {
        ui.label(
            egui::RichText::new(text)
                .font(f_sb(PILL_FONT_SIZE))
                .color(fg),
        );
    })
    .response
}

// ---- button variants ----
/// The themed buttons' label size (semibold).
pub const BUTTON_FONT_SIZE: f32 = 13.0;
/// The themed buttons' padding on each side of the label.
pub const BUTTON_PAD_X: f32 = 14.0;
/// The themed buttons' height.
pub const BUTTON_HEIGHT: f32 = 32.0;

#[derive(Clone, Copy)]
pub enum BtnKind {
    Primary,
    Default,
    Ghost,
    Danger,
}

/// A themed button. Painted by hand (rather than `egui::Button`) so every kind
/// gets a visible hover lift, a pressed state, and a pointing-hand cursor —
/// making it obvious the control is interactive. Returns the Response.
pub fn button(ui: &mut egui::Ui, p: &Palette, kind: BtnKind, label: &str) -> Response {
    let (base_fill, base_fg, base_stroke) = match kind {
        BtnKind::Primary => (p.accent, p.accent_ink, Stroke::NONE),
        BtnKind::Default => (p.raised2, p.txt, Stroke::new(1.0, p.line)),
        BtnKind::Ghost => (Color32::TRANSPARENT, p.txt2, Stroke::new(1.0, p.line)),
        BtnKind::Danger => (p.err, p.accent_ink, Stroke::NONE),
    };

    let font = f_sb(BUTTON_FONT_SIZE);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, base_fg);
    let pad_x = BUTTON_PAD_X;
    let size = egui::vec2(galley.size().x + pad_x * 2.0, BUTTON_HEIGHT);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());

    let pressed = resp.is_pointer_button_down_on();
    let hovered = resp.hovered();
    // Fill: darken on press, lift on hover. Ghost/Default gain a real surface on
    // hover so they stop reading as plain text.
    let fill = if pressed {
        darken(
            if matches!(kind, BtnKind::Ghost) {
                p.raised2
            } else {
                base_fill
            },
            0.12,
        )
    } else if hovered {
        match kind {
            BtnKind::Ghost => p.raised2,
            BtnKind::Default => lighten(base_fill, 0.10),
            _ => lighten(base_fill, 0.08),
        }
    } else {
        base_fill
    };
    // Outlined kinds pick up an accent border on hover; filled kinds keep theirs.
    let stroke = if hovered && matches!(kind, BtnKind::Default | BtnKind::Ghost) {
        Stroke::new(1.0, p.accent)
    } else {
        base_stroke
    };
    let fg = if hovered && matches!(kind, BtnKind::Ghost) {
        p.txt
    } else {
        base_fg
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        StrokeKind::Inside,
    );
    let galley = painter.layout_no_wrap(label.to_owned(), f_sb(BUTTON_FONT_SIZE), fg);
    painter.galley(rect.center() - galley.size() * 0.5, galley, fg);
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    resp
}

/// A [`button`] that starts a key operation: while another one runs
/// (`waiting` is its label, from `App::waiting_for`) it shows disabled, and
/// hovering it says what it waits for. Never clicked then.
pub fn key_button(
    ui: &mut egui::Ui,
    p: &Palette,
    kind: BtnKind,
    label: &str,
    waiting: Option<&str>,
) -> Response {
    match waiting {
        Some(w) => button_disabled(ui, p, label).on_hover_text(waiting_hover(w)),
        None => button(ui, p, kind, label),
    }
}

/// A dialog's action, ready to run: a [`key_button`] that Enter in the
/// dialog's last text box presses too, except a Danger one. Returns whether
/// it was pressed. Use [`key_button`] for an action that replaces something.
pub fn submit_button(
    ui: &mut egui::Ui,
    p: &Palette,
    kind: BtnKind,
    label: &str,
    waiting: Option<&str>,
) -> bool {
    key_button(ui, p, kind, label, waiting).clicked()
        || (waiting.is_none()
            && !matches!(kind, BtnKind::Danger)
            && super::dialog_keys::enter_submits(ui.ctx()))
}

/// The Done button of a dialog whose work is finished; Enter presses it.
pub fn done_button(ui: &mut egui::Ui, p: &Palette) -> bool {
    button(ui, p, BtnKind::Primary, "Done").clicked()
        || super::dialog_keys::enter_dismisses(ui.ctx())
}

/// The hover of a key button waiting for `job` to finish.
pub fn waiting_hover(job: &str) -> String {
    format!("Waiting for: {job}")
}

/// A visibly disabled sibling of [`button`]: same footprint and rounded shape,
/// painted muted, with no hover-lift, no pressed state, and no click sense — but
/// it still senses hover, so the caller can hang an `.on_hover_text(…)` that
/// says why the action is unavailable. Prefer this over hiding a control the
/// user should still know is there.
pub fn button_disabled(ui: &mut egui::Ui, p: &Palette, label: &str) -> Response {
    let fg = p.txt3;
    let font = f_sb(BUTTON_FONT_SIZE);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    let pad_x = BUTTON_PAD_X;
    let size = egui::vec2(galley.size().x + pad_x * 2.0, BUTTON_HEIGHT);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::hover());

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        tint(p.raised2, 90),
        Stroke::new(1.0, p.line_soft),
        StrokeKind::Inside,
    );
    let galley = painter.layout_no_wrap(label.to_owned(), f_sb(BUTTON_FONT_SIZE), fg);
    painter.galley(rect.center() - galley.size() * 0.5, galley, fg);
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::NotAllowed);
    }
    resp
}

/// A small ⚠ glyph in the warning color that senses hover, so the caller can
/// hang an `.on_hover_text(…)` on the returned [`Response`]. For flagging a
/// control that stays usable but carries a caveat — e.g. a non-standard
/// command whose support on the connected device is unverified — next to
/// [`button`] rather than dimming it with [`button_disabled`].
pub fn warn_marker(ui: &mut egui::Ui, p: &Palette) -> Response {
    let resp = ui.add(
        egui::Label::new(
            egui::RichText::new("\u{26A0}")
                .font(f_sb(13.0))
                .color(p.warn),
        )
        .sense(egui::Sense::hover()),
    );
    if resp.hovered() {
        ui.ctx().set_cursor_icon(egui::CursorIcon::Help);
    }
    resp
}

/// Like [`button`], but reserves room for a small icon on the left, inside the
/// button. Returns the response and the center point at which the caller should
/// paint the icon (using the returned foreground color), so the icon and label
/// read as one control. `icon_w` is the icon's box width in points.
#[cfg(feature = "qr")]
pub fn button_with_icon(
    ui: &mut egui::Ui,
    p: &Palette,
    kind: BtnKind,
    label: &str,
    icon_w: f32,
) -> (Response, egui::Pos2, Color32) {
    let (base_fill, base_fg, base_stroke) = match kind {
        BtnKind::Primary => (p.accent, p.accent_ink, Stroke::NONE),
        BtnKind::Default => (p.raised2, p.txt, Stroke::new(1.0, p.line)),
        BtnKind::Ghost => (Color32::TRANSPARENT, p.txt2, Stroke::new(1.0, p.line)),
        BtnKind::Danger => (p.err, p.accent_ink, Stroke::NONE),
    };

    let font = f_sb(BUTTON_FONT_SIZE);
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, base_fg);
    let pad_x = BUTTON_PAD_X;
    let icon_gap = 6.0;
    let size = egui::vec2(
        galley.size().x + icon_w + icon_gap + pad_x * 2.0,
        BUTTON_HEIGHT,
    );
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());

    let pressed = resp.is_pointer_button_down_on();
    let hovered = resp.hovered();
    let fill = if pressed {
        darken(
            if matches!(kind, BtnKind::Ghost) {
                p.raised2
            } else {
                base_fill
            },
            0.12,
        )
    } else if hovered {
        match kind {
            BtnKind::Ghost => p.raised2,
            BtnKind::Default => lighten(base_fill, 0.10),
            _ => lighten(base_fill, 0.08),
        }
    } else {
        base_fill
    };
    let stroke = if hovered && matches!(kind, BtnKind::Default | BtnKind::Ghost) {
        Stroke::new(1.0, p.accent)
    } else {
        base_stroke
    };
    let fg = if hovered && matches!(kind, BtnKind::Ghost) {
        p.txt
    } else {
        base_fg
    };

    let painter = ui.painter();
    painter.rect(
        rect,
        CornerRadius::same(8),
        fill,
        stroke,
        StrokeKind::Inside,
    );
    // Icon sits at the left padding; label follows after the gap.
    let icon_center = egui::pos2(rect.left() + pad_x + icon_w * 0.5, rect.center().y);
    let galley = painter.layout_no_wrap(label.to_owned(), f_sb(BUTTON_FONT_SIZE), fg);
    let label_pos = egui::pos2(
        rect.left() + pad_x + icon_w + icon_gap,
        rect.center().y - galley.size().y * 0.5,
    );
    painter.galley(label_pos, galley, fg);
    if hovered {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    (resp, icon_center, fg)
}

/// Segmented control: a row of small buttons; returns the newly-clicked value.
/// `accent` lets the Molto2 use brand/amber while the rest use the accent.
pub fn segmented(
    ui: &mut egui::Ui,
    p: &Palette,
    options: &[&str],
    selected: &str,
    accent: Color32,
) -> Option<String> {
    let mut clicked = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        for &opt in options {
            let on = opt == selected;
            let (fill, fg, stroke) = if on {
                (accent, p.accent_ink, Stroke::NONE)
            } else {
                (p.raised2, p.txt2, Stroke::new(1.0, p.line))
            };
            let hover_fill = if on { fill } else { lighten(fill, 0.10) };
            let hover_stroke = if on { stroke } else { Stroke::new(1.0, accent) };
            let r = ui.add(
                egui::Button::new(egui::RichText::new(opt).font(f_sb(12.0)).color(fg))
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(CornerRadius::same(7)),
            );
            // Repaint the option's surface on hover so unselected segments read
            // as clickable (egui's fixed `.fill()` otherwise has no hover state).
            if r.hovered() {
                ui.painter().rect(
                    r.rect,
                    CornerRadius::same(7),
                    hover_fill,
                    hover_stroke,
                    StrokeKind::Inside,
                );
                ui.painter().text(
                    r.rect.center(),
                    egui::Align2::CENTER_CENTER,
                    opt,
                    f_sb(12.0),
                    fg,
                );
                ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
            }
            if r.clicked() {
                clicked = Some(opt.to_string());
            }
        }
    });
    clicked
}

/// Size a group of controls without drawing it or letting the pointer reach
/// it: runs `add` once in an invisible sizing pass laid out by `layout` inside
/// `room` and returns the space it took.
///
/// The measuring copy is a disabled UI, and egui shows a disabled widget's
/// `on_disabled_hover_text` whenever the pointer is over its rect in the
/// widget's layer. The copy sits at the room's left edge, over whatever the row
/// shows there, so it lives in its own layer that no area ever registers: the
/// pointer is never "in" that layer and no tooltip opens. `add` runs on a
/// throwaway copy, so it must only record clicks.
pub fn measure_group(
    ui: &mut egui::Ui,
    room: egui::Rect,
    salt: &str,
    layout: egui::Layout,
    add: impl FnOnce(&mut egui::Ui),
) -> egui::Vec2 {
    let mut m = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(("measure-group", salt))
            .layer_id(egui::LayerId::new(
                egui::Order::Background,
                egui::Id::unique("keyroost-measure-layer"),
            ))
            .max_rect(room)
            .layout(layout)
            .invisible()
            .sizing_pass(),
    );
    m.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
    add(&mut m);
    m.min_rect().size()
}

/// One list row: a name block on the left and a right-aligned group of
/// controls (code, countdown, buttons). The group is measured first and keeps
/// every part on one line; the name block gets only the width left over and
/// truncates (its labels show the full text on hover) instead of running under
/// the group at large text sizes.
///
/// `right` adds its controls in reading order (left to right), as in
/// `App::adaptive_row`; the group is placed flush right using its measured
/// width. It runs twice (measure, then draw), so it must only record clicks.
pub fn split_row(
    ui: &mut egui::Ui,
    left: impl FnOnce(&mut egui::Ui),
    mut right: impl FnMut(&mut egui::Ui),
) {
    let room = ui.available_rect_before_wrap();
    let right_w = measure_group(
        ui,
        room,
        "split-row",
        egui::Layout::left_to_right(egui::Align::Min),
        &mut right,
    )
    .x;
    let left_w = (room.width() - right_w - 2.0 * ui.spacing().item_spacing.x).max(0.0);
    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.set_max_width(left_w);
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Truncate);
            left(ui);
        });
        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
            // Flush right: start where the group ends at the room's edge.
            let start = ui.cursor().left();
            ui.add_space((room.right() - right_w - start).max(0.0));
            right(ui);
        });
    });
}

// ---- OATH countdown ring (partial arc, clockwise from 12 o'clock) ----
pub fn ring(ui: &mut egui::Ui, pct: f32, size: f32, color: Color32, track: Color32) {
    use std::f32::consts::{FRAC_PI_2, TAU};
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let c = rect.center();
    let r = size / 2.0 - 1.5;
    let p = ui.painter();
    p.circle_stroke(c, r, Stroke::new(2.5, track));
    let pct = pct.clamp(0.0, 1.0);
    let n = (48.0 * pct).ceil().max(1.0) as usize;
    let pts: Vec<egui::Pos2> = (0..=n)
        .map(|i| {
            let t = pct * (i as f32 / n as f32);
            let a = -FRAC_PI_2 + TAU * t;
            c + r * egui::vec2(a.cos(), a.sin())
        })
        .collect();
    p.add(egui::Shape::line(pts, Stroke::new(2.5, color)));
}

// --- UI scale ("Text size") --------------------------------------------------
//
// egui's global zoom factor scales the whole UI uniformly — fonts AND painted
// symbols — so one knob covers issue #42. We expose it as a "Text size" control
// and persist the chosen factor across launches.

/// Smallest allowed UI scale (80%).
pub const ZOOM_MIN: f32 = 0.8;
/// Largest allowed UI scale (200%).
pub const ZOOM_MAX: f32 = 2.0;
/// The default scale — 100%, i.e. the look existing users already see.
pub const ZOOM_DEFAULT: f32 = 1.0;

/// Clamp a zoom factor into the supported range, mapping any non-finite or
/// non-positive value (e.g. the `0.0` a `Default`-derived field starts at, or a
/// corrupt persisted value) back to the 100% default. Keeps `set_zoom_factor`
/// from ever being handed something egui would choke on.
pub fn clamp_zoom(factor: f32) -> f32 {
    if !factor.is_finite() || factor <= 0.0 {
        return ZOOM_DEFAULT;
    }
    factor.clamp(ZOOM_MIN, ZOOM_MAX)
}

/// What a dialog's button row reported this frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogChoice {
    None,
    /// The action button was clicked.
    Act,
    /// Cancel was clicked.
    Cancel,
}

/// The button row every dialog ends with: the action first, then a Default
/// Cancel (the kind every dialog's Cancel and Close use) with the same gap
/// the PIV dialog uses. The action is a
/// [`key_button`] when `enabled` (disabled with the "Waiting for" hover while
/// `waiting` names a running job), else a [`button_disabled`]. Cancel stays
/// enabled while a job waits. Enter in the last text box presses the action
/// too, unless it is a Danger one ([`submit_button`]).
pub fn dialog_buttons(
    ui: &mut egui::Ui,
    p: &Palette,
    action: &str,
    kind: BtnKind,
    enabled: bool,
    waiting: Option<&str>,
) -> DialogChoice {
    let mut choice = DialogChoice::None;
    ui.horizontal(|ui| {
        // While a job runs the action is disabled by key_button with its
        // "Waiting for" hover, whether or not it would otherwise be armed.
        if enabled || waiting.is_some() {
            if submit_button(ui, p, kind, action, waiting) {
                choice = DialogChoice::Act;
            }
        } else {
            button_disabled(ui, p, action);
        }
        ui.add_space(8.0);
        if button(ui, p, BtnKind::Default, "Cancel").clicked() {
            choice = DialogChoice::Cancel;
        }
    });
    choice
}

#[cfg(test)]
mod zoom_tests {
    use super::*;

    #[test]
    fn default_field_value_normalizes_to_one() {
        // A `#[derive(Default)]` f32 field starts at 0.0; that must read back as
        // 100% so existing users see no change.
        assert_eq!(clamp_zoom(0.0), ZOOM_DEFAULT);
    }

    #[test]
    fn out_of_range_values_clamp() {
        assert_eq!(clamp_zoom(0.1), ZOOM_MIN);
        assert_eq!(clamp_zoom(5.0), ZOOM_MAX);
        assert_eq!(clamp_zoom(-1.0), ZOOM_DEFAULT);
    }

    #[test]
    fn non_finite_falls_back_to_default() {
        assert_eq!(clamp_zoom(f32::NAN), ZOOM_DEFAULT);
        assert_eq!(clamp_zoom(f32::INFINITY), ZOOM_DEFAULT);
    }

    #[test]
    fn in_range_values_pass_through() {
        assert_eq!(clamp_zoom(1.0), 1.0);
        assert_eq!(clamp_zoom(1.25), 1.25);
        assert_eq!(clamp_zoom(0.8), 0.8);
        assert_eq!(clamp_zoom(2.0), 2.0);
    }

    #[test]
    fn round_trips_through_string_like_storage() {
        // Mirrors save()/load(): format then parse back.
        for &f in &[0.8_f32, 1.0, 1.35, 2.0] {
            let s = f.to_string();
            let back: f32 = s.parse().unwrap();
            assert_eq!(clamp_zoom(back), f);
        }
    }

    #[test]
    fn save_then_load_preserves_chosen_factor() {
        // End-to-end mirror of the persistence path the GUI uses:
        //   save():  storage.set_string("zoom", clamp_zoom(self.zoom).to_string())
        //   load():  clamp_zoom(get_string("zoom").parse())
        // The chosen factor — not 1.0 — must survive the launch-to-launch trip.
        // Guards the reset-on-reopen regression: the value written must be the
        // user's pick, and reading it back must return that same pick clamped.
        fn save(chosen: f32) -> String {
            clamp_zoom(chosen).to_string()
        }
        fn load(stored: &str) -> f32 {
            clamp_zoom(stored.parse::<f32>().unwrap_or(ZOOM_DEFAULT))
        }
        for &chosen in &[0.8_f32, 1.0, 1.25, 1.5, 2.0] {
            assert_eq!(load(&save(chosen)), chosen);
        }
        // A chosen 1.5 must never silently persist as the 100% default.
        assert_ne!(load(&save(1.5)), ZOOM_DEFAULT);
        // Corrupt/missing storage still falls back to the default.
        assert_eq!(load("not-a-float"), ZOOM_DEFAULT);
    }

    /// A dialog's unticked checkbox shows against the dialog, and a
    /// dialog's scrollbar handle (drawn in the same fill) shows against its
    /// track (`extreme_bg_color`, which is `raised`).
    #[test]
    fn dialog_checkboxes_and_scrollbars_stay_visible() {
        let apart = |a: Color32, b: Color32| {
            let d = |x: u8, y: u8| (i32::from(x) - i32::from(y)).abs();
            d(a.r(), b.r()) + d(a.g(), b.g()) + d(a.b(), b.b())
        };
        for (name, mode) in [("dark", Mode::Dark), ("light", Mode::Light)] {
            let p = Palette::new(mode, Palette::ACCENTS[0], false);
            let (fill, _) = p.checkbox_fills_on_pop();
            assert!(apart(fill, p.pop) >= 30, "{name}: box vs dialog {fill:?}");
            assert!(
                apart(fill, p.raised) >= 15,
                "{name}: handle vs track {fill:?}"
            );
        }
    }
}
