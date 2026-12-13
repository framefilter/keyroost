//! Text boxes that take a secret (a PIN, PUK, password, passphrase,
//! management key, seed, a pasted otpauth:// URI, a vault entry's notes)
//! and egui's undo history.
//!
//! egui keeps an undo history (`TextEditState`'s undoer) for every text box,
//! keyed by the box's id, for the whole process lifetime. It holds real,
//! unmasked snapshots of what was typed; `password(true)` only masks the
//! display. A secret wiped from the app's own `String` could otherwise come
//! back with Ctrl+Z in the next box drawn under that id. Every secret box is
//! drawn through [`SecretEdit`], which:
//!
//! - takes an explicit, stable id (never one derived from layout position,
//!   which a row appearing above the box can hand to another box);
//! - clears the history whenever the box isn't holding the keyboard.
//!
//! What this is not: memory scrubbing. egui's `clear_undoer` replaces the
//! undoer, so the snapshot `String`s are freed, not zeroized (see
//! [`clear_edit_undo`]).

use eframe::egui;

/// Purge egui's retained plaintext for a text box.
///
/// egui keeps an undo history (`TextEditState.undoer`) holding real, unmasked
/// snapshots of everything typed into a field, for the whole process lifetime;
/// `.password(true)` only masks *display*. So wiping the caller's `String`
/// buffer is not enough — the secret is still recoverable from egui's own
/// memory until the undo history is cleared. This clears it. Safe to call every
/// frame and on a widget that was never typed into (it only touches that
/// widget's stored state, if any).
///
/// Limitation: egui's `clear_undoer` *replaces* the undoer, so the snapshot
/// `String`s are freed, not zeroized — the API gives no access to the stored
/// text, so the old bytes can linger in freed heap pages until reused. This
/// still removes the secret from egui's live, trivially-queryable state; it is
/// not (and cannot be, from outside egui) a memory-scrubbing guarantee.
pub(crate) fn clear_edit_undo(ctx: &egui::Context, id: egui::Id) {
    if let Some(mut state) = egui::TextEdit::load_state(ctx, id) {
        state.clear_undoer();
        egui::TextEdit::store_state(ctx, id, state);
    }
}

/// True when a text widget's retained undo state could still hold typed
/// plaintext, i.e. a scrub (`clear_edit_undo`) would actually remove
/// something. The probe is (default cursor, empty text): `has_undo` is false
/// only for an empty history or one whose single snapshot IS that empty
/// state — neither holds a secret. `has_redo` catches text typed and then
/// undone; `is_in_flux` catches text typed too recently to be committed.
pub(crate) fn edit_state_needs_scrub(state: &egui::text_edit::TextEditState) -> bool {
    let undoer = state.undoer();
    let probe = (egui::text::CCursorRange::default(), String::new());
    undoer.has_undo(&probe) || undoer.has_redo(&probe) || undoer.is_in_flux()
}

/// [`clear_edit_undo`], skipping the store when the history provably holds
/// nothing (the steady state: one state load per secret box per frame).
fn scrub(ctx: &egui::Context, id: egui::Id) {
    if egui::TextEdit::load_state(ctx, id).is_some_and(|s| edit_state_needs_scrub(&s)) {
        clear_edit_undo(ctx, id);
    }
}

/// Drop keyboard focus from whatever widget holds it, scrubbing that
/// widget's undo history first (the idle lock asks for this): a secret box
/// left focused may never be drawn again, when the lock closed its dialog.
pub(crate) fn surrender_text_focus(ctx: &egui::Context) {
    if let Some(id) = ctx.memory(|m| m.focused()) {
        clear_edit_undo(ctx, id);
        ctx.memory_mut(|m| m.surrender_focus(id));
    }
}

/// The id of a secret box that is drawn once at a time (one unlock box, one
/// dialog's field): `name` says which, and is unique among secret boxes.
pub(crate) fn secret_id(name: &'static str) -> egui::Id {
    egui::Id::unique(("keyroost-secret-box", name))
}

/// The id of a labeled secret row in a dialog: the dialog's ui, the row's
/// kind and label, and its buffer (labels repeat within a dialog, e.g.
/// "Repeat"). Not its position, which a conditional row above it can hand
/// to another field.
pub(crate) fn row_id(ui: &egui::Ui, kind: &'static str, label: &str, buf: &String) -> egui::Id {
    ui.scope_id()
        .with((kind, label, std::ptr::from_ref::<String>(buf) as usize))
}

/// A text box that takes a secret: the one way to draw one (see the module
/// doc). Single-line boxes start masked, multi-line ones shown. Style it
/// with [`Self::style`] (margin, width, hint, font); the id and the mask
/// are this type's, set last.
#[must_use = "a SecretEdit is drawn by `show`"]
pub(crate) struct SecretEdit<'t> {
    edit: egui::TextEdit<'t>,
    id: egui::Id,
    masked: bool,
    enabled: bool,
    size: Option<egui::Vec2>,
}

impl<'t> SecretEdit<'t> {
    /// A masked single-line box over `buf`, with the stable `id`.
    pub(crate) fn singleline(buf: &'t mut String, id: egui::Id) -> Self {
        Self::new(egui::TextEdit::singleline(buf), id, true)
    }

    /// A multi-line box over `buf`, with the stable `id`, shown as typed
    /// (an otpauth:// URI, a vault entry's notes).
    pub(crate) fn multiline(buf: &'t mut String, id: egui::Id) -> Self {
        Self::new(egui::TextEdit::multiline(buf), id, false)
    }

    fn new(edit: egui::TextEdit<'t>, id: egui::Id, masked: bool) -> Self {
        Self {
            edit,
            id,
            masked,
            enabled: true,
            size: None,
        }
    }

    /// Masked (dots) or shown; a box's eye or Show button flips this.
    pub(crate) fn masked(mut self, masked: bool) -> Self {
        self.masked = masked;
        self
    }

    /// The box's look: margin, width, rows, hint, font.
    pub(crate) fn style(
        mut self,
        f: impl FnOnce(egui::TextEdit<'t>) -> egui::TextEdit<'t>,
    ) -> Self {
        self.edit = f(self.edit);
        self
    }

    /// Drawn disabled when `enabled` is false.
    pub(crate) fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    /// Drawn at exactly `size` (`Ui::add_sized`).
    pub(crate) fn sized(mut self, size: impl Into<egui::Vec2>) -> Self {
        self.size = Some(size.into());
        self
    }

    /// Draw the box; returns its response.
    pub(crate) fn show(self, ui: &mut egui::Ui) -> egui::Response {
        let Self {
            edit,
            id,
            masked,
            enabled,
            size,
        } = self;
        let edit = edit.id(id).password(masked);
        let resp = match (size, enabled) {
            (None, enabled) => ui.add_enabled(enabled, edit),
            (Some(size), true) => ui.add_sized(size, edit),
            (Some(size), false) => {
                ui.add_enabled_ui(false, |ui| ui.add_sized(size, edit))
                    .inner
            }
        };
        guard(ui.ctx(), &resp);
        resp
    }
}

/// Draw-time guard for a secret box: while it isn't holding keyboard focus,
/// purge its undo history (see [`clear_edit_undo`]).
///
/// This deliberately keys on `has_focus()` (a level) rather than
/// `lost_focus()` (an edge): a dialog dismissed while its field still has
/// focus (Esc, ✕ mid-typing) removes the widget before any lost-focus edge
/// can be observed, while its `TextEditState` — undo plaintext included —
/// persists for the process lifetime. The level-triggered form scrubs on
/// the frame the person leaves the box (a click elsewhere, Esc and Enter
/// drop the focus before the box is drawn), and that stale state on the
/// reopened dialog's first unfocused frame.
fn guard(ctx: &egui::Context, resp: &egui::Response) {
    if !resp.has_focus() {
        scrub(ctx, resp.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{key_event, undo_event, Keyboard};

    /// A dialog with one secret box, drawn the way the app draws one.
    fn secret_box(
        ui: &mut egui::Ui,
        buf: &mut String,
        id: egui::Id,
        focus: bool,
    ) -> egui::Response {
        let resp = SecretEdit::singleline(buf, id).show(ui);
        if focus {
            resp.request_focus();
        }
        resp
    }

    /// Esc closes the dialog on the frame it's pressed (the box drawn once
    /// more, without the keyboard): reopened, Ctrl+Z brings nothing back.
    #[test]
    fn a_box_closed_with_esc_has_no_undo_when_reopened() {
        let id = secret_id("test-box");
        let mut kb = Keyboard::new();
        let mut buf = String::new();
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf, id, true);
        });
        // Something left in the box: the reopened one won't be empty, so
        // only the Esc frame's own scrub can clear it.
        kb.type_text("1234-pin", |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        let mut open = true;
        kb.frame(
            vec![key_event(egui::Key::Escape, egui::Modifiers::NONE)],
            |ui| {
                secret_box(ui, &mut buf, id, false);
                if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
                    open = false;
                }
            },
        );
        assert!(!open);
        let held = egui::TextEdit::load_state(&kb.ctx, id).unwrap();
        assert!(!edit_state_needs_scrub(&held), "Esc's frame scrubbed it");
        let mut buf = String::from("kept");
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf, id, true);
        });
        kb.frame(vec![undo_event()], |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        assert_eq!(buf, "kept");
    }
}
