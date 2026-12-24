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
//! - clears the history whenever the box isn't holding the keyboard, and
//!   whenever it is empty (a wiped or freshly opened box has nothing to undo
//!   back to);
//! - clears it before the box takes the keyboard on its own
//!   ([`SecretEdit::take_focus`]);
//! - records that the box was drawn, so [`sweep_undrawn`] clears the history
//!   of a box that stopped being drawn without the person leaving it (its
//!   dialog closed by a job, its key unplugged), and [`scrub_scopes`]
//!   clears every box of what a lock or another key's selection tears down
//!   ([`SecretScope`]), and only those.
//!
//! A test (`secret_boxes_go_through_secret_edit`) fails if a masked box, or
//! a text box not on its list of non-secret boxes, is added anywhere else.
//!
//! What this is not: memory scrubbing. egui's `clear_undoer` replaces the
//! undoer, so the snapshot `String`s are freed, not zeroized (see
//! [`clear_edit_undo`]).

use eframe::egui;
use std::collections::HashMap;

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

/// Where egui's memory keeps whether the secret box `id` shows its text, and
/// the frame it was last drawn in.
pub(crate) fn reveal_key(id: egui::Id) -> egui::Id {
    id.with("pin_reveal")
}

/// The id of a labeled secret row in a dialog: the dialog's ui, the row's
/// kind and label, and its buffer (labels repeat within a dialog, e.g.
/// "Repeat"). Not its position, which a conditional row above it can hand
/// to another field.
pub(crate) fn row_id(ui: &egui::Ui, kind: &'static str, label: &str, buf: &String) -> egui::Id {
    ui.scope_id()
        .with((kind, label, std::ptr::from_ref::<String>(buf) as usize))
}

/// What a secret box belongs to, so a teardown clears its own boxes and
/// never takes the keyboard from a box it left in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecretScope {
    /// The selected key's panes and dialogs (the default): torn down when
    /// another key is selected or this one is unplugged.
    Key,
    /// The Vault tab: torn down when the vault locks, and with the key.
    Vault,
    /// The file-import dialog, which outlives a key's selection (it has its
    /// own destination key and clears its boxes itself when that changes).
    Import,
}

/// The secret boxes drawn lately: id → the frame it was last drawn in,
/// and its scope.
#[derive(Clone, Default)]
struct Drawn(HashMap<egui::Id, (u64, SecretScope)>);

fn drawn_key() -> egui::Id {
    egui::Id::unique("keyroost-secret-boxes-drawn")
}

fn mark_drawn(ctx: &egui::Context, id: egui::Id, scope: SecretScope) {
    let now = ctx.cumulative_frame_nr();
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Drawn>(drawn_key())
            .0
            .insert(id, (now, scope));
    });
}

/// The scope a secret box was last drawn with, while it is recorded.
#[cfg(test)]
pub(crate) fn drawn_scope(ctx: &egui::Context, id: egui::Id) -> Option<SecretScope> {
    ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Drawn>(drawn_key())
            .0
            .get(&id)
            .map(|&(_, scope)| scope)
    })
}

/// Clear the history of every secret box that wasn't drawn in the frame
/// before: its dialog closed, its pane left, its key unplugged, whether or
/// not the person left the box first. Run once per frame, before anything
/// is drawn ([`crate::App::secret_field_upkeep`]).
pub(crate) fn sweep_undrawn(ctx: &egui::Context) {
    let now = ctx.cumulative_frame_nr();
    let gone: Vec<egui::Id> = ctx.data_mut(|d| {
        let drawn = &mut d.get_temp_mut_or_default::<Drawn>(drawn_key()).0;
        let gone: Vec<egui::Id> = drawn
            .iter()
            .filter(|&(_, &(frame, _))| frame + 1 < now)
            .map(|(&id, _)| id)
            .collect();
        for id in &gone {
            drawn.remove(id);
        }
        gone
    });
    let focused = ctx.memory(|m| m.focused());
    for id in gone {
        clear_edit_undo(ctx, id);
        if focused == Some(id) {
            ctx.memory_mut(|m| m.surrender_focus(id));
        }
    }
}

/// Clear the history of every secret box in `scopes` drawn lately, and
/// take the keyboard from one of them that has it: what a lock or another
/// key's selection asks for, since the box may be drawn again in the same
/// place for what comes next. A box of another scope keeps its history and
/// the keyboard.
pub(crate) fn scrub_scopes(ctx: &egui::Context, scopes: &[SecretScope]) {
    let ids: Vec<egui::Id> = ctx.data_mut(|d| {
        d.get_temp_mut_or_default::<Drawn>(drawn_key())
            .0
            .iter()
            .filter(|(_, (_, scope))| scopes.contains(scope))
            .map(|(&id, _)| id)
            .collect()
    });
    let focused = ctx.memory(|m| m.focused());
    for id in ids {
        clear_edit_undo(ctx, id);
        ctx.data_mut(|d| d.remove::<(bool, u64)>(reveal_key(id)));
        if focused == Some(id) {
            ctx.memory_mut(|m| m.surrender_focus(id));
        }
    }
}

/// A text box that takes a secret: the one way to draw one (see the module
/// doc). Single-line boxes start masked, multi-line ones shown. Style it
/// with [`Self::style`] (margin, width, hint, font); the id and the mask
/// are this type's, set last.
#[must_use = "a SecretEdit is drawn by `show`"]
pub(crate) struct SecretEdit<'t> {
    edit: egui::TextEdit<'t>,
    id: egui::Id,
    empty: bool,
    masked: bool,
    enabled: bool,
    size: Option<egui::Vec2>,
    take_focus: bool,
    scope: SecretScope,
}

impl<'t> SecretEdit<'t> {
    /// A masked single-line box over `buf`, with the stable `id`.
    pub(crate) fn singleline(buf: &'t mut String, id: egui::Id) -> Self {
        let empty = buf.is_empty();
        Self::new(egui::TextEdit::singleline(buf), id, empty, true)
    }

    /// A multi-line box over `buf`, with the stable `id`, shown as typed
    /// (an otpauth:// URI, a vault entry's notes).
    pub(crate) fn multiline(buf: &'t mut String, id: egui::Id) -> Self {
        let empty = buf.is_empty();
        Self::new(egui::TextEdit::multiline(buf), id, empty, false)
    }

    fn new(edit: egui::TextEdit<'t>, id: egui::Id, empty: bool, masked: bool) -> Self {
        Self {
            edit,
            id,
            empty,
            masked,
            enabled: true,
            size: None,
            take_focus: false,
            scope: SecretScope::Key,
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

    /// The box takes the keyboard this frame when `take` is set (a dialog's
    /// first frame), its history cleared first.
    pub(crate) fn take_focus(mut self, take: bool) -> Self {
        self.take_focus = take;
        self
    }

    /// What the box belongs to ([`SecretScope::Key`] unless set).
    pub(crate) fn scope(mut self, scope: SecretScope) -> Self {
        self.scope = scope;
        self
    }

    /// Draw the box; returns its response.
    pub(crate) fn show(self, ui: &mut egui::Ui) -> egui::Response {
        let Self {
            edit,
            id,
            empty,
            masked,
            enabled,
            size,
            take_focus,
            scope,
        } = self;
        let ctx = ui.ctx().clone();
        // An empty box (just opened, or wiped under the person's hands)
        // has nothing to undo back to.
        if empty {
            scrub(&ctx, id);
        }
        let edit = edit.id(id).password(masked);
        let resp = match (size, enabled) {
            (None, enabled) => ui.add_enabled(enabled, edit),
            (Some(size), true) => ui.add_sized(size, edit),
            (Some(size), false) => {
                ui.add_enabled_ui(false, |ui| ui.add_sized(size, edit))
                    .inner
            }
        };
        if take_focus {
            clear_edit_undo(&ctx, id);
            resp.request_focus();
        }
        guard(&ctx, &resp);
        mark_drawn(&ctx, id, scope);
        resp
    }

    /// [`Self::show`] with a show/hide eye inside the box's right edge, for
    /// a box that keeps no reveal flag of its own. It starts hidden, and is
    /// hidden again once the box wasn't drawn for a frame (its card or
    /// dialog went away) or its scope was torn down ([`scrub_scopes`]).
    pub(crate) fn show_with_eye(self, ui: &mut egui::Ui, p: &crate::Palette) -> egui::Response {
        let id = self.id;
        let now = ui.ctx().cumulative_frame_nr();
        let mut revealed = crate::pin_field_revealed(ui.ctx(), id, now);
        let resp = self
            .masked(!revealed)
            .style(|e| e.margin(crate::EYE_TEXT_MARGIN))
            .show(ui);
        crate::reveal_eye(ui, p, &resp, &mut revealed);
        ui.ctx()
            .data_mut(|d| d.insert_temp(reveal_key(id), (revealed, now)));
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
/// drop the focus before the box is drawn); [`sweep_undrawn`] covers a box
/// that is never drawn again.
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

    /// The same box drawn without [`SecretEdit`]: what the tests below show
    /// to leak, so they can't pass on a harness that never records history.
    fn raw_box(ui: &mut egui::Ui, buf: &mut String, id: egui::Id, focus: bool) -> egui::Response {
        let resp = ui.add(egui::TextEdit::singleline(buf).id(id).password(true));
        if focus {
            resp.request_focus();
        }
        resp
    }

    type Draw = fn(&mut egui::Ui, &mut String, egui::Id, bool) -> egui::Response;

    /// Type a secret into `draw`'s box, close its dialog without input (two
    /// frames without it, each after the app's per-frame sweep when
    /// `sweep`), open a fresh one that takes the keyboard, press Ctrl+Z:
    /// what the box then holds.
    fn reopened_after_undo(draw: Draw, sweep: bool) -> String {
        let id = secret_id("test-box");
        let mut kb = Keyboard::new();
        let mut buf = String::new();
        kb.frame(Vec::new(), |ui| {
            draw(ui, &mut buf, id, true);
        });
        kb.type_text("1234-pin", |ui| {
            draw(ui, &mut buf, id, false);
        });
        assert_eq!(buf, "1234-pin");
        // Closed by a job: the buffer dropped, the box not drawn again.
        crate::wipe(&mut buf);
        for _ in 0..2 {
            if sweep {
                sweep_undrawn(&kb.ctx);
            }
            kb.frame(Vec::new(), |_| {});
        }
        // Reopened, taking the keyboard, then Ctrl+Z.
        let mut buf = String::new();
        kb.frame(Vec::new(), |ui| {
            draw(ui, &mut buf, id, true);
        });
        kb.frame(vec![undo_event()], |ui| {
            draw(ui, &mut buf, id, false);
        });
        buf
    }

    #[test]
    fn the_harness_shows_a_raw_box_leaking() {
        assert_eq!(reopened_after_undo(raw_box, false), "1234-pin");
    }

    /// A dialog closed by a job while its box had the keyboard, then opened
    /// again: Ctrl+Z brings nothing back.
    #[test]
    fn a_box_closed_by_a_job_has_no_undo_when_reopened() {
        assert_eq!(reopened_after_undo(secret_box, true), "");
        // Even with no sweep between: the reopened box is empty, so its
        // first frame clears what an earlier one left.
        assert_eq!(reopened_after_undo(secret_box, false), "");
    }

    /// A box closed by a job and reopened with text in it already (so the
    /// empty-box rule doesn't apply), holding the keyboard from its first
    /// frame (so its guard doesn't): only the sweep clears what the closed
    /// box left, and Ctrl+Z brings nothing back.
    #[test]
    fn the_sweep_clears_a_closed_box_reopened_with_text() {
        let reopened = |sweep: bool| {
            let id = secret_id("test-box");
            let mut kb = Keyboard::new();
            let mut buf = String::new();
            kb.frame(Vec::new(), |ui| {
                secret_box(ui, &mut buf, id, true);
            });
            kb.type_text("1234-pin", |ui| {
                secret_box(ui, &mut buf, id, false);
            });
            for _ in 0..2 {
                if sweep {
                    sweep_undrawn(&kb.ctx);
                }
                kb.frame(Vec::new(), |_| {});
            }
            let mut buf = String::from("kept");
            kb.ctx.memory_mut(|m| m.request_focus(id));
            kb.frame(Vec::new(), |ui| {
                secret_box(ui, &mut buf, id, false);
            });
            assert_eq!(kb.ctx.memory(|m| m.focused()), Some(id));
            kb.frame(vec![undo_event()], |ui| {
                secret_box(ui, &mut buf, id, false);
            });
            buf
        };
        assert_eq!(reopened(false), "1234-pin", "without the sweep it leaks");
        assert_eq!(reopened(true), "kept");
    }

    /// Wiped while still drawn and holding the keyboard (another key with
    /// the same layout selected, a lock that keeps the form): Ctrl+Z
    /// brings nothing back.
    #[test]
    fn a_box_wiped_under_the_keyboard_has_no_undo() {
        let id = secret_id("test-box");
        let mut kb = Keyboard::new();
        let mut buf = String::new();
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf, id, true);
        });
        kb.type_text("1234-pin", |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        crate::wipe(&mut buf);
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        assert_eq!(kb.ctx.memory(|m| m.focused()), Some(id), "still focused");
        kb.frame(vec![undo_event()], |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        assert_eq!(buf, "");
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

    /// [`scrub_scopes`]: every box of the scope drawn lately loses its
    /// history, and one holding the keyboard lets go of it, even with text
    /// in it.
    #[test]
    fn scrub_scopes_clears_its_boxes_and_takes_the_keyboard() {
        let (a, b) = (secret_id("test-a"), secret_id("test-b"));
        let mut kb = Keyboard::new();
        let (mut buf_a, mut buf_b) = (String::new(), String::new());
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf_a, a, true);
            secret_box(ui, &mut buf_b, b, false);
        });
        kb.type_text("first", |ui| {
            secret_box(ui, &mut buf_a, a, false);
            secret_box(ui, &mut buf_b, b, false);
        });
        let held = |kb: &Keyboard, id| {
            edit_state_needs_scrub(&egui::TextEdit::load_state(&kb.ctx, id).unwrap())
        };
        assert!(held(&kb, a));
        scrub_scopes(&kb.ctx, &[SecretScope::Key]);
        assert!(!held(&kb, a));
        assert_eq!(kb.ctx.memory(|m| m.focused()), None);
    }

    /// A teardown of one scope leaves another scope's box alone: still
    /// holding the keyboard, its text and its history intact.
    #[test]
    fn scrub_scopes_leaves_other_scopes_focused() {
        let (key, vault) = (secret_id("test-key"), secret_id("test-vault"));
        let mut kb = Keyboard::new();
        let (mut buf_key, mut buf_vault) = (String::new(), String::new());
        let mut draw = |ui: &mut egui::Ui, focus: bool| {
            let resp = SecretEdit::singleline(&mut buf_key, key).show(ui);
            if focus {
                resp.request_focus();
            }
            SecretEdit::singleline(&mut buf_vault, vault)
                .scope(SecretScope::Vault)
                .show(ui);
        };
        kb.frame(Vec::new(), |ui| draw(ui, true));
        kb.type_text("oath-pass", |ui| draw(ui, false));
        scrub_scopes(&kb.ctx, &[SecretScope::Vault, SecretScope::Import]);
        kb.frame(Vec::new(), |ui| draw(ui, false));
        assert_eq!(
            kb.ctx.memory(|m| m.focused()),
            Some(key),
            "keeps the keyboard"
        );
        let held = egui::TextEdit::load_state(&kb.ctx, key).unwrap();
        assert!(edit_state_needs_scrub(&held), "and its own undo history");
        kb.frame(vec![egui::Event::Text("!".into())], |ui| draw(ui, false));
        assert_eq!(buf_key, "oath-pass!", "typing goes on");
    }

    /// A box that takes the keyboard on its own clears its history first.
    #[test]
    fn take_focus_clears_before_it_focuses() {
        let id = secret_id("test-box");
        let mut kb = Keyboard::new();
        let mut buf = String::new();
        kb.frame(Vec::new(), |ui| {
            secret_box(ui, &mut buf, id, true);
        });
        kb.type_text("1234-pin", |ui| {
            secret_box(ui, &mut buf, id, false);
        });
        kb.frame(Vec::new(), |ui| {
            SecretEdit::singleline(&mut buf, id)
                .take_focus(true)
                .show(ui);
        });
        assert_eq!(kb.ctx.memory(|m| m.focused()), Some(id));
        let held = egui::TextEdit::load_state(&kb.ctx, id).unwrap();
        assert!(!edit_state_needs_scrub(&held));
    }

    /// A box drawn with [`SecretEdit::show_with_eye`]: hidden at first, shown
    /// by its eye, and hidden again after a frame without it and after its
    /// scope's teardown, which can redraw it at once for another key.
    #[test]
    fn the_eye_shows_a_box_until_it_goes_away_or_its_scope_does() {
        use crate::key_usage_tests::{chrome_frame, click_events, eye_of, shows};
        let ctx = egui::Context::default();
        crate::ui::theme::install_fonts(&ctx);
        let p = crate::list_filter::test_support::palette();
        let id = secret_id("test-eye");
        let mut buf = String::from("864213");
        let mut frame = |events: Vec<egui::Event>, open: bool| {
            chrome_frame(&ctx, events, |ui| {
                if open {
                    SecretEdit::singleline(&mut buf, id)
                        .sized([220.0, 32.0])
                        .show_with_eye(ui, &p);
                }
            })
            .0
        };
        let reveal =
            |frame: &mut dyn FnMut(Vec<egui::Event>, bool) -> Vec<(String, egui::Rect)>| {
                for events in click_events(eye_of(&ctx, id)) {
                    frame(events, true);
                }
                assert!(
                    shows(&frame(Vec::new(), true), "864213"),
                    "the eye shows it"
                );
            };
        frame(Vec::new(), true);
        assert!(!shows(&frame(Vec::new(), true), "864213"), "starts hidden");
        reveal(&mut frame);
        frame(Vec::new(), false);
        frame(Vec::new(), false);
        assert!(
            !shows(&frame(Vec::new(), true), "864213"),
            "hidden when back"
        );
        reveal(&mut frame);
        scrub_scopes(&ctx, &[SecretScope::Vault]);
        assert!(shows(&frame(Vec::new(), true), "864213"), "another scope's");
        scrub_scopes(&ctx, &[SecretScope::Key]);
        assert!(
            !shows(&frame(Vec::new(), true), "864213"),
            "its own scope's"
        );
    }

    /// Every text box outside this module that is not a secret: (file,
    /// function drawing it, its buffer as written there, what it holds).
    /// A box added anywhere else fails
    /// `secret_boxes_go_through_secret_edit` until it is listed here, or
    /// drawn through [`SecretEdit`].
    #[rustfmt::skip]
    const NOT_SECRET: &[(&str, &str, &str, &str)] = &[
        ("ftotp_pane.rs", "render_ftotp_add_form", "&mut self.ftotp.add.issuer", "Feitian OTP add: issuer"),
        ("ftotp_pane.rs", "render_ftotp_add_form", "&mut self.ftotp.add.account", "Feitian OTP add: account name"),
        ("list_filter.rs", "filter_bar", "query", "a list's filter query (not saved; cleared per key)"),
        ("main.rs", "render_compat_report_dialog", "&mut dialog.text.as_str()", "compatibility report, read-only"),
        ("main.rs", "render_oath_add_modal", "&mut self.oath.add.name", "OATH add: account name"),
        ("main.rs", "render_factory_reset_confirm", "&mut self.factory_reset_confirm_typed", "typed \"reset\" confirmation"),
        ("main.rs", "render_reset_dialog", "&mut self.security_keys.reset.confirm_input", "typed \"reset\" confirmation"),
        ("main.rs", "typed_reset_modal", "&mut buf", "typed \"reset\" confirmation"),
        ("main.rs", "text_field", "buf", "OpenPGP keygen name and email, PIV certificate subject"),
        ("main.rs", "field_with_buttons", "buf", "OpenPGP cardholder name, URL, key-file path"),
        ("main.rs", "sidebar_list", "&mut self.filter", "sidebar filter"),
        ("main.rs", "rename_field_row", "&mut self.rename_input", "a key's friendly name"),
        ("main.rs", "cap_fido2", "buf", "a fingerprint's new name"),
        ("main.rs", "cap_fido2", "&mut self.security_keys.fp_new_name", "a new fingerprint's name"),
        ("main.rs", "render_large_blobs", "&mut self.security_keys.lb_new_text", "largeBlob note: not encrypted, visible to anyone holding the key (the app says so)"),
        ("main.rs", "render_large_blobs", "&mut self.security_keys.lb_edit_text", "largeBlob note: not encrypted, visible to anyone holding the key (the app says so)"),
        ("main.rs", "render_advanced_confirm", "&mut d.min_pin_input", "minimum PIN length (a number)"),
        ("main.rs", "render_piv_cred_modal", "&mut self.piv.chuid_guid", "CHUID GUID"),
        ("main.rs", "render_openpgp_backup_modal", "&mut f.public_path", "public-key file path"),
        ("main.rs", "render_openpgp_backup_modal", "&mut f.backup_path", "backup file path"),
        ("main.rs", "render_openpgp_backup_modal", "&mut f.save_path", "backup save path"),
        ("main.rs", "render_openpgp_backup_modal", "&mut self.openpgp.restore_path", "backup file path to restore"),
        ("main.rs", "cap_piv", "&mut pem.as_str()", "a public key's PEM, read-only"),
        ("main.rs", "molto_view", "&mut self.draft.title", "Molto2 slot title"),
        ("otp_pane.rs", "render_otp_add_form", "&mut self.otp.add.app_name", "OTP add: issuer"),
        ("otp_pane.rs", "render_otp_add_form", "&mut self.otp.add.account_name", "OTP add: account name"),
        ("otp_pane.rs", "render_keyboard_confirm", "&mut t.typed", "typed \"change interface\" confirmation"),
        ("tkotp_pane.rs", "render_tkotp_add_form", "&mut self.tkotp.add.issuer", "TrustKey OTP add: issuer"),
        ("tkotp_pane.rs", "render_tkotp_add_form", "&mut self.tkotp.add.account", "TrustKey OTP add: account name"),
        ("ui/date.rs", "expiry_row", "&mut input.text", "an expiry date"),
        ("vault_pane.rs", "render_vault_import_dialog", "&mut d.new_name", "new vault's name"),
        ("vault_pane.rs", "new_vault_row", "name", "new vault's name"),
    ];

    /// One `TextEdit` built outside this module.
    #[derive(Debug)]
    struct Site {
        file: String,
        line: usize,
        function: String,
        buffer: String,
    }

    /// The source files of this crate, as (path under src/, text).
    fn sources() -> Vec<(String, String)> {
        fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
            let mut entries: Vec<_> = std::fs::read_dir(dir)
                .unwrap()
                .map(|e| e.unwrap().path())
                .collect();
            entries.sort();
            for path in entries {
                if path.is_dir() {
                    walk(&path, root, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let name = path
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push((name, std::fs::read_to_string(&path).unwrap()));
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut out = Vec::new();
        walk(&root, &root, &mut out);
        out
    }

    /// `text`'s lines that build the app (numbered from 1): top-level
    /// `#[cfg(test)] mod`s and comments left out.
    fn app_lines(text: &str) -> Vec<(usize, &str)> {
        let lines: Vec<&str> = text.lines().collect();
        let mut out = Vec::new();
        let mut i = 0;
        while i < lines.len() {
            let next = lines.get(i + 1).copied().unwrap_or("");
            // Only an inline module: `mod foo;` has no body to skip.
            if lines[i] == "#[cfg(test)]"
                && (next.starts_with("mod ") || next.starts_with("pub(crate) mod "))
                && next.trim_end().ends_with('{')
            {
                // A top-level module ends at the first `}` in column 0.
                i += 2;
                while i < lines.len() && lines[i] != "}" {
                    i += 1;
                }
                i += 1;
                continue;
            }
            if !lines[i].trim_start().starts_with("//") {
                out.push((i + 1, lines[i]));
            }
            i += 1;
        }
        out
    }

    /// The name of the `fn` a line declares, if it declares one.
    fn declared_fn(line: &str) -> Option<&str> {
        let mut t = line.trim_start();
        for prefix in [
            "pub(crate) ",
            "pub(super) ",
            "pub ",
            "const ",
            "async ",
            "unsafe ",
        ] {
            t = t.strip_prefix(prefix).unwrap_or(t);
        }
        let rest = t.strip_prefix("fn ")?;
        let end = rest
            .find(|c: char| !(c.is_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }

    /// The argument text after `open` (which ends in `(`), up to its
    /// matching `)` on the same line, or the rest of the line.
    fn argument(after: &str) -> String {
        let mut depth = 0usize;
        for (i, c) in after.char_indices() {
            match c {
                '(' => depth += 1,
                ')' if depth == 0 => return after[..i].trim().to_owned(),
                ')' => depth -= 1,
                _ => {}
            }
        }
        after.trim().to_owned()
    }

    /// Every `TextEdit` built outside this module, and every line outside
    /// it that masks a box or builds one another way.
    fn scan() -> (Vec<Site>, Vec<String>) {
        let mut sites = Vec::new();
        let mut forbidden = Vec::new();
        for (file, text) in sources() {
            if file == "secret_text.rs" {
                continue;
            }
            let mut function = String::new();
            for (n, line) in app_lines(&text) {
                if let Some(name) = declared_fn(line) {
                    function = name.to_owned();
                }
                let mut rest = line;
                while let Some(at) = rest.find("TextEdit::") {
                    let after = &rest[at + "TextEdit::".len()..];
                    let ctor = ["singleline(", "multiline("]
                        .into_iter()
                        .find(|c| after.starts_with(c));
                    match ctor {
                        Some(c) => sites.push(Site {
                            file: file.clone(),
                            line: n,
                            function: function.clone(),
                            buffer: argument(&after[c.len()..]),
                        }),
                        None if after.starts_with("load_state(")
                            || after.starts_with("store_state(") => {}
                        None => forbidden.push(format!("{file}:{n}: {}", line.trim())),
                    }
                    rest = after;
                }
                for word in [
                    ".password(",
                    "text_edit_singleline",
                    "text_edit_multiline",
                    "code_editor(",
                ] {
                    if line.contains(word) {
                        forbidden.push(format!("{file}:{n}: {}", line.trim()));
                    }
                }
            }
        }
        (sites, forbidden)
    }

    /// No secret box bypasses [`SecretEdit`]: nothing outside this module
    /// masks a box (`.password(`) or builds one other than with
    /// `TextEdit::singleline` / `multiline`, and each of those is a box on
    /// [`NOT_SECRET`]. Every entry there is still drawn somewhere, so the
    /// list can't go stale.
    #[test]
    fn secret_boxes_go_through_secret_edit() {
        let (sites, forbidden) = scan();
        assert!(
            forbidden.is_empty(),
            "a masked or otherwise-built text box outside secret_text.rs; draw \
             it with SecretEdit:\n{}",
            forbidden.join("\n")
        );
        let unlisted: Vec<String> = sites
            .iter()
            .filter(|s| {
                !NOT_SECRET
                    .iter()
                    .any(|&(f, func, buf, _)| s.file == f && s.function == func && s.buffer == buf)
            })
            .map(|s| {
                format!(
                    "(\"{}\", \"{}\", \"{}\", \"<holds>\"), // line {}",
                    s.file,
                    s.function,
                    s.buffer.replace('"', "\\\""),
                    s.line
                )
            })
            .collect();
        assert!(
            unlisted.is_empty(),
            "a text box outside secret_text.rs that isn't listed as non-secret; \
             draw a secret with SecretEdit, or add a box that holds no secret \
             to NOT_SECRET:\n{}",
            unlisted.join("\n")
        );
        for &(f, func, buf, holds) in NOT_SECRET {
            assert!(
                sites
                    .iter()
                    .any(|s| s.file == f && s.function == func && s.buffer == buf),
                "NOT_SECRET lists a box no longer drawn: {f} {func} {buf} ({holds})"
            );
        }
    }

    /// The scan sees what it should: a box in a test module or a comment
    /// is not the app's, a box is found with its function and buffer.
    #[test]
    fn the_scan_reads_boxes_functions_and_test_modules() {
        let text = "fn draw(ui: &mut egui::Ui) {\n    ui.add(egui::TextEdit::singleline(&mut self.a.b(c)).margin(m));\n    // egui::TextEdit::singleline(&mut no)\n}\n#[cfg(test)]\nmod tests {\n    fn t() { egui::TextEdit::singleline(&mut x).password(true); }\n}\n";
        let lines = app_lines(text);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(declared_fn(lines[0].1), Some("draw"));
        assert_eq!(
            declared_fn("    pub(crate) fn secret_edit<'a>("),
            Some("secret_edit")
        );
        let line = lines[1].1;
        let at = line.find("singleline(").unwrap() + "singleline(".len();
        assert_eq!(argument(&line[at..]), "&mut self.a.b(c)");
        // An out-of-line test module has no body: nothing after it skipped.
        let text = "#[cfg(test)]\nmod fixtures;\nfn app() {\n    x\n}\n";
        assert_eq!(app_lines(text).len(), 5);
    }
}
