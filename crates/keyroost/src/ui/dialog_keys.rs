//! The keyboard in dialogs, the same in every one of them
//! (`App::modal_window_help` calls [`begin`] and [`end`]):
//!
//! - a dialog opens with the keyboard in its first text box;
//! - Enter in a text box moves to the next one, and in the last one it
//!   presses the dialog's action ([`enter_submits`]). A form is therefore
//!   never sent half filled: a change of PIN sent with only its first box
//!   typed would use up a try;
//! - only a fresh press counts, never a held key's repeats: a refused PIN
//!   must not be sent again because Enter was still down;
//! - an action that erases or replaces something never takes Enter: its
//!   button isn't asked ([`crate::theme::submit_button`]), and the keyboard
//!   stays in the box.

use eframe::egui;

/// Dialogs whose text box is only there to be read.
const READ_ONLY: &[&str] = &["compat_report"];

/// What a dialog's keyboard did up to its last frame.
#[derive(Clone, Default)]
struct State {
    /// The frame it was last drawn in.
    seen: u64,
    /// Its first text box has yet to get the keyboard.
    focus_first: bool,
    /// Enter sent it: if it is still there once the job is over (the key
    /// refused, or a check did), its first box gets the keyboard back.
    sent: bool,
    /// Its text boxes, in drawing order.
    boxes: Vec<egui::Id>,
    /// The one of them that had the keyboard.
    focused: Option<egui::Id>,
}

/// An Enter in the dialog on top.
#[derive(Clone, Copy)]
struct Enter {
    /// The text box it was pressed in; `None` in a dialog without any.
    in_box: Option<egui::Id>,
    /// No text box follows that one.
    last: bool,
    /// The key was already down: nothing acts on it, and its box keeps the
    /// keyboard (egui takes it away on every Enter).
    held: bool,
    /// Something acted on it.
    taken: bool,
}

fn state_id(dialog: &str) -> egui::Id {
    egui::Id::unique(("dialog_keys", dialog))
}

fn enter_id() -> egui::Id {
    egui::Id::unique("dialog_enter")
}

fn job_id() -> egui::Id {
    egui::Id::unique("dialog_job_running")
}

/// Say whether a device job runs, once per frame before the dialogs.
pub fn set_job_running(ctx: &egui::Context, running: bool) {
    ctx.data_mut(|d| d.insert_temp(job_id(), running));
}

/// Whether Enter was pressed this frame: `Some(true)` for a held key's
/// repeat, `Some(false)` for a fresh press.
fn enter_pressed(ctx: &egui::Context) -> Option<bool> {
    ctx.input(|i| {
        i.events.iter().find_map(|e| match e {
            egui::Event::Key {
                key: egui::Key::Enter,
                pressed: true,
                repeat,
                modifiers,
                ..
            } if modifiers.is_none() => Some(*repeat),
            _ => None,
        })
    })
}

/// Before a dialog's contents: note an Enter meant for it. `on_top`: no
/// other dialog is above it.
pub fn begin(ctx: &egui::Context, dialog: &str, on_top: bool) {
    let now = ctx.cumulative_frame_nr();
    let mut state = ctx
        .data(|d| d.get_temp::<State>(state_id(dialog)))
        .filter(|s| s.seen + 1 >= now)
        .unwrap_or_else(|| State {
            focus_first: !READ_ONLY.contains(&dialog),
            ..State::default()
        });
    state.seen = now;
    let enter = enter_pressed(ctx)
        .filter(|_| on_top && !egui::Popup::is_any_open(ctx))
        .and_then(|held| match state.focused {
            Some(id) => Some(Enter {
                in_box: Some(id),
                last: state.boxes.last() == Some(&id),
                held,
                taken: false,
            }),
            // Nothing to type and no button chosen with Tab.
            None => {
                (state.boxes.is_empty() && ctx.memory(|m| m.focused()).is_none()).then_some(Enter {
                    in_box: None,
                    last: true,
                    held,
                    taken: false,
                })
            }
        });
    ctx.data_mut(|d| {
        d.insert_temp(state_id(dialog), state);
        match enter {
            Some(e) => {
                d.insert_temp(enter_id(), e);
            }
            None => d.remove::<Enter>(enter_id()),
        }
    });
}

/// Take the Enter noted this frame if `wants` it. A multi-line box keeps
/// the keyboard on Enter (it is a new line there), so that one never counts.
fn take(ctx: &egui::Context, wants: impl FnOnce(&Enter) -> bool) -> bool {
    let Some(mut enter) = ctx.data(|d| d.get_temp::<Enter>(enter_id())) else {
        return false;
    };
    let left = enter
        .in_box
        .is_none_or(|id| ctx.memory(|m| !m.has_focus(id)));
    if enter.taken || enter.held || !left || !wants(&enter) {
        return false;
    }
    enter.taken = true;
    ctx.data_mut(|d| d.insert_temp(enter_id(), enter));
    true
}

/// Whether Enter was pressed in the dialog's last text box: press its
/// action. Ask only for an action that is ready and erases nothing.
pub fn enter_submits(ctx: &egui::Context) -> bool {
    take(ctx, |e| e.in_box.is_some() && e.last)
}

/// Whether Enter was pressed in the text box `id`, which has an action of
/// its own beside it (Open, Unlock).
pub fn enter_in(ctx: &egui::Context, id: egui::Id) -> bool {
    take(ctx, |e| e.in_box == Some(id))
}

/// Whether Enter was pressed in a dialog with nothing to type: press Done.
pub fn enter_dismisses(ctx: &egui::Context) -> bool {
    take(ctx, |e| e.in_box.is_none())
}

/// The enabled text boxes in `layer`, in the order they were drawn.
fn text_boxes(ctx: &egui::Context, layer: egui::LayerId) -> Vec<egui::Id> {
    let widgets: Vec<egui::Id> = ctx.viewport(|v| {
        v.this_pass
            .widgets
            .get_layer(layer)
            .filter(|w| w.enabled && w.sense.is_focusable())
            .map(|w| w.id)
            .collect()
    });
    widgets
        .into_iter()
        .filter(|&id| egui::TextEdit::load_state(ctx, id).is_some())
        .collect()
}

fn focus(ctx: &egui::Context, id: egui::Id) {
    // As `SecretEdit::take_focus`: a box never gets the keyboard with an
    // earlier text's undo history.
    crate::secret_text::clear_edit_undo(ctx, id);
    ctx.memory_mut(|m| m.request_focus(id));
    ctx.request_repaint();
}

/// After a dialog's contents (drawn in `layer`): put the keyboard where the
/// module's rules say.
pub fn end(ctx: &egui::Context, dialog: &str, layer: egui::LayerId, on_top: bool) {
    let Some(mut state) = ctx.data(|d| d.get_temp::<State>(state_id(dialog))) else {
        return;
    };
    state.boxes = text_boxes(ctx, layer);
    if on_top {
        let focused = ctx.memory(|m| m.focused());
        let enter = ctx.data(|d| d.get_temp::<Enter>(enter_id()));
        match enter {
            Some(Enter { taken: true, .. }) => state.sent = true,
            Some(Enter {
                in_box: Some(id),
                held,
                ..
            }) if focused.is_none() => {
                if let Some(at) = state.boxes.iter().position(|b| *b == id) {
                    let next = state.boxes.get(at + 1).filter(|_| !held);
                    focus(ctx, *next.unwrap_or(&id));
                }
            }
            _ => {
                let job = ctx.data(|d| d.get_temp::<bool>(job_id())).unwrap_or(false);
                let again = state.sent && !job;
                if let Some(&first) = state.boxes.first() {
                    if state.focus_first || (again && focused.is_none()) {
                        focus(ctx, first);
                    }
                    state.focus_first = false;
                }
                if again {
                    state.sent = false;
                }
            }
        }
    }
    state.focused = ctx
        .memory(|m| m.focused())
        .filter(|id| state.boxes.contains(id));
    ctx.data_mut(|d| d.insert_temp(state_id(dialog), state));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{key_event, Keyboard};
    use crate::ui::theme::{self, BtnKind, Mode, Palette};
    use egui::{Key, Modifiers};

    fn enter() -> Vec<egui::Event> {
        vec![key_event(Key::Enter, Modifiers::NONE)]
    }

    /// A key held down: egui marks a press without a release as a repeat.
    fn release() -> Vec<egui::Event> {
        vec![egui::Event::Key {
            key: Key::Enter,
            physical_key: None,
            pressed: false,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]
    }

    /// A dialog with `texts.len()` boxes and one action.
    struct Dialog {
        kb: Keyboard,
        texts: Vec<String>,
        kind: BtnKind,
        ready: bool,
        sent: u32,
    }

    impl Dialog {
        fn new(boxes: usize, kind: BtnKind) -> Self {
            let mut d = Self {
                kb: Keyboard::new(),
                texts: vec![String::new(); boxes],
                kind,
                ready: true,
                sent: 0,
            };
            for _ in 0..3 {
                d.frame(Vec::new());
            }
            d
        }

        fn frame(&mut self, events: Vec<egui::Event>) {
            let p = Palette::new(Mode::Dark, Palette::ACCENTS[0], false);
            let (texts, sent) = (&mut self.texts, &mut self.sent);
            let (kind, ready) = (self.kind, self.ready);
            self.kb.frame(events, |ui| {
                let ctx = ui.ctx().clone();
                crate::App::modal_window(&ctx, &p, "keys_test", "T", 300.0, |ui| {
                    for (i, t) in texts.iter_mut().enumerate() {
                        ui.add(egui::TextEdit::singleline(t).id(box_id(i)));
                    }
                    if theme::dialog_buttons(ui, &p, "Go", kind, ready, None)
                        == theme::DialogChoice::Act
                    {
                        *sent += 1;
                    }
                });
            });
        }

        fn press_enter(&mut self) {
            self.frame(enter());
            self.frame(release());
        }

        fn focused(&self) -> Option<usize> {
            let id = self.kb.ctx.memory(|m| m.focused())?;
            (0..self.texts.len()).find(|&i| box_id(i) == id)
        }
    }

    fn box_id(i: usize) -> egui::Id {
        egui::Id::unique(("keys-test-box", i))
    }

    #[test]
    fn a_dialog_opens_with_its_first_box_ready_to_type_in() {
        let mut d = Dialog::new(2, BtnKind::Primary);
        assert_eq!(d.focused(), Some(0));
        d.frame(vec![egui::Event::Text("abc".into())]);
        assert_eq!(d.texts[0], "abc");
    }

    #[test]
    fn enter_walks_the_boxes_and_sends_from_the_last() {
        let mut d = Dialog::new(3, BtnKind::Primary);
        d.press_enter();
        assert_eq!((d.focused(), d.sent), (Some(1), 0));
        d.press_enter();
        assert_eq!((d.focused(), d.sent), (Some(2), 0));
        d.press_enter();
        assert_eq!(d.sent, 1);
    }

    /// Still there after it was sent (refused): back to the first box, but
    /// only once no job runs.
    #[test]
    fn a_refused_dialog_gets_the_keyboard_back_when_the_job_ends() {
        let mut d = Dialog::new(2, BtnKind::Primary);
        d.press_enter();
        d.frame(enter());
        set_job_running(&d.kb.ctx, true);
        d.frame(release());
        d.frame(Vec::new());
        assert_eq!(d.focused(), None, "during the job");
        set_job_running(&d.kb.ctx, false);
        d.frame(Vec::new());
        assert_eq!((d.focused(), d.sent), (Some(0), 1));
    }

    /// A refused PIN must not be sent again by a key still held down.
    #[test]
    fn a_held_enter_sends_once() {
        let mut d = Dialog::new(1, BtnKind::Primary);
        for _ in 0..8 {
            d.frame(enter());
        }
        assert_eq!(d.sent, 1);
        assert_eq!(d.focused(), Some(0), "the box keeps the keyboard");
        d.frame(release());
        d.press_enter();
        assert_eq!(d.sent, 2, "a new press counts");
    }

    #[test]
    fn enter_never_presses_an_erasing_action_or_one_not_ready() {
        let mut d = Dialog::new(1, BtnKind::Danger);
        d.press_enter();
        assert_eq!((d.focused(), d.sent), (Some(0), 0), "Danger");
        let mut d = Dialog::new(1, BtnKind::Primary);
        d.ready = false;
        d.press_enter();
        assert_eq!((d.focused(), d.sent), (Some(0), 0), "not ready");
    }

    /// No box: Enter presses Done, and never a question's action.
    #[test]
    fn enter_without_a_box_presses_only_done() {
        let mut d = Dialog::new(0, BtnKind::Primary);
        d.press_enter();
        assert_eq!(d.sent, 0);

        let p = Palette::new(Mode::Dark, Palette::ACCENTS[0], false);
        let mut kb = Keyboard::new();
        let mut done = 0;
        for events in [Vec::new(), Vec::new(), enter(), release()] {
            kb.frame(events, |ui| {
                let ctx = ui.ctx().clone();
                crate::App::modal_window(&ctx, &p, "done_test", "T", 300.0, |ui| {
                    done += u32::from(theme::done_button(ui, &p));
                });
            });
        }
        assert_eq!(done, 1);
    }

    /// Only the dialog on top hears Enter.
    #[test]
    fn enter_reaches_only_the_dialog_on_top() {
        let p = Palette::new(Mode::Dark, Palette::ACCENTS[0], false);
        let mut kb = Keyboard::new();
        let (mut a, mut b) = (String::new(), String::new());
        let (mut a_sent, mut b_sent) = (0, 0);
        let frames = [
            (Vec::new(), false),
            (Vec::new(), false),
            (Vec::new(), true),
            (Vec::new(), true),
            (enter(), true),
            (release(), true),
        ];
        for (events, with_b) in frames {
            kb.frame(events, |ui| {
                let ctx = ui.ctx().clone();
                let dialog = |id: &str, text: &mut String, sent: &mut u32| {
                    crate::App::modal_window(&ctx, &p, id, "T", 300.0, |ui| {
                        ui.text_edit_singleline(text);
                        *sent +=
                            u32::from(theme::submit_button(ui, &p, BtnKind::Primary, "Go", None));
                    });
                };
                dialog("top_a", &mut a, &mut a_sent);
                if with_b {
                    dialog("top_b", &mut b, &mut b_sent);
                }
            });
        }
        assert_eq!((a_sent, b_sent), (0, 1));
    }
}
