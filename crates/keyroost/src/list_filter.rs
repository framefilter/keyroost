//! One filter box for a key's long lists (passkeys, Authenticator, OTP,
//! Vault, Molto2 slots): the matcher, when the box shows, the box itself
//! (× clear, "N of M", Ctrl/Cmd+F, Esc) and the queries, kept in memory
//! per key and never saved: a query names services.
//!
//! A list keeps drawing from its full rows and only skips the ones the
//! [`Needle`] rejects, so every action still takes its identity from the
//! row it is drawn for.

use eframe::egui::{self, Key, KeyboardShortcut, Modifiers};

use crate::ui::theme::{self, Palette};

/// A list with more entries than this gets the box; a shorter one gets it
/// only while it holds a query.
pub(crate) const SHOW_ABOVE: usize = 8;

/// The one line drawn in a list's place when nothing matches.
pub(crate) const NO_MATCHES: &str = "No matches.";

/// The query lower-cased once, a character at a time, trimmed.
pub(crate) struct Needle(Vec<char>);

impl Needle {
    pub(crate) fn new(query: &str) -> Self {
        Self(fold(query.trim()).collect())
    }

    /// No query, or only spaces: every row matches.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Any of `fields` holds the needle, ignoring case; true when empty.
    pub(crate) fn matches(&self, fields: &[&str]) -> bool {
        self.is_empty() || fields.iter().any(|f| contains_folded(f, &self.0))
    }
}

/// `s` lower-cased, a character at a time: no lower-cased copy of a
/// (possibly private) row text to wipe.
pub(crate) fn fold(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().flat_map(char::to_lowercase)
}

/// Whether `hay` holds `needle` (already lower-cased), ignoring case,
/// without a lower-cased copy of `hay`: a username is private.
fn contains_folded(hay: &str, needle: &[char]) -> bool {
    needle.is_empty()
        || hay.char_indices().any(|(i, _)| {
            let mut h = fold(&hay[i..]);
            needle.iter().all(|n| h.next() == Some(*n))
        })
}

/// Whether a list of `total` entries shows the box for `query`: above
/// [`SHOW_ABOVE`] entries, or while the query holds anything (so the box
/// and its × stay after the list shrinks under it).
pub(crate) fn filter_shown(total: usize, query: &str) -> bool {
    total > SHOW_ABOVE || !query.is_empty()
}

/// The count beside the box while filtering: `3 of 120`.
pub(crate) fn count_text(shown: usize, total: usize) -> String {
    format!("{shown} of {total}")
}

/// The box's ID for list `salt` while key selection `generation` lasts.
/// egui keeps a box's undo history under its ID, so a new selection's
/// boxes start with none: Ctrl+Z never brings back another key's query.
pub(crate) fn box_id(salt: &str, generation: u64) -> egui::Id {
    egui::Id::unique(("list_filter", salt, generation))
}

/// Draws nothing unless [`filter_shown`]. Else one full-width line: the
/// box (ID `id`, from [`ListFilters::box_id`]; hint `hint`), then, while `query` is non-empty, the [`count_text`]
/// (only when the trimmed query is non-empty) and a × that clears it.
/// Ctrl/Cmd+F focuses the box when no dialog shows, scrolls it into view
/// and selects its query; Esc in it clears it when no dialog shows.
pub(crate) fn filter_bar(
    ui: &mut egui::Ui,
    p: &Palette,
    query: &mut String,
    id: egui::Id,
    hint: &str,
    shown: usize,
    total: usize,
) {
    if !filter_shown(total, query) {
        return;
    }
    let ctrl_f = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
    let focus =
        !crate::App::modal_showing(ui.ctx()) && ui.input_mut(|i| i.consume_shortcut(&ctrl_f));
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if !query.is_empty() {
                let (r, resp) =
                    ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                crate::paint_x_icon(ui, r.center(), p.txt3);
                if resp.on_hover_text("Clear filter").clicked() {
                    query.clear();
                }
                if !query.trim().is_empty() {
                    ui.label(
                        egui::RichText::new(count_text(shown, total))
                            .font(theme::f_reg(11.5))
                            .color(p.txt3),
                    );
                }
            }
            let resp = ui.add(
                egui::TextEdit::singleline(query)
                    .id(id)
                    .margin(theme::TEXT_EDIT_MARGIN)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            );
            if focus {
                resp.request_focus();
                // The page may be scrolled past the box: bring it into view.
                resp.scroll_to_me(None);
                // As a browser's find box: the query held is selected, so
                // typing replaces it.
                let mut state = egui::TextEdit::load_state(ui.ctx(), resp.id).unwrap_or_default();
                state
                    .cursor
                    .set_char_range(Some(egui::text::CCursorRange::select_all_str(query)));
                state.store(ui.ctx(), resp.id);
            }
            // While a dialog shows, Esc is the dialog's: it closes the dialog
            // and leaves the query alone.
            if resp.lost_focus()
                && !crate::App::modal_showing(ui.ctx())
                && ui.input(|i| i.key_pressed(Key::Escape))
            {
                query.clear();
            }
        });
    });
    ui.add_space(6.0);
}

/// The one line drawn in a list's place when the needle matches nothing.
/// It fills the width, so the card it sits in is as wide as a card of rows.
pub(crate) fn no_matches(ui: &mut egui::Ui, p: &Palette) {
    ui.set_min_width(ui.available_width());
    ui.label(
        egui::RichText::new(NO_MATCHES)
            .font(theme::f_reg(13.0))
            .color(p.txt3),
    );
}

/// The selected key's list queries, one per list; replaced by [`next`]
/// when another key is selected. The vault keeps its own query
/// (`VaultState::filter`) but takes its box ID from here too.
///
/// [`next`]: ListFilters::next
#[derive(Default)]
pub(crate) struct ListFilters {
    pub(crate) passkeys: String,
    pub(crate) oath: String,
    pub(crate) otp: String,
    pub(crate) ftotp: String,
    pub(crate) tkotp: String,
    pub(crate) molto: String,
    /// Counts key selections; part of every box's ID.
    generation: u64,
}

impl ListFilters {
    /// Empty queries for a newly selected key, under new box IDs.
    pub(crate) fn next(&self) -> Self {
        Self {
            generation: self.generation.wrapping_add(1),
            ..Self::default()
        }
    }

    /// The ID of list `salt`'s box for this selection.
    pub(crate) fn box_id(&self, salt: &str) -> egui::Id {
        box_id(salt, self.generation)
    }
}

/// Headless frames for the lists' filter tests.
#[cfg(test)]
pub(crate) mod test_support {
    use crate::key_usage_tests::{chrome_frame_sized, click_events};
    use crate::ui::theme::{self, Mode, Palette};
    use eframe::egui;

    /// Tall enough that a long list never scrolls out of the frame.
    pub(crate) const PAGE: egui::Vec2 = egui::vec2(1400.0, 2400.0);

    /// A headless context with the app's fonts.
    pub(crate) fn ctx() -> egui::Context {
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        ctx
    }

    /// The dark palette with the first accent.
    pub(crate) fn palette() -> Palette {
        Palette::new(Mode::Dark, Palette::ACCENTS[0], false)
    }

    /// Whether some drawn text is exactly `text`.
    pub(crate) fn has(texts: &[(String, egui::Rect)], text: &str) -> bool {
        texts.iter().any(|(t, _)| t == text)
    }

    /// Two headless frames of `draw` at `size` on `ctx`; the second's
    /// texts and shapes.
    pub(crate) fn settle(
        ctx: &egui::Context,
        size: egui::Vec2,
        mut draw: impl FnMut(&mut egui::Ui),
    ) -> (Vec<(String, egui::Rect)>, Vec<egui::Shape>) {
        chrome_frame_sized(ctx, size, Vec::new(), &mut draw);
        chrome_frame_sized(ctx, size, Vec::new(), &mut draw)
    }

    /// Move, press and release at `pos` (three frames) on `ctx`.
    pub(crate) fn click_at(
        ctx: &egui::Context,
        size: egui::Vec2,
        pos: egui::Pos2,
        mut draw: impl FnMut(&mut egui::Ui),
    ) {
        for events in click_events(pos) {
            chrome_frame_sized(ctx, size, events, &mut draw);
        }
    }

    /// The center of the × delete icon on the row whose text is exactly
    /// `row_text`: among `Shape::LineSegment`s spanning 7x7 to the right of
    /// that text, the one closest to it vertically. Panics when none.
    pub(crate) fn x_icon_beside(
        texts: &[(String, egui::Rect)],
        shapes: &[egui::Shape],
        row_text: &str,
    ) -> egui::Pos2 {
        let (_, row) = texts
            .iter()
            .find(|(t, _)| t == row_text)
            .unwrap_or_else(|| panic!("no text {row_text:?} in {texts:?}"));
        shapes
            .iter()
            .filter_map(|s| match s {
                egui::Shape::LineSegment { points: [a, b], .. } => {
                    let d = *b - *a;
                    let x_like = (d.x.abs() - 7.0).abs() < 0.01 && (d.y.abs() - 7.0).abs() < 0.01;
                    let c = a.lerp(*b, 0.5);
                    (x_like && c.x > row.right()).then_some(c)
                }
                _ => None,
            })
            .min_by(|a, b| {
                let dy = |c: &egui::Pos2| (c.y - row.center().y).abs();
                dy(a).total_cmp(&dy(b))
            })
            .unwrap_or_else(|| panic!("no × right of {row_text:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{click_at, ctx, has, palette, settle, x_icon_beside};
    use super::*;
    use crate::key_usage_tests::chrome_frame_sized;
    use eframe::egui::{self, Event, Key, KeyboardShortcut, Modifiers};

    const SIZE: egui::Vec2 = egui::vec2(400.0, 120.0);
    const HINT: &str = "Filter entries\u{2026}";

    /// The test box's ID.
    fn t_id() -> egui::Id {
        box_id("t", 0)
    }

    fn ctx_and_palette() -> (egui::Context, Palette) {
        (ctx(), palette())
    }

    fn key(key: Key, modifiers: Modifiers) -> Event {
        Event::Key {
            key,
            modifiers,
            pressed: true,
            repeat: false,
            physical_key: None,
        }
    }

    #[test]
    fn needle_folds_unicode_trims_and_empty_matches_all() {
        assert!(Needle::new("ÄRZTE").matches(&["Ärzte"]));
        assert!(Needle::new("  git ").matches(&["GitHub"]));
        assert!(Needle::new("lic").matches(&["", "Alice"]));
        assert!(!Needle::new("bank").matches(&["GitHub", "alice"]));
        let spaces = Needle::new("   ");
        assert!(spaces.is_empty());
        assert!(spaces.matches(&["x"]));
        assert!(Needle::new("").matches(&[]));
    }

    #[test]
    fn filter_shown_rule() {
        assert!(!filter_shown(8, ""));
        assert!(filter_shown(9, ""));
        // A query keeps the box after the list shrinks under it.
        assert!(filter_shown(0, "git"));
        assert!(filter_shown(3, " "));
    }

    #[test]
    fn count_text_reads_n_of_m() {
        assert_eq!(count_text(3, 120), "3 of 120");
    }

    #[test]
    fn ctrl_f_focuses_the_box_and_esc_clears_it() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::new();
        let (texts, _) = settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        assert!(texts.iter().any(|(t, _)| t == HINT), "{texts:?}");
        let frame = |q: &mut String, events: Vec<Event>| {
            chrome_frame_sized(&ctx, SIZE, events, |ui| {
                filter_bar(ui, &p, q, t_id(), HINT, 9, 9)
            });
        };
        frame(&mut q, vec![key(Key::F, Modifiers::COMMAND)]);
        assert!(ctx.memory(|m| m.has_focus(t_id())));
        frame(&mut q, vec![Event::Text("git".into())]);
        assert_eq!(q, "git");
        frame(&mut q, vec![key(Key::Escape, Modifiers::NONE)]);
        assert!(q.is_empty(), "{q:?}");
    }

    #[test]
    fn esc_elsewhere_and_hidden_box_leave_things_alone() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::from("git");
        settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        chrome_frame_sized(&ctx, SIZE, vec![key(Key::Escape, Modifiers::NONE)], |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        assert_eq!(q, "git", "Esc outside the box clears nothing");

        // Three entries and no query: no box, and Ctrl+F stays for others.
        let (ctx, p) = ctx_and_palette();
        let mut q = String::new();
        let ctrl_f = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
        let (texts, _) =
            chrome_frame_sized(&ctx, SIZE, vec![key(Key::F, Modifiers::COMMAND)], |ui| {
                filter_bar(ui, &p, &mut q, t_id(), HINT, 3, 3)
            });
        assert!(!texts.iter().any(|(t, _)| t == HINT), "{texts:?}");
        assert!(
            ctx.input_mut(|i| i.consume_shortcut(&ctrl_f)),
            "Ctrl+F consumed"
        );
        assert!(!ctx.memory(|m| m.has_focus(t_id())));
    }

    #[test]
    fn ctrl_f_waits_while_a_dialog_shows() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::new();
        settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        let ctrl_f = KeyboardShortcut::new(Modifiers::COMMAND, Key::F);
        chrome_frame_sized(&ctx, SIZE, vec![key(Key::F, Modifiers::COMMAND)], |ui| {
            // A dialog drawn this frame, recorded as every dialog is.
            crate::App::register_modal(ui.ctx(), egui::Id::unique("dialog"));
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        assert!(!ctx.memory(|m| m.has_focus(t_id())));
        assert!(
            ctx.input_mut(|i| i.consume_shortcut(&ctrl_f)),
            "Ctrl+F consumed"
        );
    }

    #[test]
    fn clear_button_and_count_show_while_filtering() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::from("git");
        let (texts, shapes) = settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 2, 12)
        });
        assert!(texts.iter().any(|(t, _)| t == "2 of 12"), "{texts:?}");
        let x = x_icon_beside(&texts, &shapes, "2 of 12");
        click_at(&ctx, SIZE, x, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 2, 12)
        });
        assert!(q.is_empty(), "{q:?}");
    }

    #[test]
    fn spaces_only_show_the_clear_button_but_no_count() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::from("  ");
        let (texts, _) = settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 3, 3)
        });
        assert!(!texts.iter().any(|(t, _)| t.contains(" of ")), "{texts:?}");
    }

    #[test]
    fn no_matches_says_so() {
        let (ctx, p) = ctx_and_palette();
        let (texts, _) = settle(&ctx, SIZE, |ui| no_matches(ui, &p));
        assert!(texts.iter().any(|(t, _)| t == NO_MATCHES), "{texts:?}");
    }

    /// The card holding "No matches." is as wide as a card of rows, not
    /// as wide as its text.
    #[test]
    fn no_matches_fills_its_card() {
        let (ctx, p) = ctx_and_palette();
        let (mut room, mut card) = (0.0, 0.0);
        settle(&ctx, SIZE, |ui| {
            room = ui.available_width();
            card = theme::card_frame(&p)
                .show(ui, |ui| no_matches(ui, &p))
                .response
                .rect
                .width();
        });
        assert!(room > 300.0, "{room}");
        assert!((room - card).abs() < 0.5, "card {card} in {room}");
    }

    /// Ctrl/Cmd+F on a page scrolled past the box brings the box into
    /// view, and selects the query held so typing replaces it.
    #[test]
    fn ctrl_f_scrolls_the_box_into_view_and_selects_the_query() {
        let (ctx, p) = ctx_and_palette();
        ctx.global_style_mut(|s| s.scroll_animation = egui::style::ScrollAnimation::none());
        let mut q = String::from("git");
        let frame = |q: &mut String, offset: Option<f32>, events: Vec<Event>| {
            chrome_frame_sized(&ctx, SIZE, events, |ui| {
                let mut area = egui::ScrollArea::vertical();
                if let Some(y) = offset {
                    area = area.vertical_scroll_offset(y);
                }
                egui::CentralPanel::default().show(ui, |ui| {
                    area.show(ui, |ui| {
                        filter_bar(ui, &p, q, t_id(), HINT, 9, 9);
                        ui.add_space(2000.0);
                        ui.label("end");
                    });
                });
            })
            .0
        };
        let in_view = |texts: &[(String, egui::Rect)]| {
            texts
                .iter()
                .any(|(t, r)| t == "git" && r.min.y >= 0.0 && r.max.y <= SIZE.y)
        };
        // Scrolled past the end: the area settles on its last row.
        frame(&mut q, Some(5000.0), Vec::new());
        frame(&mut q, None, Vec::new());
        let texts = frame(&mut q, None, Vec::new());
        assert!(has(&texts, "end"), "scrolled to the end: {texts:?}");
        assert!(!in_view(&texts), "{texts:?}");

        frame(&mut q, None, vec![key(Key::F, Modifiers::COMMAND)]);
        assert!(ctx.memory(|m| m.has_focus(t_id())));
        // The area moves to its target over the next two frames.
        frame(&mut q, None, Vec::new());
        let texts = frame(&mut q, None, Vec::new());
        assert!(in_view(&texts), "the box scrolled into view: {texts:?}");
        frame(&mut q, None, vec![Event::Text("bank".into())]);
        assert_eq!(q, "bank", "typing replaced the held query");
    }

    /// After another key is selected, Ctrl+Z in a box never brings back the
    /// query typed for the key before.
    #[test]
    fn undo_never_brings_back_the_previous_keys_query() {
        let ctrl_z = || vec![key(Key::Z, Modifiers::COMMAND)];
        // Types "bank" for one key, lets egui's undo history take it, then
        // selects another key with `select` and presses Ctrl+Z in its box.
        let after_undo = |select: fn(&ListFilters) -> ListFilters| {
            let (ctx, p) = ctx_and_palette();
            let mut lf = ListFilters::default();
            let frame = |lf: &mut ListFilters, events: Vec<Event>| {
                chrome_frame_sized(&ctx, SIZE, events, |ui| {
                    let id = lf.box_id("otp");
                    filter_bar(ui, &p, &mut lf.otp, id, HINT, 9, 9)
                });
            };
            frame(&mut lf, Vec::new());
            frame(&mut lf, vec![key(Key::F, Modifiers::COMMAND)]);
            frame(&mut lf, vec![Event::Text("bank".into())]);
            // Two seconds of frames: the undo history settles on "bank".
            for _ in 0..40 {
                frame(&mut lf, Vec::new());
            }
            assert_eq!(lf.otp, "bank");
            lf = select(&lf);
            frame(&mut lf, Vec::new());
            frame(&mut lf, vec![key(Key::F, Modifiers::COMMAND)]);
            for _ in 0..40 {
                frame(&mut lf, Vec::new());
            }
            frame(&mut lf, ctrl_z());
            frame(&mut lf, Vec::new());
            lf.otp
        };
        // The box under its old ID would bring it back: what this guards.
        assert_eq!(after_undo(|_| ListFilters::default()), "bank");
        assert_eq!(after_undo(ListFilters::next), "");
    }

    /// Esc while a dialog shows is the dialog's: the query stays.
    #[test]
    fn esc_while_a_dialog_shows_keeps_the_query() {
        let (ctx, p) = ctx_and_palette();
        let mut q = String::from("git");
        settle(&ctx, SIZE, |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        chrome_frame_sized(&ctx, SIZE, vec![key(Key::F, Modifiers::COMMAND)], |ui| {
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        assert!(ctx.memory(|m| m.has_focus(t_id())));
        // A dialog opened on its own while the box kept focus.
        chrome_frame_sized(&ctx, SIZE, vec![key(Key::Escape, Modifiers::NONE)], |ui| {
            crate::App::register_modal(ui.ctx(), egui::Id::unique("dialog"));
            filter_bar(ui, &p, &mut q, t_id(), HINT, 9, 9)
        });
        assert_eq!(q, "git");
    }
}
