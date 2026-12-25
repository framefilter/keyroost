//! Installed fonts for the characters the bundled ones lack.
//!
//! Names on a key are in the user's own language, and the bundled fonts cover
//! Latin text and a few symbols. `egui_system_font_provider` finds an installed
//! font for the rest, but it panics on a Linux system that has fontconfig and
//! not one font: its loading thread dies, and the first lookup then takes the
//! window down with it. A box in place of a character is the right outcome
//! there, so the lookup runs guarded.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use egui::epaint::text::{FallbackRequest, FontInsert, FontProvider};

/// Let `ctx` borrow installed fonts. Call once, in `App::new`.
pub fn install(ctx: &egui::Context) {
    ctx.add_font_provider(Arc::new(Guarded::new(
        egui_system_font_provider::SystemFontProvider::new(),
    )));
}

/// A provider whose panic means "no font", from then on.
struct Guarded<P> {
    inner: P,
    failed: AtomicBool,
}

impl<P> Guarded<P> {
    fn new(inner: P) -> Self {
        Self {
            inner,
            failed: AtomicBool::new(false),
        }
    }
}

impl<P: FontProvider> FontProvider for Guarded<P> {
    fn font_for(&self, request: &FallbackRequest<'_>) -> Option<FontInsert> {
        if self.failed.load(Ordering::Relaxed) {
            return None;
        }
        // Unwind safe: after a panic `inner` is never used again.
        catch_unwind(AssertUnwindSafe(|| self.inner.font_for(request))).unwrap_or_else(|_| {
            self.failed.store(true, Ordering::Relaxed);
            None
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn a_font_lookup_that_panics_leaves_a_box_and_is_not_tried_again() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let ctx = egui::Context::default();
        ctx.add_font_provider(Arc::new(Guarded::new(|_: &FallbackRequest<'_>| {
            CALLS.fetch_add(1, Ordering::Relaxed);
            panic!("no fonts on this computer")
        })));
        let id = egui::FontId::proportional(14.0);
        let mut out = ctx.run_ui(Default::default(), |ui| {
            ui.fonts_mut(|f| {
                assert!(!f.has_glyph(&id, '\u{65e5}'));
                assert!(!f.has_glyph(&id, '\u{672c}'));
                assert!(f.has_glyph(&id, 'a'));
            });
        });
        out.textures_delta.clear();
        assert_eq!(CALLS.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn a_font_that_is_found_is_passed_on() {
        let guarded = Guarded::new(|r: &FallbackRequest<'_>| {
            Some(FontInsert::new(
                r.cluster,
                egui::FontData::from_static(include_bytes!("../../assets/IBMPlexSans-Regular.ttf")),
                Vec::new(),
            ))
        });
        let family = egui::FontFamily::Proportional;
        for cluster in ["\u{65e5}", "\u{672c}"] {
            let request = FallbackRequest {
                cluster,
                family: &family,
            };
            assert_eq!(guarded.font_for(&request).unwrap().name, cluster);
        }
    }
}
