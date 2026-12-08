//! How long a shown TOTP code is good for: the one piece every code tab
//! (Authenticator, On-device OTP, Feitian OTP) keeps its codes' lifetime in,
//! so none of them does its own window arithmetic.
//!
//! A code the key lists without a touch follows the current window
//! ([`CodeWindow::listed`]): the list is read again when it ends. A code read
//! on touch is read a few seconds ahead ([`CodeWindow::touch_read`]) and
//! lasts until the end of the window it was computed for, refreshes of the
//! list included; then the row offers "Read code" again. An HOTP code has no
//! window: its row keeps `None`.

/// How far ahead a touch read computes its code, as Yubico Authenticator
/// does: one read in the last seconds of a window gets the next window's
/// code (services accept it) instead of one that is about to expire. Each
/// tab's touch read sends the key the time to compute the code for.
const TOUCH_READ_AHEAD_SECS: u64 = 10;

/// The time window of a shown TOTP code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CodeWindow {
    /// The period in seconds (at least 1).
    period: u64,
    /// The end (Unix seconds) of the window a touch code was computed for;
    /// `None` for a listed code, which follows the current window.
    valid_until: Option<u64>,
}

impl CodeWindow {
    /// A code the listing computed for the current window of a
    /// `period`-second credential.
    pub(crate) fn listed(period: u64) -> Self {
        CodeWindow {
            period: period.max(1),
            valid_until: None,
        }
    }

    /// A touch read starting at `now` (Unix seconds) for a `period`-second
    /// credential: the time to send the key, and the window of the code it
    /// computes for that time.
    pub(crate) fn touch_read(now: u64, period: u64) -> (u64, Self) {
        let period = period.max(1);
        let at = now + TOUCH_READ_AHEAD_SECS;
        let window = CodeWindow {
            period,
            valid_until: Some((at / period + 1) * period),
        };
        (at, window)
    }

    /// Whether the code is still good at `now`. A listed code always is:
    /// the list is read again when its window ends.
    pub(crate) fn shown_at(&self, now: u64) -> bool {
        self.valid_until.is_none_or(|end| now < end)
    }

    /// Whether a touch code's window has ended at `now`.
    pub(crate) fn expired(&self, now: u64) -> bool {
        !self.shown_at(now)
    }

    /// Seconds left on the code at `now` and the ring's fill (0 to 1): to
    /// the end of the current window, or of the touch code's own window.
    pub(crate) fn left(&self, now: u64) -> (u64, f32) {
        let secs = match self.valid_until {
            Some(end) => end.saturating_sub(now),
            None => self.period - now % self.period,
        };
        (secs, (secs as f32 / self.period as f32).min(1.0))
    }

    /// Seconds until a code read ahead has its window begin at `now`, or
    /// `None` once it has (and always for a listed code).
    pub(crate) fn wait(&self, now: u64) -> Option<u64> {
        let start = self.valid_until?.saturating_sub(self.period);
        (now < start).then(|| start - now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The start of a 30 s window.
    const START: u64 = 33_334 * 30;

    #[test]
    fn a_touch_read_late_in_a_window_gets_the_next_windows_code() {
        // At :05 the code is for this window, valid until :30.
        let (at, w) = CodeWindow::touch_read(START + 5, 30);
        assert_eq!((at, w.valid_until), (START + 15, Some(START + 30)));
        // At :25 it reads for :35, so the code lasts until :60.
        let (at, w) = CodeWindow::touch_read(START + 25, 30);
        assert_eq!((at, w.valid_until), (START + 35, Some(START + 60)));
    }

    #[test]
    fn a_touch_code_read_at_t_shows_the_rest_of_its_window_then_goes() {
        for t in [START, START + 5, START + 19] {
            let (_, w) = CodeWindow::touch_read(t, 30);
            assert_eq!(w.left(t).0, 30 - t % 30, "read at :{:02}", t % 30);
            assert_eq!(w.wait(t), None);
            assert!(w.shown_at(START + 29));
            assert!(w.expired(START + 30));
        }
    }

    #[test]
    fn a_read_ahead_code_waits_for_its_window_and_counts_down_to_its_end() {
        let (_, w) = CodeWindow::touch_read(START + 25, 30);
        assert_eq!(w.wait(START + 25), Some(5));
        assert_eq!(w.wait(START + 29), Some(1));
        assert_eq!(w.wait(START + 30), None);
        // 35 s left, and the ring is full until under one period.
        assert_eq!(w.left(START + 25), (35, 1.0));
        assert!(w.shown_at(START + 59));
        assert!(w.expired(START + 60));
        assert_eq!(w.left(START + 60).0, 0);
    }

    #[test]
    fn a_listed_code_follows_the_current_window_and_never_expires() {
        let w = CodeWindow::listed(30);
        assert_eq!(w.left(START + 25).0, 5);
        assert_eq!(w.wait(START + 25), None);
        assert!(w.shown_at(u64::MAX));
        assert_eq!(w.valid_until, None);
        // A period of 0 can't divide by zero.
        assert_eq!(CodeWindow::listed(0).left(START).0, 1);
    }
}
