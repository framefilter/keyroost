//! How long a TOTP code is good for: the one piece keyroost's code commands
//! and the app's code tabs (Authenticator, On-device OTP, Feitian OTP,
//! TrustKey OTP) keep a code's lifetime in, so none of them does its own
//! window arithmetic.
//!
//! A code computed for a known time lasts until the end of that time's
//! window ([`CodeWindow::for_time`]). A code read on touch is asked for a few
//! seconds ahead ([`CodeWindow::touch_read`]), so it doesn't run out right
//! after the touch; near the end of a window that makes it the next window's
//! code, which is good only once that window begins ([`CodeWindow::wait`]).
//! A code a list shows follows the current window ([`CodeWindow::listed`]):
//! the list is read again when it ends. An HOTP code has no window.

/// How far ahead a touch read computes its code, as Yubico Authenticator
/// does: one read in the last seconds of a window gets the next window's
/// code (services accept it) instead of one that is about to expire. Each
/// touch read sends the key the time to compute the code for. A credential
/// with a short period reads ahead a third of it at most
/// ([`CodeWindow::touch_read`]), so its code is never more than one window
/// ahead.
pub const TOUCH_READ_AHEAD_SECS: u64 = 10;

/// Why a code read with a touch is refused: the key answered after the
/// window it computed the code for had ended. The same words wherever a
/// touch code is read (the CLI's code commands, the app's tabs).
pub const WINDOW_ENDED_DURING_TOUCH: &str =
    "that code's time window ended while the key waited for the touch; read it again";

/// The time window of a TOTP code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeWindow {
    /// The period in seconds (at least 1).
    period: u64,
    /// The end (Unix seconds) of the window the code was computed for;
    /// `None` for a listed code, which follows the current window.
    valid_until: Option<u64>,
}

impl CodeWindow {
    /// A code the listing computed for the current window of a
    /// `period`-second credential.
    pub fn listed(period: u64) -> Self {
        CodeWindow {
            period: period.max(1),
            valid_until: None,
        }
    }

    /// A code computed for `at` (Unix seconds) by a `period`-second
    /// credential: good until the end of the window `at` falls in.
    pub fn for_time(at: u64, period: u64) -> Self {
        let period = period.max(1);
        CodeWindow {
            period,
            valid_until: Some((at / period + 1) * period),
        }
    }

    /// A touch read starting at `now` (Unix seconds) for a `period`-second
    /// credential: the time to send the key ([`TOUCH_READ_AHEAD_SECS`]
    /// ahead, or a third of the period when that is less), and the window of
    /// the code it computes for that time.
    pub fn touch_read(now: u64, period: u64) -> (u64, Self) {
        let at = now + TOUCH_READ_AHEAD_SECS.min(period.max(1) / 3);
        (at, Self::for_time(at, period))
    }

    /// Whether the code is still good at `now`. A listed code always is:
    /// the list is read again when its window ends.
    pub fn shown_at(&self, now: u64) -> bool {
        self.valid_until.is_none_or(|end| now < end)
    }

    /// Whether the code's window has ended at `now` (never for a listed
    /// code).
    pub fn expired(&self, now: u64) -> bool {
        !self.shown_at(now)
    }

    /// Seconds left on the code at `now`, waiting included, and that as a
    /// share of the period (0 to 1, for a countdown ring): to the end of the
    /// code's own window, or of the current one for a listed code.
    pub fn left(&self, now: u64) -> (u64, f32) {
        let secs = match self.valid_until {
            Some(end) => end.saturating_sub(now),
            None => self.period - now % self.period,
        };
        (secs, (secs as f32 / self.period as f32).min(1.0))
    }

    /// Seconds until a code read ahead has its window begin at `now`, or
    /// `None` once it has (and always for a listed code).
    pub fn wait(&self, now: u64) -> Option<u64> {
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

    /// A 5 s credential reads 1 s ahead, not 10: its code is for this
    /// window, or in its last second for the next one, never two ahead.
    #[test]
    fn a_short_period_reads_ahead_less_than_one_window() {
        let (at, w) = CodeWindow::touch_read(START + 2, 5);
        assert_eq!((at, w.valid_until), (START + 3, Some(START + 5)));
        assert_eq!(w.left(START + 2).0, 3);
        let (at, w) = CodeWindow::touch_read(START + 4, 5);
        assert_eq!((at, w.valid_until), (START + 5, Some(START + 10)));
        assert_eq!(w.wait(START + 4), Some(1));
        for t in START..START + 5 {
            let (_, w) = CodeWindow::touch_read(t, 5);
            assert!(w.wait(t).unwrap_or(0) <= 1, "read at +{}", t - START);
        }
        // 1 and 2 s periods don't read ahead at all.
        assert_eq!(CodeWindow::touch_read(START + 1, 2).0, START + 1);
        // 30 and 60 s periods read the full 10 s ahead.
        assert_eq!(CodeWindow::touch_read(START, 30).0, START + 10);
        assert_eq!(CodeWindow::touch_read(START, 60).0, START + 10);
    }

    #[test]
    fn a_code_for_a_known_time_lasts_until_that_windows_end() {
        let w = CodeWindow::for_time(START + 7, 30);
        assert_eq!(w.valid_until, Some(START + 30));
        assert_eq!((w.left(START + 7).0, w.wait(START + 7)), (23, None));
        assert!(w.expired(START + 30));
        // A 60 s credential.
        assert_eq!(
            CodeWindow::for_time(START, 60).valid_until,
            Some(START + 60)
        );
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
