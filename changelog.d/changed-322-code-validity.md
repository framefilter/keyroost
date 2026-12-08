- **`oath code`, `otp code` and `feitian code` say how long a TOTP code is
  valid.** The code stays alone on stdout; a line on stderr follows it,
  such as `valid for 24s`. A code that waits for a touch is read up to 10
  seconds ahead, as the app reads it, so near the end of a time window it
  is the next window's code: `valid in 4s, for 30s`. If the touch comes
  after that code's window ended, the command prints no code and says to
  read it again (`feitian code` already did); this holds with `--json`
  too. A code read without a touch whose window rolls over during the read
  is read again instead. `otp code` now reads the entry list first over
  USB too, to know whether the entry waits for a touch; if the list can't
  be read, the code is read for the current time. The `--json` fields are
  unchanged. ([#322])
- Library API (`keyroost-proto`): new `code_window` module (`CodeWindow`,
  `TOUCH_READ_AHEAD_SECS`, `WINDOW_ENDED_DURING_TOUCH`), the code lifetime
  the CLI and the app share. (`keyroost-token2otp`): new
  `entry::totp_period_secs` and `Entry::period_secs`. ([#322])
