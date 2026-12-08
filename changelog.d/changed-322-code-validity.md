- **`oath code`, `otp code` and `feitian code` say how long a TOTP code is
  valid.** The code stays alone on stdout; a line on stderr follows it,
  such as `valid for 24 s`. A code that waits for a touch is read 10
  seconds ahead, as the app reads it, so near the end of a time window it
  is the next window's code: `valid in 4 s, for 30 s`. A code whose window
  ended before it could be printed is refused with a message to read it
  again. `otp code` now reads the entry list first over USB too, to know
  whether the entry waits for a touch. `--json` output is unchanged.
  ([#322])
- Library API (`keyroost-proto`): new `code_window` module (`CodeWindow`,
  `TOUCH_READ_AHEAD_SECS`), the code lifetime the CLI and the app share.
  (`keyroost-token2otp`): new `entry::totp_period_secs` and
  `Entry::period_secs`. ([#322])
