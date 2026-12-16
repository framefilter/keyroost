- **A filter box above a key's long lists in the app.** FIDO2 passkeys,
  Molto2 slots, Authenticator, On-device OTP, Feitian OTP, TrustKey OTP and
  Vault lists with more than 8 entries get a box that narrows the list to
  what you type (case-insensitive, matching what a row shows), with an
  "N of M" count and a × to clear it. Ctrl+F (Cmd+F on macOS) jumps to it
  and Esc clears it. The filter is kept per list and per key in memory
  only, and is cleared when another key is selected. Codes hidden by the
  filter keep counting down and expiring as before. ([#327])
