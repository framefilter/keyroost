- **A secret typed into the app can no longer be brought back with Ctrl+Z.**
  egui keeps an undo history for every text box, including masked ones,
  and some ways a secret box could close (a dialog closed by the app, a
  key unplugged or switched, the vault locking after an error) left that
  history in place, so Ctrl+Z in the reopened box could restore, for
  example, a vault backup passphrase. Every secret box in the app (PINs,
  PUKs, management keys, passwords, seeds, otpauth:// links, backup
  passphrases, vault entries) now goes through one shared box that wipes
  its history whenever it closes, empties or is torn down, and a test
  fails if a new secret box skips it. Ctrl+Z also no longer restores a
  secret box you emptied yourself. ([#329])
