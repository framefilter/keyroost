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
- **The P-521 library moved to `p521` 0.14.1 with `ecdsa` 0.17.1, which
  closes RUSTSEC-2026-0662.** keyroost was not exposed to it: the weakness
  needs deterministic P-521 signing over a prehash of 66 bytes or more, and
  keyroost signs OpenPGP P-521 keys over a 64-byte SHA-512 digest, which the
  advisory lists as unaffected; P-521 keys made with keyroost don't need to
  be replaced. ([#329])
