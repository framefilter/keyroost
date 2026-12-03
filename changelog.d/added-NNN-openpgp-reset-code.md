- **Set, change, remove and use an OpenPGP card's reset code.** A reset
  code is an optional code that unblocks a blocked user PIN without the admin
  PIN, for example when IT keeps the admin PIN. `openpgp reset-code set` /
  `clear`, `openpgp pin unblock --reset-code` and the OpenPGP tab's "Set reset
  code…", "Remove reset code…" and "With the reset code" do it, and
  `openpgp info` shows whether the card has one. A reset code needs at least
  8 characters. A YubiKey doesn't allow removing one (replace it, or an
  OpenPGP factory reset removes it along with the keys); a Nitrokey 3 does.
  Turning KDF on or off ends a reset code, and keyroost's KDF messages now
  say where to set a new one. ([#NNN])
