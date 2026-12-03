- **Turn an OpenPGP card's KDF setting on or off.** `openpgp kdf enable` /
  `disable` and the OpenPGP tab's "Turn KDF on…" / "Turn KDF off…" change
  the setting and keep your PINs: keyroost sets them back in the new form,
  checks each step, and stops at the first unexpected answer, saying where
  the card is. Running the same command again finishes a change that was
  interrupted. Any reset code is removed. A YubiKey only allows the change
  with no keys on it. Checked on a YubiKey 5.7, a Nitrokey 3 and a Token2
  PIN+; other cards are marked Experimental. ([#NNN])
