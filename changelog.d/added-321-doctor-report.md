- **A compatibility report for device-support issues.** `keyroostctl doctor
  --report` and the app's "Create compatibility report…" button show what a
  key is and what it answers, read-only and without a PIN or touch: USB IDs,
  the FIDO2 details and model, the OATH, OpenPGP and PIV versions, and which
  vendor features answer. Serial numbers are shortened, and names, accounts,
  passkeys and certificate details are left out. The app shows the report
  before you copy it. `fido info` also lists the key's signing algorithms.
  ([#321])
- **The programmable token page scrolls in short windows** and gets the
  one-line header the other pages use there; before, the bottom of its form
  could be cut off. ([#321])
- Library API (`keyroost-ctap`): `AuthenticatorInfo` gains a public
  `algorithms` field, so code that builds it without
  `..Default::default()` needs the new field. ([#321])
- Library API (`keyroost-transport`): new `Session::close_leaving_card` and
  the same on `Token2ProgSession` (close without resetting the card),
  `reader_atr` and `reader_usb_device` (they send nothing to the card),
  `PivSession::retired_slots()` and `PivSession::applet_identity()`. ([#321])
- Library API (`keyroost-resolve`): new `report` module, and the FIDO
  metadata and `fido info` row helpers moved here from the CLI; now depends
  on `keyroost-piv`. ([#321])
