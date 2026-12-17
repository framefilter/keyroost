- **TrustKey B210H: the codes stored on the key.** `keyroostctl trustkey`
  shows the key's firmware and serial, lists its TOTP and HOTP accounts,
  reads, adds (6, 7 or 8 digits), imports and deletes them, and sets which
  HOTP account a short touch types (`trustkey button set|clear`, TrustKey
  Manager's Configure Touch). The app has a matching "TrustKey OTP" tab,
  an Overview card and TrustKey as an import destination. keyroost sends
  only the commands and settings seen in TrustKey Manager's own traffic,
  and only to a key identified as a B210H by both its USB IDs and its
  AAGUID. `list` and `list --json` (`key_serial`) also show the key's own
  serial, and the compatibility report gains a TrustKey OTP block.
  Requests are signed over the subcommand and its parameters, as the key
  accepted. Tested on a B210H by @Ephemera42, who also supplied the USB
  captures: adding, importing, listing, TOTP and HOTP codes, setting and
  clearing HOTP-on-touch, and deleting with the CLI; accounts and codes in
  the app. ([#326], [#332])
- Library API (`keyroost-ctap`): new `trustkey` module (B210H request
  builders and answer parsers). The `--debug` CTAP trace now hides the
  payload of vendor commands `0xBE` and `0xBF` on every device. ([#326])
- Library API (`keyroost-transport`): new `TrustKeySession`,
  `TrustKeyError`, `TrustKeyListing`, `ProbeReport`, `ProbeStep`,
  `ProbeOutcome`, `CalculateSkip`, `identity::trustkey_serial`,
  `import::read_trustkey_existing` and `import::TrustKeyImportStore`.
  ([#326], [#332])
- Library API (`keyroost-resolve`): new `Caps::TRUSTKEY_OTP`,
  `report::TrustKeyOtpFacts` and `KeyFacts::trustkey_otp`. Breaking: new
  variant `Need::TrustKeyOtp`, new public fields `Device::key_serial` and
  `Identities::trustkey`; `-d` also matches a key's own serial. ([#326])
- Library API (`keyroost-import`): new `Note::ReplacesSeveral` and the
  TrustKey helpers (`TRUSTKEY_UNCONFIRMED`, `trustkey_refusal`,
  `trustkey_name`, `trustkey_account`, `trustkey_checked_name`). Breaking:
  new variants `Store::TrustKeyOtp` and `StoredName::TrustKey`. ([#326])
