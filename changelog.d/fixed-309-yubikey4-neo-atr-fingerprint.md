- **PIV recognizes YubiKey 4 and NEO ATR identities.** `fingerprint::classify`
  now matches `Yubikey4`, `YubikeyNEO`, and `YubikeyNEOr3` in addition to
  `YubiKey`, so YubiKey 4 and NEO devices fingerprint as `YubiKey` and reach
  the OTP serial fallback from #306. Verified on a YubiKey 4 (firmware 4.3.7).
  Contributed by @plaflamme. ([#309])
