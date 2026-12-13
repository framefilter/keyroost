- **A PIV certificate or request the card signed is checked before it is
  stored or returned.** `piv cert generate`, `piv cert request` and the
  app's PIV tab verify the card's signature against the slot's public key
  first; one that does not verify now stops with an error, where a
  certificate that fails its own signature check used to be stored. For
  library users: `keyroost_pivtest::verify_signature`, and
  `TransportError::PivSignatureNotVerified` with `PivSignedObject` in
  `keyroost-transport`. Contributed by @Snrat. ([#330])
