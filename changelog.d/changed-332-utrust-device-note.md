- **The device list names the Identiv / Hirsch uTrust FIDO2.** PIV works on
  firmware 3.33; on firmware 3.30 the key's PIV application signs a SHA-1
  hash it computes itself rather than the data it is sent, so keyroost's
  slot test fails there and no certificate or request signed on it is
  stored or returned. Measured by @bcorob on two of their keys with
  @Snrat's scripts, and analyzed by @Snrat.
  ([#332])
