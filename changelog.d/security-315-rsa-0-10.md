- **The RSA library moved to `rsa` 0.10, which closes the "Marvin" timing
  advisory (RUSTSEC-2023-0071).** keyroost was never exposed to it: the
  weakness is in RSA decryption on the computer, and keyroost only reads RSA
  key files, makes and signs OpenPGP key sets, and checks a key's results
  against its public key; any decryption happens on the security key. RSA
  key files, backups and `.p12` files that loaded before still load, keys with
  unevenly sized primes included. `serde_json` moved to 1.0.157 for
  RUSTSEC-2026-0649 and RUSTSEC-2026-0650, which need its `raw_value` feature;
  keyroost doesn't use it. ([#315])
