- **The RSA library moved to `rsa` 0.10, which closes the "Marvin" timing
  advisory (RUSTSEC-2023-0071).** keyroost was never exposed to it: the
  weakness is in RSA decryption on the computer, and keyroost only reads RSA
  key files, makes and signs OpenPGP key sets, and checks a key's results
  against its public key; any decryption happens on the security key. RSA
  key files, backups and `.p12` files that loaded before still load, keys with
  unevenly sized primes included. ([#314])
