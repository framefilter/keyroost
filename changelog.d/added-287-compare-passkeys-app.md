- **The app compares the passkeys on two keys.** With a second FIDO2 key
  connected, "Compare with another key…" on the FIDO2 tab's passkey list shows
  the passkeys found on only one of them, as `fido credential compare` does.
  It asks for the second key's PIN and changes nothing. ([#287])
