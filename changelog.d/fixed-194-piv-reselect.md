- **A refused PIV operation no longer makes the next one fail too.** After a
  key refuses a long signing or decryption request, keyroost selects PIV again
  before the next command. An Identiv/Hirsch uTrust FIDO2 key was seen adding
  the next request's data to the refused one. ([#194])
