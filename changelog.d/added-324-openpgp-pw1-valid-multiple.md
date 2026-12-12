- Library API (`keyroost-transport`): `OpenPgpStatus` gains a public
  `pw1_valid_multiple`, whether the card keeps the signing PIN valid for
  more than one signature (`false` when it asks for the PIN before every
  signature). Contributed by @plaflamme. ([#324])
