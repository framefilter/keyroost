- **The app's pages read like one app.** The On-device OTP and Feitian OTP
  tabs show codes the way the Authenticator tab does (large code, countdown,
  copy and delete icons, "Read code" for entries that need a touch), and
  their "Erase all"/"Reset" moved into a red card with a help dot. In short
  windows the key header shrinks to one line and the tabs stay in view. Cards
  fill the page and line up with the header, the scroll bar sits in the
  margin (the Molto2 page's was hidden in smaller windows), OpenPGP's "Set
  name…"/"Set URL…" sit next to their fields, and PIV slot tabs switch to
  short labels instead of wrapping. The FIDO2 reset card and button now
  read "Reset FIDO2", every reset card has a help dot, and the reset help
  says only what each reset asks for. ([#320])
- **The FIDO2 reset dialog now says a reset erases the key's storage**,
  including a name stored on the key and a password vault; it used to say
  the storage was kept. ([#320])
