<p align="center">
  <img src="docs/assets/keyroost-logo.png" alt="keyroost" width="200">
</p>

# keyroost

An independent, vendor-neutral app for managing all your hardware security keys
in one place.

## What it is

keyroost is an open-source Rust toolchain for hardware security keys, working
across vendors over PC/SC and USB HID. It speaks FIDO2/CTAP2, OATH (TOTP/HOTP),
and the OpenPGP and PIV card protocols, manages on-device OTP on Token2,
Feitian and TrustKey FIDO keys, keeps passwords in an encrypted vault on FIDO2 keys
(experimental), and also programs the Token2 Molto2 / Molto2v2 TOTP token. Ships a Rust library,
a CLI (`keyroostctl`), and a desktop GUI (`keyroost`) with a dark and light
theme — implemented from public standards, with no vendor SDKs, no Python, and
no Qt.

> **Built with AI.** I saw a real need for this but never learned to code, so
> the parts I author — code, docs, and all — are written end-to-end with AI.
> (Contributions from others, such as Token2's, are their own human-designed and
> -developed work — see the Contributors section.) Since the AI I use learned
> from the vast commons of free and open-source software people have generously
> shared, releasing keyroost as FOSS isn't really a choice; it's giving back to
> what made it possible. Issues, review, and contributions are warmly welcome —
> see [CONTRIBUTING.md](CONTRIBUTING.md).

**New to hardware keys?** Read the companion guide —
[*"So you bought a hardware security key… now what?"*](https://framefilter.github.io/keyroost/) —
a short, vendor-neutral tour of what FIDO2, OATH, OpenPGP, and PIV actually do.

## What it does

- **FIDO2 / CTAP2** — enumerate authenticators, read `authenticatorGetInfo`,
  manage resident credentials (list / metadata / delete), set / change the PIN
  and show how many attempts are left, reset a key (USB replug ceremony, or in place for a card in a
  reader). Fingerprint (bio) enrollment — list / enroll / rename / delete — and
  FIDO Metadata Service (MDS) authenticator identification (the app's
  Overview tab, `fido info`). Unlock with the key's fingerprint sensor
  instead of the PIN (experimental): CLI `--unlock fingerprint|auto` and the
  app's Touch fingerprint button. PIN
  protocols v1 and v2. CTAP 2.1 security policy over
  `authenticatorConfig` (always-require-UV, minimum PIN length, force a PIN
  change, enterprise attestation) and a largeBlob store for plaintext notes (`fido blob`)
  over `authenticatorLargeBlobs`. Works over USB-HID and over a PC/SC reader —
  both NFC (CTAP-over-NFC) and a contact / ISO-7816 chip reader (T=0) — not just
  direct USB. Resident-credential metadata surfaces the fuller passkey detail
  too: the user's UPN, display name, user id, and the full credential id.
  Resident SSH credentials can be listed and their stored OpenSSH certificate
  extracted from largeBlob to a `-cert.pub` file (`fido ssh`). Also an
  encrypted password vault on FIDO2 keys with a large-blob store, opened with
  the PIN or a fingerprint, and a touch (`fido vault`, experimental); it uses Token2 FidoParole's vault and
  backup formats, checked against FidoParole's own vault code and libfido2.
  The app has a Vault tab on each FIDO2 key that can hold one (experimental),
  with the same features.
  The large-blob store is shared space on the key, meant for data that
  belongs to a passkey; each vault is kept there as the data of its own
  credential. Websites may store data there too, so keep vaults small;
  `fido vault list` shows how full the store is. A `fido blob` note and a
  name on the key are kept there without belonging to a passkey, so a
  browser may clear them when the store is full and a website needs room;
  setting them again restores them.
- **OATH (TOTP/HOTP)** — list, add, delete, and compute codes over PC/SC,
  including applet-password set / clear / unlock, and a factory reset of the
  applet (`oath reset`) — the recovery path for a forgotten password. In
  the GUI, secret fields have a reveal (eye) toggle so you can check an OTP
  secret before committing it.
- **OpenPGP card (v3.4)** — read status; generate keys on-card in any algorithm
  the card accepts (RSA 2048/3072/4096, Ed25519, X25519, NIST P-256/384/521,
  secp256k1, brainpool) for the signature, encryption, or authentication slot;
  create all three keys on the computer with a passphrase-protected,
  GnuPG-compatible backup (RSA 2048/3072/4096, NIST P-256/384/521, secp256k1,
  Curve 25519), restore a backup or a `gpg --export-secret-keys` file onto a
  card, and change a key's expiry date; or import an RSA key (2048-4096 bits)
  from a PKCS#1/PKCS#8 PEM/DER file — each writes the v4 fingerprint and a
  generation timestamp so GnuPG recognizes the key; sign (SHA-256 or SHA-1); decrypt; authenticate (a client/SSH
  signature with the Authentication key via INTERNAL AUTHENTICATE); set
  cardholder name / URL; change the user / admin PIN and unblock a locked PIN;
  factory-reset the applet. On a card with the KDF setting on, keyroost sends
  PINs hashed as the setting asks, and `openpgp kdf enable` / `disable` turn
  the setting on or off, keeping the PINs. Set, change or remove a reset code
  (an optional code that unblocks a blocked user PIN without the admin PIN),
  and unblock with it, from `openpgp reset-code` and `openpgp pin unblock
  --reset-code`, and the OpenPGP tab.
- **PIV (SP 800-73-4)** — full management: status (detected applet,
  applet/firmware version, serial, PIN retries, which slots hold a certificate
  or a key, including any retired slots 82–95 in use), on-card key generation (RSA, ECC P-256/384/521, Ed25519,
  X25519), certificate import / export, self-signed certs or a CSR for a CA,
  importing a private key with its certificate from a `.p12` / `.pfx` file
  (`piv key import`; legacy-encrypted files (RC2/3DES, the kind some
  certificate authorities such as Spain's FNMT still issue) open directly;
  on a Nitrokey 3, RSA keys into slot 9A; not available on HID Crescendo
  cards; on Token2 keys, verified for P-256 keys only), clearing a slot's
  certificate (`piv cert delete`) or key (`piv key delete`),
  moving a key between slots (`piv key move`), writing a
  fresh CHUID with a random GUID (`piv chuid generate`) so Windows re-reads a
  reprovisioned card, and PIN / PUK / management-key changes and applet reset.
  A certificate too large for a slot can be stored gzip-compressed, as the PIV
  standard allows (`--compress` / `--no-compress`).
  A read-only `test` runs every private-key operation a slot's key supports
  (decrypt for RSA, key-agree for the ECDH curves, sign for RSA / ECDSA /
  Ed25519) and checks each result against the slot certificate's public key,
  or, for a slot without one, the key the card reports.
  keyroost identifies which PIV implementation a card runs (YubiKey, Token2,
  Nitrokey, Swissbit, HID Crescendo and others) and offers vendor extensions
  such as `piv key move` and `piv key delete` according to a built-in list of what each
  supports. A feature the list marks unsupported stays visible, and the GUI's
  **Enable Anyway** or the CLI's `--force` turns it on (except key import
  from a file, which follows the list strictly).
  Every slot-taking command addresses
  9A/9C/9D/9E *and* the 20 Yubico retired key-management slots (82–95), so keys
  can be archived and rotated. The GUI collects the
  management key per operation (and wipes it after), which is ideal for a slot or
  two; for **provisioning many slots or keys, the CLI is the intended path** — the
  management key and PIN come from env/stdin once, so a shell loop does the batch
  (see the [PIV guide](https://framefilter.github.io/keyroost/piv.html)).
- **Token2 Molto2 / Molto2v2** — program a slot from an `otpauth://` URI or
  a QR code scanned from a PNG/JPEG screenshot or the live screen; import a
  whole authenticator export into consecutive slots; sync the host clock;
  rotate the customer key; factory reset.
- **Importing authenticator codes** — import an authenticator export (Aegis,
  plain or encrypted; 2FAS; a list of `otpauth://` URIs; a QR screenshot,
  including a Google Authenticator export) into a YubiKey, Solo 2,
  Nitrokey 3 or CanoKey (OATH), a Token2 key's OTP storage, a Feitian key's OTP applet,
  a TrustKey B210H's OTP storage, or a Molto2. keyroost shows what each code
  becomes before it writes anything (`oath import`, `otp import`,
  `feitian import`, `trustkey import`, `molto import --in`, or drop the file on the GUI); see
  [Importing codes](#importing-codes).
- **Token2 single-profile programmable TOTP token** — program the seed and TOTP
  configuration onto Token2's single-account card/fob tokens (OTPC-P1-i / P2-i,
  miniOTP-2-i / 3-i, C301-i, C302-i) over a PC/SC reader. These authenticate
  with a fixed device key rather than a customer key, and hold one account
  rather than many; keyroost reads the device serial / model and on-device
  clock, writes the seed, and sets the HMAC algorithm, time-step, and
  display-timeout (`prog info` / `seed` / `config`, or the GUI's
  programmable-token pane). The wire protocol is documented in
  [`docs/PROTOCOL-token2prog.md`](docs/PROTOCOL-token2prog.md).
- **Token2 on-device OTP (PIN+ Series FIDO keys)** — store TOTP/HOTP credentials
  directly on a Token2 FIDO security key and read their codes over USB-HID, NFC,
  or CCID; configure the single HOTP-on-touch keystroke slot; read the serial;
  and enable / disable the key's USB interfaces (FIDO / keyboard-HID / CCID).
  On R3.4+ keys the codes can be put behind an OTP PIN (`otp pin set`,
  `otp pin verify`, `otp pin change`, `otp pin clear`, `otp pin status`); note
  there is no PIN reset — a blocked PIN is recoverable only by erasing every
  OTP entry. On Bio3 keys with a fingerprint enrolled, a fingerprint touch can
  release protected codes as an alternative to the PIN
  (`otp fingerprint status`, `otp fingerprint enable`,
  `otp fingerprint disable`, `otp list --unlock fingerprint`, and
  `otp list --unlock auto`, which tries the fingerprint and falls back to
  the PIN); fingerprint
  enrollment itself is done through the key's FIDO2 fingerprint setup.
- **Feitian OTP (Feitian FIDO keys)** — list, read, add, import and delete
  the TOTP/HOTP accounts in the OTP applet Feitian keys carry, over the
  smart-card interface, or over USB (HID) for a key with no smart-card
  reader here (`feitian info` / `list` / `code` / `add` /
  `import` / `delete` / `reset`, or the GUI's Feitian OTP tab). The key
  computes a code, saves or deletes an account, and resets the applet, once
  it is touched; after a reset keyroost lists every slot and reports the
  accounts wiped only when all of them read empty. The applet speaks
  Feitian's own protocol, documented in
  [`docs/PROTOCOL-feitianotp.md`](docs/PROTOCOL-feitianotp.md).
- **TrustKey OTP (TrustKey B210H)** — list, read, add, import and delete
  the TOTP/HOTP accounts the key stores, over the key's FIDO interface
  (USB HID), with its FIDO2 PIN; on Windows from an administrator terminal
  (`trustkey info` / `list` / `code` / `add` / `import` / `delete`, and
  HOTP-on-touch with `trustkey button set` / `clear`, or the app's TrustKey
  OTP tab). SHA-1, 6 to 8 digits, 30 s, as TrustKey Manager offers. The key
  computes a code for the time keyroost sends, with no touch. Built from
  captures of TrustKey Manager; the commands are documented in
  [`docs/PROTOCOL-trustkey.md`](docs/PROTOCOL-trustkey.md).
- **One-shot factory reset** — `keyroostctl factory-reset` (and a card on
  the GUI device Overview tab) resets every applet keyroost can reset on a key
  in turn: OATH, OpenPGP, Token2 OTP, Feitian OTP, PIV, then FIDO2. It has no step for the codes
  on a TrustKey B210H; delete those with `trustkey delete`. In a terminal you confirm by
  typing `reset`; a script passes `--yes`. On a USB key the FIDO2 step ends
  with an unplug/replug (detected automatically) and a touch; a card in a smart-card reader is instead
  reset in place (no replug, no touch — the card is power-cycled in the
  reader). The Token2 OTP and Feitian OTP steps, the OATH step on a
  Nitrokey 3, and the PIV step on a Feitian BioPass FIDO Pro ask for a
  touch on the key. On a CanoKey on its own USB reader, keyroost uses
  CanoKey's own device-wide reset instead: it blocks the Admin PIN, then resets everything, FIDO2
  included, with no replug, once the key gets a quick tap each time it
  blinks. A FIDO2 key with no serial number is reset only while it
  is the only key plugged in; otherwise keyroost names the keys to unplug
  before anything is wiped. Only manufacturer-intended resets are used, and
  each step reports its own outcome rather than being folded into one
  "done".
- **Friendly device names** — name a key to target it with `--device NAME`
  when several are connected, instead of by a reshuffling `/dev/hidrawN` path.
  Keep the name on this computer (`keys.json`, which stores a salted
  fingerprint of the key, never its serial) or on the key itself, where every
  computer running keyroost sees it (see [Naming a key](#naming-a-key)).
  Destructive operations act on one specific key, never "the first key
  found": a lone key is used, and with several, a terminal asks you to pick
  and a script is refused. The confirmation question names the key.
  `keys.json` lives in `%APPDATA%\keyroost` on Windows and in
  `$XDG_CONFIG_HOME/keyroost` (else `~/.config/keyroost`) elsewhere, macOS
  included, and names are validated with anti-spoofing checks while
  allowing a relaxed, readable character set.
  On Windows, keyroost recognizes a key's FIDO side and its smart-card reader
  as one key from where both sit in the Windows device tree, without opening
  either. On macOS, which reports no USB position, and on Windows when the
  tree doesn't answer, keyroost asks each side for the identity it reports (a
  YubiKey's serial, a Solo 2's ID, a Token2 key's serial) and joins them into
  one entry when they match. If two keys of the same make are connected and
  one doesn't answer, it is shown as two entries rather than guessed at.

## Supported devices

| Device | Capabilities | Notes |
|---|---|---|
| **Token2 Molto2 / Molto2v2** | TOTP slot programming, code import | Hardware-verified. Programmed over the vendor-specific SM4-MAC protocol ([docs/PROTOCOL.md](docs/PROTOCOL.md)); supports importing Aegis / 2FAS / otpauth-list exports and QR screenshots, clock sync, and customer-key rotation. |
| **Token2 single-profile tokens** (OTPC-P1-i / P2-i, miniOTP-2-i / 3-i, C301-i, C302-i) | Single-account TOTP seed + config programming | Programmed over the vendor-specific SM4-MAC protocol with a fixed device key ([docs/PROTOCOL-token2prog.md](docs/PROTOCOL-token2prog.md)); writes the seed and the TOTP algorithm / time-step / display-timeout over a contact or contactless PC/SC reader. The model is recognized from the device serial. |
| **Token2 PIN+ Series** | FIDO2 (+ bio), OTP (incl. import), OpenPGP, PIV | FIDO2 with fingerprint/bio enrollment and FIDO Metadata Service (MDS) display, plus on-device OTP (TOTP/HOTP) over CCID / NFC / USB-HID, validated on PIN+ hardware. Over USB-HID keyroost sends the OTP commands through the CTAPHID vendor command Token2 documented ([#155](https://github.com/framefilter/keyroost/issues/155)), verified on a PIN+ Series FIDO + PGP key (release R3.4); keys that don't answer it get the earlier report-framed channel. Importing an authenticator export into OTP storage follows Token2's published OTP specification (see [Importing codes](#importing-codes)). HID/keyboard HOTP applies to the models that carry it — recent releases (R3.2+/R3.3+) have no HID-HOTP and ship with the HID channel disabled by design; CCID is the intended path there. Keys running the R3.4+ OTP applet can put codes behind an OTP PIN; keys without it answer the capability probe with "no such command" and are unaffected. Contributed by [@token2](https://github.com/token2). PIV management was exercised on Token2 hardware by [@episource](https://github.com/episource) ([#128](https://github.com/framefilter/keyroost/pull/128)), and keyroost decodes the BCD-coded serial Token2's PIV and OpenPGP applets report; `piv info` and `openpgp info` show the key's full serial, read from its OTP applet. On OpenPGP, turning the KDF setting on and off and the reset code were checked on a PIN+; the rest of OpenPGP, and OATH, **haven't been checked on PIN+ hardware by this project yet** (experimental). |
| **YubiKey** (5 series) | FIDO2, OATH (incl. import), OpenPGP, PIV | Built and verified against a YubiKey 5.7, including PIV key import from a `.p12` / `.pfx` file (RSA-2048/4096, ECC P-256/P-384, Ed25519, X25519, with PIN and touch policies). On a YubiKey 4 (firmware 4.3.7), [@plaflamme](https://github.com/plaflamme) checked that keyroost recognizes the key's PIV applet and shows its serial. |
| **SoloKeys Solo 2** | FIDO2, OATH (incl. import) | Trussed firmware; no OpenPGP applet. **HOTP caveat:** the last-shipped Solo 2 firmware (2.964) computes HOTP over a 4-byte counter where RFC 4226 specifies 8, so its HOTP codes won't verify against standards-compliant servers (hardware-verified; fixed in the current upstream Trussed secrets app, but Solo 2 no longer receives firmware updates). TOTP is unaffected — its 8-byte time challenge comes from the host. |
| **Nitrokey 3** | FIDO2, OATH (incl. import), OpenPGP, PIV | Built around the same Trussed firmware core as Solo 2, but the final firmware is different — e.g. Nitrokey 3 has PIV support, while Solo 2 does not. PIV verified on a Nitrokey 3A NFC (firmware 1.8.3), contributed by [@episource](https://github.com/episource); keyroost reads the serial and firmware version from the Nitrokey admin application. Importing an RSA-2048 key and certificate from a `.p12` / `.pfx` file into slot 9A verified on firmware 1.9.1. OATH verified on firmware 1.9.0: adding, listing, TOTP and HOTP codes, and touch-required accounts, which also need a touch to save; deleting any account, or resetting the Authenticator, also needs a touch. This firmware has no CALCULATE ALL, so the Authenticator tab reads codes one at a time. Importing codes into its OATH storage follows Nitrokey's published secrets-app source (see [Importing codes](#importing-codes)). OpenPGP key generation, signing and reset exercised on firmware 1.9.1. |
| **Swissbit iShield Key 2 Pro** (and iShield Key 1) | PIV (partial) | Key generation and certificate handling verified by [@episource](https://github.com/episource) on their own iShield Key 2 Pro. keyroost doesn't use the slot key type and PIN/touch policy this card reports in GET METADATA ([#113](https://github.com/framefilter/keyroost/issues/113)), so a slot without a certificate reads "no certificate (a key may be present)". Answers the Yubico version extension with four bytes instead of three; keyroost keeps the reply as sent. On the iShield Key 1 and 2, keyroost reads the serial and device name from Swissbit's own management applications (and, on the Key 1, the firmware version) for `piv info` and the GUI, contributed by [@episource](https://github.com/episource) ([#163](https://github.com/framefilter/keyroost/pull/163)). Other applets not yet exercised by this project. |
| **Feitian FIDO keys with the OTP applet** (e.g. ePass FIDO NFC Plus, BioPass FIDO Pro) | FIDO2, Feitian OTP (incl. import); OpenPGP / PIV only if the key carries those applets | Feitian keys' OTP applet, reached over PC/SC with Feitian's own protocol ([docs/PROTOCOL-feitianotp.md](docs/PROTOCOL-feitianotp.md)), or over the key's FIDO HID interface when it has no smart-card reader here. Verified by [@Snrat](https://github.com/Snrat) on an ePass FIDO NFC Plus (OTP applet 1.0.2) on Windows: listing accounts, reading TOTP and HOTP codes, and adding, importing and deleting accounts ([#268](https://github.com/framefilter/keyroost/pull/268)); resetting the applet with accounts in its default slot, on its own and as a `factory-reset` step; and reaching it over FIDO HID, on that key and on a BioPass FIDO Pro ([#273](https://github.com/framefilter/keyroost/pull/273)). The applet's slot access codes aren't supported. PIV on these two products — key import, PIN and touch policies, RSA-3072/4096, the PIN and PUK retry counts, a new management key, PIV reset, and a generated key's public key read from its attestation — checked by [@Snrat](https://github.com/Snrat) on one key of each with the command line ([#274](https://github.com/framefilter/keyroost/pull/274), [#286](https://github.com/framefilter/keyroost/pull/286)). On Windows, when the system reports a Feitian key's card as not responding, keyroost warm-resets it once and connects again. The FIDO2 side follows the generic row below. |
| **TrustKey B210H** | FIDO2, TrustKey OTP (incl. import, HOTP-on-touch) | The key's OTP storage, reached over its FIDO HID interface with TrustKey's own CTAP2 vendor commands ([docs/PROTOCOL-trustkey.md](docs/PROTOCOL-trustkey.md)), with the key's FIDO2 PIN; on Windows that interface needs an administrator. Built from captures of TrustKey Manager supplied with [#314](https://github.com/framefilter/keyroost/issues/314); tests on the reporter's key settled how keyroost signs its requests: listing, codes, adding, importing, deleting and setting HOTP-on-touch were accepted there, with the CLI, and the app showed the accounts and codes (`--debug` shows the key's answer to each request). Accounts are SHA-1, 6 to 8 digits, 30 seconds, as TrustKey Manager offers; the key computes a code for the time keyroost sends, with no touch. keyroost recognizes the key by its USB IDs and its FIDO AAGUID together, uses its USB serial as its identity and shows the serial the key reports as a detail. The FIDO2 side follows the generic row below. |
| **CanoKey** (Canary) | FIDO2, OATH (incl. import), OpenPGP, PIV | Verified by [@Snrat](https://github.com/Snrat) on a CanoKey Canary, firmware 3.1.2, over USB on Windows ([#296](https://github.com/framefilter/keyroost/pull/296)): the key shows as one entry with its serial in decimal, as CanoKey's own tools show it (`openpgp info` and `piv info` add the hex GnuPG shows); OATH codes, import (replacing codes included) and `oath reset` with the CanoKey Admin PIN; PIV key generation and the self-test for RSA-2048/3072/4096, P-256/384/521, Ed25519 and X25519, the AES-192 management key and PIV reset; OpenPGP RSA key import and decryption; FIDO2 through the key's own smart-card reader, also from a non-administrator session on Windows, and FIDO2 reset over its FIDO interface; and `factory-reset`. keyroost reads the firmware version, model and serial from CanoKey's Admin applet. A CanoKey adds one to an HOTP counter before it computes a code, so an account that starts at counter 0 starts at 1 there; keyroost says so when it saves one. Its factory reset is CanoKey's own device-wide reset (see [resetting a whole key](docs/reset.html#canokey)). |
| **Identiv / Hirsch uTrust FIDO2** | FIDO2, PIV | keyroost reads the key's serial and printed firmware. PIV verified by [@Snrat](https://github.com/Snrat) on a uTrust FIDO2 NFC with firmware 3.33: the slot self-test in 9A, 9C, 9D and 9E, and a certificate and a request signed in 9D. On a uTrust FIDO2 NFC with firmware 3.30, the PIV application signs a SHA-1 hash it computes itself instead of the data it is sent, so the slot self-test fails and keyroost doesn't store a certificate or return a request signed there; Identiv's uTrust Key Manager doesn't offer PIV on that key either. Measured by [@bcorob](https://github.com/bcorob) on two of their keys with [@Snrat](https://github.com/Snrat)'s scripts, and analyzed by Snrat ([#194](https://github.com/framefilter/keyroost/issues/194)). |
| **Any standards-compliant FIDO2 key** (e.g. Thales, Feitian, Titan) | FIDO2 / CTAP2; OATH / OpenPGP / PIV only if the key carries those applets | keyroost implements the published specs. Vendor-specific behavior is limited to the rows above and a few identity reads (an Identiv/Hirsch uTrust FIDO2 key's serial and firmware, a Feitian key's COS version), so the `fido` commands — getInfo, passkey management, PIN, reset — work on any CTAP2 authenticator, including ones not listed here. Optional features (fingerprint, largeBlob, authenticatorConfig) surface only when the key advertises them in getInfo. The smart-card applets apply only to keys that expose an OATH / OpenPGP / PIV applet over PC/SC. Older U2F-only (CTAP1) keys show as U2F in `list` and the app and don't support the CTAP2 management commands. |

Each listed row notes what's actually been verified on that device; the final,
generic row describes the standards-based behavior expected on untested but
compliant keys.

## Roadmap

Planned hardware support, not yet shipped:

- **OnlyKey** — it speaks FIDO2/CTAP2 over USB-HID, so the `fido` commands will
  apply, but it exposes no smart-card interface (no OATH / OpenPGP / PIV) and its
  firmware reports a fixed, non-unique serial that needs placeholder handling
  before it's first-class
  ([#37](https://github.com/framefilter/keyroost/issues/37)).

Want a different key supported? Open an issue requesting it — hardware-support
requests are tracked here and added to this roadmap.

## Community

Chat with other keyroost users and contributors on
[Zulip](https://keyroost.zulipchat.com): #help for questions, #hardware-testing
for test rounds on real keys, #contributors for coordinating work. Channels are
public and readable without an account, so never post PINs, secrets, or key
serials. Help there comes from the community and is not official support.
Bugs and feature requests go in [GitHub issues](https://github.com/framefilter/keyroost/issues),
and design discussion in [Discussions](https://github.com/framefilter/keyroost/discussions).
Report security problems privately with "Report a vulnerability" on the
repository's Security tab (see [SECURITY.md](SECURITY.md)), never in chat.

## Independence, trademarks & acknowledgements

keyroost is an independent implementation, **not affiliated with or endorsed by
any vendor named here.** It works with their products by implementing publicly
documented protocols; vendor and product names are used descriptively.

- *Token2* / *Molto2* — trademarks of **Token2 Sàrl**. The Molto2 protocol was
  determined by observing the device and its public reference tool; SM4 and SHA-1
  follow their published standards (GB/T 32907-2016, RFC 3174) and are checked
  against independent test vectors.
- *YubiKey* — trademark of **Yubico AB**.
- *Solo* / *Solo 2* — trademarks of **SoloKeys**; *Nitrokey* — trademark of
  **Nitrokey GmbH**.
- *CanoKey* — the name of the open-source **CanoKey** security-key project.

A genuine thank-you to these teams for their work on everyone's security: Yubico
for helping create and champion U2F and FIDO2/WebAuthn and for publishing open
specs and tooling; SoloKeys and Nitrokey for open, auditable security-key
firmware and hardware (Nitrokey maintains the Trussed-based Solo 2 line); and
Token2 for affordable programmable hardware TOTP. keyroost also rests on open
standards from the FIDO Alliance, the OATH/IETF TOTP–HOTP RFCs, and the OpenPGP
card specification.

Thanks to [Zulip](https://zulip.com/), an organized team chat app designed for
efficient communication, for sponsoring keyroost's community chat with a free
Zulip Cloud Standard plan.

### Contributors

Beyond the maintainers, keyroost is grateful for community contributions:

- **[@token2](https://github.com/token2)** — contributed on-device TOTP/HOTP
  management for Token2 FIDO keys (PIN+ / FIDO2+), and published the protocol
  reference it was built from
  ([#24](https://github.com/framefilter/keyroost/pull/24)), then OTP over a
  smart-card reader, the key's full serial, the interface toggle and touch
  HOTP codes in the app
  ([#27](https://github.com/framefilter/keyroost/pull/27)), and the PIN+
  Series capabilities in this README
  ([#28](https://github.com/framefilter/keyroost/pull/28)). Followed up with
  fingerprint/bio enrollment, FIDO Metadata Service (MDS) display, and a
  rounding-out of the on-device OTP support — all validated on real PIN+
  hardware ([#29](https://github.com/framefilter/keyroost/issues/29),
  [#30](https://github.com/framefilter/keyroost/pull/30)). Also added CTAP 2.1
  authenticator-config (security policy) and largeBlob storage management,
  with a FIDO2 tab redesign
  ([#38](https://github.com/framefilter/keyroost/pull/38)); T=0 contact-reader
  fixes, the single-profile programmable-token support (`keyroost-token2prog`)
  and QR-from-screen import ([#50](https://github.com/framefilter/keyroost/pull/50));
  and the OTP secret-reveal toggle plus a Windows key-naming / anti-spoofing
  fix ([#52](https://github.com/framefilter/keyroost/pull/52),
  [#56](https://github.com/framefilter/keyroost/pull/56)); and OTP-PIN
  protection for R3.4+ keys, in the CLI and the GUI
  ([#107](https://github.com/framefilter/keyroost/issues/107),
  [#108](https://github.com/framefilter/keyroost/pull/108)); and fingerprint
  unlock of protected OTP codes on Token2 Bio3 R3.4 keys
  ([#130](https://github.com/framefilter/keyroost/pull/130)). Signs the
  Windows and macOS release builds out-of-band, and contributed the
  PowerShell helper used to sign the Windows build
  ([#301](https://github.com/framefilter/keyroost/pull/301)).
- **[@Algoritter](https://github.com/Algoritter)** — the project's first
  external code contribution: found, fixed and hardware-verified two
  armed-reset replug bugs (a recycled `/dev/hidrawN` path reading as "never
  left", and card-serial keys failing to re-match after reinsertion)
  ([#96](https://github.com/framefilter/keyroost/pull/96)).
- **[@errant253](https://github.com/errant253)** — README improvements: the
  distro-neutrality disclaimer, install-command corrections and an intro
  rewrite ([#35](https://github.com/framefilter/keyroost/pull/35),
  [#45](https://github.com/framefilter/keyroost/issues/45)).
- **[@MakeShiftArtist](https://github.com/MakeShiftArtist)** — the Nix flake:
  `keyroost` and `keyroostctl` packages plus a development shell, tested on
  x86_64 Linux ([#109](https://github.com/framefilter/keyroost/pull/109)).
- **[@plaflamme](https://github.com/plaflamme)** — Dependabot coverage for the
  flake's inputs, keeping `flake.lock` current
  ([#132](https://github.com/framefilter/keyroost/pull/132)); Nix
  cross-builds of `keyroost` and `keyroostctl` in CI
  ([#144](https://github.com/framefilter/keyroost/pull/144)); the Nix
  build's test flags ([#272](https://github.com/framefilter/keyroost/pull/272));
  and the PIV serial of a YubiKey 4 or NEO, read from its OTP applet
  ([#306](https://github.com/framefilter/keyroost/pull/306)), plus ATR
  fingerprinting for YubiKey 4 and NEO
  ([#309](https://github.com/framefilter/keyroost/pull/309)),
  `PivSession::read_data_object` for reading PIV data objects by tag
  ([#319](https://github.com/framefilter/keyroost/pull/319)),
  `OpenPgpStatus::pw1_valid_multiple` for reading the OpenPGP signing PIN
  validity flag ([#324](https://github.com/framefilter/keyroost/pull/324)), and
  holding a PC/SC transaction for the life of `OpenPgpSession`
  ([#331](https://github.com/framefilter/keyroost/pull/331)).
- **[@episource](https://github.com/episource)** — the project's most prolific
  external contributor: Nitrokey 3 PIV support and `piv chuid generate`
  ([#102](https://github.com/framefilter/keyroost/pull/102)), short-APDU
  chaining ([#101](https://github.com/framefilter/keyroost/pull/101)), Identiv
  uTrust mutual-auth tolerance
  ([#104](https://github.com/framefilter/keyroost/pull/104)), any-length GET
  VERSION / Swissbit compat ([#110](https://github.com/framefilter/keyroost/pull/110)),
  the PIV activity log and APDU trace
  ([#114](https://github.com/framefilter/keyroost/pull/114)), `--generate-key`
  on `piv cert generate` / `piv cert request`
  ([#116](https://github.com/framefilter/keyroost/pull/116)), status-word
  meanings in errors ([#118](https://github.com/framefilter/keyroost/pull/118)),
  the PIV-refresh APDU deduplication
  ([#119](https://github.com/framefilter/keyroost/pull/119)), the
  management-key algorithm found by probing on cards without GET METADATA
  ([#124](https://github.com/framefilter/keyroost/pull/124)), the PIV slot
  self-test for private-key operations
  ([#127](https://github.com/framefilter/keyroost/pull/127)), and PIV applet
  fingerprinting with per-device feature gates, HID Crescendo management and
  ECC P-521 ([#128](https://github.com/framefilter/keyroost/pull/128)),
  Swissbit iShield serial, device name and firmware reads
  ([#163](https://github.com/framefilter/keyroost/pull/163)), and X.509 key
  usage for certificates and CSRs
  ([#164](https://github.com/framefilter/keyroost/pull/164)) — most of it
  hardware-verified on their own cards.
- **[@Snrat](https://github.com/Snrat)** — forced PIN changes: the app opens
  the change-PIN form instead of failing with a PIN-policy error, and the CLI
  says a change is required, hardware-verified on an AFD PocketKey+
  ([#220](https://github.com/framefilter/keyroost/pull/220)); every change-PIN
  draft wiped by the idle lock
  ([#222](https://github.com/framefilter/keyroost/pull/222)); Always UV
  offered only on keys that support it
  ([#224](https://github.com/framefilter/keyroost/pull/224)); FIDO metadata
  for every hardware key in the FIDO Alliance's list
  ([#246](https://github.com/framefilter/keyroost/pull/246)); and logos
  stored as palette PNGs in the FIDO metadata card
  ([#257](https://github.com/framefilter/keyroost/pull/257)); and the
  Feitian OTP applet, the `feitian` group and the app's Feitian OTP tab,
  hardware-verified on an ePass FIDO NFC Plus
  ([#268](https://github.com/framefilter/keyroost/pull/268)); and the
  Feitian OTP reset, the FIDO HID fallback, and a Feitian key's own serial
  and COS version ([#273](https://github.com/framefilter/keyroost/pull/273));
  PIV on Feitian keys: reset, their own commands, and rows by the product a
  key reports ([#274](https://github.com/framefilter/keyroost/pull/274)); the
  app's FIDO2 reset taking a same-port replug on Windows as the re-insert
  ([#275](https://github.com/framefilter/keyroost/pull/275)); the hidapi fix
  for a Windows enumeration panic
  ([#281](https://github.com/framefilter/keyroost/pull/281)); Feitian PIV rows
  by PIV application version, and a generated key read from its attestation
  ([#286](https://github.com/framefilter/keyroost/pull/286)); the serial
  number and printed firmware of Identiv/Hirsch uTrust FIDO2 keys
  ([#290](https://github.com/framefilter/keyroost/pull/290)); and CanoKey
  support for firmware 3.1 (the key as one entry with its serial, OATH
  through its Admin applet, PIV and OpenPGP, and its device-wide factory
  reset), hardware-verified on a CanoKey Canary
  ([#296](https://github.com/framefilter/keyroost/pull/296)); the PIV
  management-key algorithm check, `longTouchForReset` in `fido info` and the
  app, and the FIDO metadata refresh
  ([#297](https://github.com/framefilter/keyroost/pull/297)); a doc-link fix
  for the Windows docs build
  ([#298](https://github.com/framefilter/keyroost/pull/298)); and the vault's
  listing on keys that report CTAP 2.3
  ([#299](https://github.com/framefilter/keyroost/pull/299)); and the check
  of a PIV certificate or request the card signed, before it is stored or
  returned ([#330](https://github.com/framefilter/keyroost/pull/330)).
- **[@dlacko](https://github.com/dlacko)** — `openpgp info` cardholder name
  and public-key URL: the CLI prints the `005B` name and `5F50` URL
  (`cardholder_name` and `url` in `--json`), and the app's Card details
  entries pre-fill from the card
  ([#260](https://github.com/framefilter/keyroost/pull/260)); and
  `fido credential compare`, comparing the resident credentials on two keys
  ([#287](https://github.com/framefilter/keyroost/pull/287)).
- **[@zyl71](https://github.com/zyl71)** — removed two `cargo audit`
  advisory exceptions that no longer matched the lockfile
  ([#270](https://github.com/framefilter/keyroost/pull/270)).

(This credits their contributions to the codebase; it does not change keyroost's
independent status described above.)

## Standards & protocols

keyroost is built entirely from published specifications — no vendor SDKs. Every
byte layer below is implemented in-tree against the documents named here. The
**vendor-specific** protocols are called out distinctly; everything else is
an open industry standard.

**FIDO2 / CTAP**
- FIDO **CTAP 2.x** (Client to Authenticator Protocol) over CTAP-HID — device
  info, resident-credential management, client-PIN (protocols v1 and v2), and
  bio (fingerprint) enrollment.
  [Spec](https://fidoalliance.org/specs/fido-v2.1-ps-20210615/fido-client-to-authenticator-protocol-v2.1-ps-20210615.html)
- ECDH on **NIST P-256** (FIPS 186-4) for the client-PIN/UV key agreement.

**OATH (one-time passwords)**
- **HOTP** — counter-based OTP, [RFC 4226](https://www.rfc-editor.org/rfc/rfc4226).
- **TOTP** — time-based OTP, [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238).
- The
  [Yubico OATH applet protocol](https://developers.yubico.com/OATH/YKOATH_Protocol.html)
  (also implemented by Trussed devices), carried over ISO 7816-4 APDUs.

**OpenPGP card**
- [OpenPGP Card v3.4](https://gnupg.org/ftp/specs/OpenPGP-smart-card-application-3.4.pdf)
  applet, with v4 key fingerprints per
  [RFC 4880](https://www.rfc-editor.org/rfc/rfc4880) §12.2.
- Host-side key sets (`keyroost-pgpkey`): OpenPGP packets, ASCII armor and
  passphrase-protected secret keys per RFC 4880, ECC keys per
  [RFC 6637](https://www.rfc-editor.org/rfc/rfc6637), Curve25519 per
  [RFC 7748](https://www.rfc-editor.org/rfc/rfc7748) /
  [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032).

**PIV**
- **NIST SP 800-73-4** / FIPS 201 Personal Identity Verification card interface,
  including X.509 certificate slots and their gzip-compressed form
  ([RFC 1952](https://www.rfc-editor.org/rfc/rfc1952)).
  [Spec](https://csrc.nist.gov/pubs/sp/800/73/4/final)

**Token2 Molto2 / Molto2v2 (vendor-specific)**
- The Molto2 / Molto2v2 wire protocol, determined by observing the device and
  its public reference tool and documented independently in
  [`docs/PROTOCOL.md`](docs/PROTOCOL.md). It layers on:
  - **SM4** block cipher — GB/T 32907-2016 — for seed/title encryption and the
    per-command MAC.
  - **SHA-1** — [RFC 3174](https://www.rfc-editor.org/rfc/rfc3174) — to derive
    the SM4 key from the customer key.

**Token2 single-profile programmable token (vendor-specific)**
- The wire protocol of Token2's single-profile programmable TOTP tokens (OTPC /
  miniOTP / C30x), a close relative of the Molto2 protocol — same NFC Type-4 /
  ISO 7816 transport, SM4 cipher, and ISO/IEC 9797-1 MAC — but authenticated
  with a fixed device key (no customer key) and addressing a single slot.
  Documented independently in
  [`docs/PROTOCOL-token2prog.md`](docs/PROTOCOL-token2prog.md).

**Token2 on-device OTP (vendor-specific)**
- The Token2 OTP-on-FIDO management protocol used by the PIN+ Series keys,
  published as the
  [Token2 OTP SDK Protocol](https://github.com/token2/token2-otp-cli/blob/main/docs/Token2-OTP-SDK-Protocol.md)
  (issue [#41](https://github.com/framefilter/keyroost/issues/41)). Seed-bearing
  commands use ECDH (NIST P-256) + AES payload encryption.

**Feitian OTP applet (vendor-specific)**
- The OTP applet Feitian FIDO keys carry, reached over PC/SC or the key's FIDO
  HID interface, documented in
  [`docs/PROTOCOL-feitianotp.md`](docs/PROTOCOL-feitianotp.md).

**TrustKey B210H OTP (vendor-specific)**
- The B210H's OTP storage, managed with two CTAP2 vendor commands (`0xBE`,
  `0xBF`) over the key's FIDO HID interface, documented from captures of
  TrustKey Manager in [`docs/PROTOCOL-trustkey.md`](docs/PROTOCOL-trustkey.md).

**CanoKey Admin applet (vendor-specific)**
- CanoKey's own Admin applet (firmware version, hardware variant, serial,
  applet and device resets), its PIV algorithm-ID table and its private FIDO
  selector, following CanoKey's firmware source (canokey-core 3.1.2) and its
  Admin documentation.

**Password vault (FidoParole format)**
- The vault and backup formats of Token2's
  [FidoParole](https://github.com/token2/fidoparole): the vault sits in a
  FIDO2 key's large-blob store, sealed with AES-256-GCM under a key derived
  (HKDF-SHA256) from the key's `hmac-secret` output; a backup file is sealed
  with AES-256-GCM under a key stretched from its passphrase with Argon2id.

**Cryptographic primitives & encodings**
- **AES** (FIPS 197) and **HMAC** ([RFC 2104](https://www.rfc-editor.org/rfc/rfc2104))
  — client-PIN, OTP payload encryption, PIV management-key auth (also 3DES),
  and OpenPGP backup encryption; **AES-GCM** for large-blob entries and the
  password vault, and **Argon2id**
  ([RFC 9106](https://www.rfc-editor.org/rfc/rfc9106)) for vault backup
  passphrases.
- **RSA** with **PKCS#1** ([RFC 8017](https://www.rfc-editor.org/rfc/rfc8017)) and
  **PKCS#8** ([RFC 5208](https://www.rfc-editor.org/rfc/rfc5208)) key
  serialization, PEM/DER (X.509 / ASN.1 DER) — host-side OpenPGP key import and
  key generation, and
  host-side verification in the PIV slot self-test and of a certificate or
  request a card signed (`keyroost-pivtest`).
- **CBOR** ([RFC 8949](https://www.rfc-editor.org/rfc/rfc8949), canonical
  encoding) — the CTAP2 message format.
- **base32** ([RFC 4648](https://www.rfc-editor.org/rfc/rfc4648)) and the
  **`otpauth://` URI** scheme — OTP secret encoding and 2FA import.
- **ISO 7816-4** APDUs (with BER-TLV / simple-TLV data objects) — the common
  framing for the OATH, OpenPGP, PIV, and Molto2 smart-card applets.

## Design principles

- **Few dependencies, by design.** The protocol and codec layers are hand-written:
  the Molto2 wire protocol (SM4, SHA-1, the MAC), base32, hex, CBOR, CTAP-HID
  framing, and the OATH / OpenPGP / PIV byte layers are all in-tree, pulling in
  nothing beyond `zeroize` for wiping secret buffers.
  External crates are added only when *not* doing so would be irresponsible or
  impractical — audited cryptography we won't hand-roll under `forbid(unsafe_code)`
  (RustCrypto: `sha2` / `hmac` / `aes` / `p256` / `rsa` / …) and platform glue
  (`pcsc`, `hidapi` on macOS/Windows, `clap`, `eframe`/`egui`). The per-crate list
  is in the table below, and the standing goal is to shrink it over time, not grow
  it.
- **Pure-Rust crypto** — no OpenSSL or other C crypto; the in-tree primitives are
  checked against standard test vectors, and standard algorithms come from the
  audited RustCrypto crates.
- **Secrets stay yours.** PINs, passwords, keys, seeds and `otpauth://` URIs
  come from an environment variable, stdin or a hidden prompt, never argv. The
  tool prints a secret only when you ask (`fido vault entry show --reveal`)
  and writes one to disk only in a file you name (a passphrase-protected
  vault backup, `openpgp decrypt --out`).
- **A single self-contained binary per OS** — it dynamically links only the system
  C library and the PC/SC client; no scripts, no Python, no Qt.
- **Toward native installs everywhere.** The longer-term goal is first-class
  distribution through each platform's mainstream channels. Available today:
  Homebrew, AUR, Flatpak, AppImage, and winget, plus the pre-built release
  binaries and cargo. All while continuing to shrink external dependencies
  toward a self-contained binary.

## Install

keyroost ships through every mainstream channel below. The release archives, the
Flatpak, Homebrew, winget and the AUR package all carry both `keyroost` (the GUI)
and `keyroostctl` (the CLI); the AppImage is GUI-only. Pick whichever
fits your platform; the smart-card features need a host PC/SC daemon (see
[Smart-card prerequisite](#smart-card-prerequisite)).

> Pre-1.0, availability tracks the [latest release](https://github.com/framefilter/keyroost/releases/latest):
> when a version is published, these channels are updated to point at it. Replace
> `vX.Y.Z` below with that release tag.

### Pre-built binaries (GitHub Releases)

No toolchain needed. Download from the
[latest release](https://github.com/framefilter/keyroost/releases/latest):

| Platform | Asset |
|---|---|
| Linux x86_64 | `keyroost-vX.Y.Z-linux-x86_64.tar.gz` |
| macOS 11 (Big Sur) or newer, Apple Silicon + Intel | `keyroost-vX.Y.Z-macos-universal2.tar.gz` |
| Windows x86_64 | `keyroost-vX.Y.Z-windows-x86_64.zip` |
| Windows x86_64, **code-signed** | `keyroost-vX.Y.Z-windows-x86_64-signed.zip` |
| macOS installer, **code-signed** | `keyroost-vX.Y.Z-macos-universal2-signed.pkg` |

The signed builds carry the same binaries as the CI archives, signed
out-of-band by Token2 (Authenticode on Windows; an Apple Developer ID
installer on macOS, signed but not notarization-stapled). They may trail a
release by a few days — winget always waits for the signed zip. The CI
archives are covered by `SHA256SUMS` and build-provenance attestation instead.

Each archive carries both `keyroost` and `keyroostctl`; unpack it and move the
two executables onto your `PATH`. For example, on Linux x86_64:

```bash
curl -L https://github.com/framefilter/keyroost/releases/download/vX.Y.Z/keyroost-vX.Y.Z-linux-x86_64.tar.gz \
  | tar xz   # then move keyroostctl / keyroost onto your PATH
```

The prebuilt binaries need `libpcsclite` at runtime — on a FIDO-only machine install it
(`apt install libpcsclite1` / `dnf install pcsc-lite`) or use a package that declares the dependency.

### cargo (from source)

Needs the Rust toolchain — **1.95+ for the GUI** (`keyroost`), 1.89+ for the CLI
(`keyroostctl`) and libraries — and, on Linux, the PC/SC dev package plus the
GUI's X11/Wayland/GL libraries (see
[Smart-card prerequisite](#smart-card-prerequisite)):

```bash
cargo install keyroostctl keyroost
```

The release binaries and the AppImage are built with the optional `qr` feature
(scan a TOTP QR from the live screen). `cargo install` does not enable it — add
`cargo install keyroost --features qr` if you want it.

Or let `cargo-binstall` fetch the same pre-built release archive instead of
compiling — useful on atomic distros (e.g. Bazzite) where `cargo install`'s
build step is awkward:

```bash
cargo install cargo-binstall   # if you don't have it yet; ensure its dir is on PATH
cargo binstall keyroostctl keyroost
```

### Homebrew (macOS + Linux)

```bash
brew tap framefilter/keyroost
brew install keyroost
```

### AUR (Arch Linux)

The `keyroost-bin` package installs the prebuilt binaries, the FIDO udev
rules, and the app's desktop launcher and icon. Use any AUR helper (or
`makepkg`):

```bash
yay -S keyroost-bin
```

### Nix (flake)

The repository is a flake exposing `keyroost` (the default package),
`keyroostctl` and a development shell. Builds from source. Contributed and
tested on x86_64 Linux; other systems are declared but unverified
([#109](https://github.com/framefilter/keyroost/pull/109)).

```bash
nix run github:framefilter/keyroost            # GUI
nix run github:framefilter/keyroost#keyroostctl -- --help
nix profile install github:framefilter/keyroost
```

### winget (Windows)

Live in the Microsoft catalog ([microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs)):

```powershell
winget install Framefilter.Keyroost
```

### Flatpak (Linux — auto-updating, recommended for the GUI)

Add Flathub (for the shared runtime) and the maintainer's GPG-signed remote in
the **same scope**, then install the app (app-id
`io.github.framefilter.keyroost`). Using `--user` needs no root and avoids the
most common failure — a scope mismatch between Flathub and the keyroost remote,
which makes the install fail to find its runtime even when it's installed:

```bash
flatpak remote-add --if-not-exists --user flathub \
  https://dl.flathub.org/repo/flathub.flatpakrepo
flatpak remote-add --if-not-exists --user keyroost \
  https://framefilter.github.io/keyroost-flatpak/keyroost.flatpakrepo
flatpak install --user keyroost io.github.framefilter.keyroost
# updates ride along with `flatpak update`
```

The Flatpak carries the CLI as well; run it with
`flatpak run --command=keyroostctl io.github.framefilter.keyroost`.

Prefer a system-wide install? Use `--system` on all three commands instead —
the key is keeping Flathub and the keyroost remote in the *same* scope.

Or grab the offline single-file bundle (`keyroost.flatpak`) attached to each
release:

```bash
flatpak install ./keyroost.flatpak
```

The Flatpak bundles the pcsc-lite *client* and talks to the **host** `pcscd`, so
you still need that daemon running on the host (see
[Smart-card prerequisite](#smart-card-prerequisite)).

### AppImage (Linux — no install, GUI only)

Download `keyroost-x86_64.AppImage` from the
[latest release](https://github.com/framefilter/keyroost/releases/latest) — the
asset name is version-less, so this URL always fetches the current build. It
needs glibc 2.35 or newer (see the note under
[Smart-card prerequisite](#smart-card-prerequisite)):

```bash
curl -LO https://github.com/framefilter/keyroost/releases/latest/download/keyroost-x86_64.AppImage
chmod +x keyroost-x86_64.AppImage
./keyroost-x86_64.AppImage
# On FUSE3-only distros, install libfuse2, or run without FUSE:
./keyroost-x86_64.AppImage --appimage-extract-and-run
```

The AppImage is GPG-signed (key fingerprint `F9E0 4EED 9DC5 DC94 AB2E 6100 6C81 DC35 3794 478B`); see
[SECURITY.md → Verifying the AppImage](SECURITY.md#verifying-the-appimage).

> **Uses the host's pcsc-lite.** The AppImage always prefers the host's
> pcsc-lite client library, so the smart-card client matches the host's `pcscd`
> daemon; smart cards need `pcscd` installed (see
> [Smart-card prerequisite](#smart-card-prerequisite)). On a host without
> pcsc-lite it still starts, using a bundled copy of the library: FIDO works and
> the smart-card features report unavailable until `pcscd` is installed.

### Smart-card prerequisite

The smart-card features (OATH / OpenPGP / PIV, and Token2 Molto2 programming)
talk to the card over PC/SC and need the **`pcscd` daemon running on the host**.
macOS and Windows have PC/SC built in. On Linux, install the PC/SC library +
daemon (the package name differs per distro). Building from source with `cargo`
additionally needs the PC/SC *dev* package, and the GUI needs the X11/Wayland/GL
libraries that `eframe`/`egui` link against.

Once installed, `keyroostctl doctor` checks all of this for you — PC/SC service,
readers, FIDO HID access, and udev rules — read-only, touching no key.
`keyroostctl doctor --report` adds a read-only compatibility report on each
connected key (what it is and what keyroost supports on it; no PIN or touch),
to paste into a device-support issue.

keyroost is otherwise distro-neutral — it talks to the kernel's `hidraw`/`sysfs`
and to PC/SC, both of which every mainstream distribution provides; only the
package names differ. Common distro one-liners:

```bash
# Debian / Ubuntu
sudo apt install libpcsclite-dev pcscd \
  libxkbcommon-dev libwayland-dev libxcb1-dev libgl1-mesa-dev

# Fedora / RHEL
sudo dnf install pcsc-lite-devel pcsc-lite pkgconf-pkg-config gcc \
  libxkbcommon-devel libxkbcommon-x11-devel wayland-devel libxcb-devel \
  mesa-libGL-devel

# Arch
sudo pacman -S pcsclite ccid pkgconf gcc \
  libxkbcommon libxcb wayland mesa

sudo systemctl enable --now pcscd
```

(For the **CLI only** you can drop the `libxkbcommon`/`wayland`/`xcb`/`mesa`
packages — those are just for the GUI.) macOS and Windows have PC/SC built in,
and the FIDO HID backend uses `hidapi` (IOKit / hid.dll) automatically — no extra
packages. Linux gets the most hands-on testing; macOS and Windows trail it but
are now tested on real keys regularly too.

(Building the **GUI on Windows** compiles a small build script that embeds the
app icon and version info into `keyroost.exe`; it needs a resource compiler —
`rc.exe`, part of the Windows SDK that ships with the standard MSVC toolchain
setup. The CLI has no build script.)

> **Windows and FIDO:** Windows reserves raw FIDO HID access for elevated
> processes (the OS routes normal apps through its own WebAuthn API instead).
> Expect the `fido` commands and the GUI's FIDO2 tab to require an
> elevated ("Run as administrator") session on Windows; the Molto2, OATH,
> OpenPGP, and PIV features go over PC/SC and work unelevated. Elevate for
> the FIDO command you need, then drop back — don't run the whole tool
> elevated as a habit. Even without admin the GUI now *detects* an attached
> FIDO key (via readable HID metadata, without opening the protected
> interface) and shows an "Administrator rights needed" card with a button to
> relaunch elevated or open Windows' own security-key settings.
> `keyroostctl list`, `doctor` and the `fido` commands (including `--reader`)
> say the same.

> **Prebuilt binaries:** the Linux release tarball and the AppImage are built on
> Ubuntu 22.04 and need glibc 2.35 or newer (Ubuntu 22.04, Debian 12, Fedora 36
> and later); on an older system (e.g. RHEL 9) they fail with a `GLIBC_…` error.
> There, build from source with the commands above — `cargo install` handles
> the rest.

> **Wayland and clipboard auto-clear:** after copying an OTP code, or a
> username or password from the Vault tab, the GUI clears the clipboard ~45 s
> later (a vault copy also when the vault locks), but only if the clipboard
> still holds what it copied. The check reads the clipboard via X11/XWayland; on a pure-Wayland
> session without XWayland clipboard sync it can't see the contents and fails
> open (nothing is cleared) rather than clobbering whatever you copied since.
> GNOME and KDE sync the two clipboards, so the clear works there; on other
> compositors treat the auto-clear as best-effort. Copied codes are also marked
> to stay out of clipboard history on macOS, Windows and X11; a native Wayland
> window copies them unmarked.

> **Forcing X11 (`KEYROOST_X11=1`):** the GUI runs natively on Wayland by
> default. The egui/eframe 0.35 bump fixed a Wayland/KDE input bug where text
> entry under native Wayland — notably on KDE Plasma — could misbehave, but if
> you still hit broken text input set `KEYROOST_X11=1` to force the GUI onto
> XWayland as a fallback. It's opt-in; leave it unset for the native-Wayland
> path.

### FIDO HID access (Linux udev rules)

The OATH, OpenPGP, and PIV applets are reached over PC/SC and need no special
permissions. Talking to a key's **FIDO interface** (the `fido` commands, and the
GUI's FIDO2 tab), though, opens a `/dev/hidraw*` node, which is
root-only by default. Install the bundled udev rules to grant the logged-in user
access:

```bash
sudo cp udev/70-keyroost-fido.rules /etc/udev/rules.d/
sudo udevadm control --reload-rules
sudo udevadm trigger
```

The rules use `uaccess` (and a `plugdev` fallback), are keyed by vendor/USB so
they apply before the hidraw node is created, and cover the common FIDO vendors
(Yubico, SoloKeys, Nitrokey, Feitian, Token2, and others). Re-plug the key after
installing them.

### Shell completions

The Homebrew and AUR packages install `keyroostctl`'s bash and fish
completions, plus man pages; for zsh, add the line below to `~/.zshrc`.
Otherwise, set completions up once for your shell:

```bash
# bash: this session only, or for every session
source <(keyroostctl completions bash)
mkdir -p ~/.local/share/bash-completion/completions
keyroostctl completions bash > ~/.local/share/bash-completion/completions/keyroostctl

# zsh: add this line to ~/.zshrc (after compinit)
source <(keyroostctl completions zsh)

# fish
mkdir -p ~/.config/fish/completions
keyroostctl completions fish > ~/.config/fish/completions/keyroostctl.fish

# PowerShell: add this line to your $PROFILE
keyroostctl completions powershell | Out-String | Invoke-Expression
```

The script asks `keyroostctl` for suggestions as you type, so
`--device <Tab>` offers the names recorded in this computer's `keys.json`
(it never reads the keys). If you installed a completion file
from v0.12.0 or earlier, generate it again to get this.

**Piping output in PowerShell.** PowerShell reads a program's piped or
redirected output (`| Select-String`, `> file.txt`, `| clip`) in the
console's old code page instead of UTF-8. keyroostctl writes its own arrows
and dashes in plain ASCII there, but letters like é in a key's name still
come out wrong (`├⌐` instead of `é`), and so does `--json` piped into `ConvertFrom-Json`. Output
shown in the window is never affected. To fix it, run this once per
session, or add it to your `$PROFILE`:

```powershell
[Console]::OutputEncoding = [Text.UTF8Encoding]::new()
```

## Quick start

```bash
# discover connected devices: PC/SC readers + FIDO authenticators (USB-HID and NFC)
keyroostctl list

# diagnose the local environment (PC/SC service, readers, FIDO HID access,
# udev rules, registry permissions) — read-only, touches no key
keyroostctl doctor
keyroostctl doctor --report   # add a read-only compatibility report on each key, for a device-support issue

# --- FIDO2 (YubiKey / Solo 2 / Nitrokey 3), over USB-HID or an NFC reader ---
keyroostctl fido info
keyroostctl fido pin status
keyroostctl fido credential list             # asks for the PIN (nothing is shown as you type)
keyroostctl fido ssh list                     # list SSH certs stored in resident credentials
keyroostctl fido ssh export --rp ssh:demo --out demo-cert.pub
keyroostctl fido vault add Personal           # a new password vault on the key (two touches)
keyroostctl fido vault entry add GitHub --username alice --generate-password
keyroostctl fido vault entry show GitHub --reveal
keyroostctl fido vault export Personal -o personal.t2vault
keyroostctl fido vault import -i personal.t2vault --dry-run   # preview; writes nothing

# --- OATH over PC/SC ---
keyroostctl oath list
keyroostctl oath code 'GitHub:me@x.com' --device my-yubikey
keyroostctl oath import -i export.json --dry-run   # show what an export would add; writes nothing

# --- OpenPGP card ---
keyroostctl openpgp info --device my-yubikey
keyroostctl openpgp sign --in msg.txt --device my-yubikey          # asks for the PIN
keyroostctl openpgp authenticate --in chal.bin --device my-yubikey  # client/SSH auth (Auth key)

# --- PIV ---
keyroostctl piv info --device my-yubikey
keyroostctl piv key generate --slot 9a --algorithm eccp256   # asks for the management key
# import a key and certificate issued as a .p12/.pfx file (for example a personal
# certificate from a certificate authority); asks for the file password, the
# management key and the PIN, then tests the slot. A file with several keys
# lists them for --entry N.
keyroostctl piv key import --slot 9a --in my-certificate.p12 --device my-yubikey

# bulk-provision several slots: management key + PIN from env once, loop the rest.
# (the GUI asks per operation; the CLI is the path for many slots/keys)
export PIV_MGMT=...   # AES-192 / 3DES management key, hex; never put it in argv
export PIV_PIN=...
for slot in 9a 9c 9d 9e; do
  keyroostctl piv key generate --slot "$slot" --algorithm eccp256 \
      --mgmt-key env:PIV_MGMT --device my-yubikey
  keyroostctl piv cert generate --slot "$slot" --subject "CN=$USER" \
      --mgmt-key env:PIV_MGMT --pin env:PIV_PIN --device my-yubikey
done
# (in a terminal, a step that would replace a slot in use asks y/N first;
#  add --yes to overwrite without asking)
# on a card without GET METADATA (YubiKey firmware before 5.3, and some other PIV cards)
# the two steps can't share the key by slot name across invocations; fold
# them into one so the fresh public key never needs a temp file:
#   keyroostctl piv cert generate --slot 9a --subject "CN=$USER" --generate-key \
#       --algorithm eccp256 --mgmt-key env:PIV_MGMT --pin env:PIV_PIN
# (same --generate-key convenience on `piv cert request`)

# --- Token2 Molto2 (TOTP programming) ---
keyroostctl molto info
keyroostctl molto import --slot 0                # asks for the otpauth:// URI (hidden)
keyroostctl molto import --slot 0 --uri env:URI  # or from an environment variable
keyroostctl molto import --in ~/Downloads/aegis.json --slot 0 --dry-run   # validate first
keyroostctl molto import --in ~/Downloads/aegis.json --slot 0 --file-password env:PW  # encrypted export
keyroostctl molto seed set --slot 5              # asks for the seed (base32; --encoding hex for hex)

# --- Token2 single-profile programmable token (OTPC / miniOTP / C30x) ---
keyroostctl prog info                          # serial, model, and on-device clock
keyroostctl prog seed set                      # asks for the base32 seed (hidden)
keyroostctl prog config set --algorithm sha1 --period 30 --display-timeout 30

# --- Token2 on-device OTP (PIN+ Series FIDO keys) ---
keyroostctl otp list
keyroostctl otp add --app GitHub --account me@x.com   # asks for the seed (hidden)
keyroostctl otp code --app GitHub --account me@x.com
keyroostctl otp import -i export.json                  # add every code in an export (asks first)

# --- Feitian OTP (Feitian FIDO keys; the key acts once it is touched) ---
keyroostctl feitian list
keyroostctl feitian add --app GitHub --account me@x.com    # asks for the seed (hidden)
keyroostctl feitian code --app GitHub --account me@x.com
keyroostctl feitian import -i export.json                  # add every code in an export (asks first)

# --- TrustKey OTP (TrustKey B210H; asks for the FIDO2 PIN; Windows: administrator) ---
keyroostctl trustkey info                                   # firmware and serial (no PIN)
keyroostctl trustkey list
keyroostctl trustkey add --app GitHub --account me@x.com   # asks for the seed (hidden)
keyroostctl trustkey code --app GitHub --account me@x.com
keyroostctl trustkey import -i export.json                 # add every code in an export (asks first)
keyroostctl trustkey button set --account "HOTP Test"      # the HOTP account a short touch types

# --- Destructive operations (ask y/N, or type "reset", in a terminal) ---
keyroostctl factory-reset --device my-yubikey          # asks you to type "reset"
keyroostctl factory-reset --device my-yubikey --yes    # in a script

# name a key to target it when several are plugged in (opt-in)
keyroostctl name set my-yubikey                 # on this computer
keyroostctl name set my-yubikey --store key     # on the key (asks for the FIDO PIN)
keyroostctl name list

# machine-readable output for scripts (status and query commands)
keyroostctl --json list                     # {"keys": [...]}, each with its --device value
keyroostctl --json piv info --device my-yubikey

# man pages (completions: see "Shell completions" above)
keyroostctl manpage ./man && man -l ./man/keyroostctl-piv.1

# launch the GUI (per-device tabs: Overview, FIDO2, Authenticator, Vault,
# OpenPGP, PIV, On-device OTP, Feitian OTP, TrustKey OTP, plus the distinct Molto2 and
# single-profile programmable-token views)
keyroost
```

### Choosing a key

With one key connected, every command uses it. With several, a command run in
a terminal shows a numbered list to pick from; a script is refused with the
exact `--device` value for each key. `--device` takes a saved name, a serial,
or the number `keyroostctl list` shows (prefix `name:`, `serial:` or `list:`
to say which you mean); `keyroostctl --json list` gives scripts the same
values. A Molto2 answers to the serial printed on it (what `molto info`
prints) and to the USB serial in its reader name (in `keyroostctl list`).
`--reader` (a reader name, or a unique part of one) and `--path` are expert
overrides: they skip the capability check, and a value that matches no
detected key is used as typed. Neither can be combined with `--device`.

Five flags have a short form, with the same meaning on every command:
`-d` (`--device`), `-y` (`--yes`), `-o` (`--out`), `-i` (`--in`) and
`-s` (`--slot`).

Commands that erase or replace something on the key (resets, deletes,
overwriting a used slot or seed) name the key and ask y/N first
(`factory-reset` and `otp interface` ask you to type a phrase). A script has
no terminal to ask on, so it adds `--yes`; so does a command whose PIN or
seed is piped in on stdin. If you answered a question, keyroost checks it is
still the same key before acting.

### Naming a key

```bash
keyroostctl name set "Work YubiKey"                # keep the name on this computer
keyroostctl name set "Work YubiKey" --store key    # keep it on the key (asks for the FIDO PIN)
keyroostctl name list                              # every name, where it lives, what is connected
keyroostctl piv info -d "Work YubiKey"             # use it
keyroostctl name clear "Work YubiKey"              # remove it, wherever it is stored
```

With several keys connected, say which one to name with `-d` (a `list`
number or `serial:…`), or pick from the list a terminal shows. Running
`name set` on a named key renames it where its name already is; a name on
this computer moves to the key with `--store key`.

A name on this computer goes in `keys.json` with a salted fingerprint of the
key, never its serial. The salt is a random value in `keys.salt` beside it.
If `keys.salt` is lost, the names on this computer no longer match their keys:
clear them and set them again (putting the old `keys.salt` back doesn't help).
A `keys.json` from v0.12 or earlier, which held serials, is converted the
first time this version reads it.

#### Names on the key

- A name on the key is visible to anyone who has the key, and every computer
  running keyroost shows it, without a PIN.
- Saving, changing or removing it needs the key's FIDO PIN, and the key needs
  FIDO2 large-blob storage. A key without it can only be named on a
  computer.
- A name on the key is shown first; a name this computer saved for the key
  shows only when the key carries none.
- If two keys carry the same name, the one this computer saw first keeps it,
  and `-d "Work YubiKey"` always means that one. The other shows as
  `Work YubiKey (1234)`, with the last four characters of its serial; select
  it by its `list` number or `serial:…`.
- Keys that report the same serial on every unit (the OnlyKey, for example)
  can't be told apart by their fingerprint, so naming them works as it did
  before.
- On Windows without administrator rights, keyroost can't read a key's FIDO
  side, so it shows only names saved on this computer.
- `fido blob clear` and a FIDO reset erase the name with everything else
  (`fido blob clear --keep-name` keeps it).
- The name is kept in the key's shared large-blob store without belonging to
  a passkey, so a browser may clear it when the store is full and a website
  needs room; setting the name again restores it. A key that lost its name
  shows as unnamed until then: `name list` prints the command to do so, and
  the desktop app offers to.

The format of the name entry, with test vectors for other tools, is in
[`docs/PROTOCOL-device-label.md`](docs/PROTOCOL-device-label.md).

### Giving keyroost a PIN

keyroostctl never takes a PIN, password, key, seed or `otpauth://` URI on the
command line, where it would land in shell history and `ps`. By hand, leave
the flag out and a terminal asks for the secret without showing what you type.
In a script, the flag's value says where the secret comes from: `env:NAME`
reads an environment variable and `stdin` reads one line:

```bash
keyroostctl fido credential list                   # asks "PIN:" (nothing is shown as you type)
keyroostctl fido credential list --pin env:KR_PIN  # read from the KR_PIN environment variable
pass show fido-pin | keyroostctl fido credential list --pin stdin   # one line from stdin
```

Typing the secret itself as the value (`--pin 123456`) is refused, and the
value is never shown. `--mgmt-key default` uses the factory-default PIV
management key.

A new PIN, password or key typed at the prompt is asked twice and must match.
When one command reads two secrets from stdin, the current one is the first
line and the new one the second (each flag's `--help` says which line):

```bash
printf '%s\n%s\n' "$OLD_PIN" "$NEW_PIN" | keyroostctl piv pin change --pin stdin --new-pin stdin
```

`otp add` and `oath add` read the seed first, then the PIN or password; on
`molto`, `--customer-key stdin` is always the first line. Seeds are base32
unless `--encoding hex`; a new Molto2 customer key is hex unless `--encoding
ascii`, and `--customer-key-encoding` says how the current one is written. A
Molto2 customer key left out means the factory default. In a script with no
terminal, a command with no source for a secret it needs is refused, naming
the flag. In Git Bash (mintty) on Windows the prompt needs a real console:
run `winpty keyroostctl …`, or use `env:NAME`.

### Importing codes

Move the codes from an authenticator app onto a key in one step. keyroost
reads Aegis exports (plain or encrypted), 2FAS exports, a text file with one
`otpauth://` URI per line, and QR screenshots (PNG or JPEG), including a
Google Authenticator export.

```bash
keyroostctl oath import -i export.json --dry-run    # show what would happen; writes nothing
keyroostctl oath import -i export.json              # YubiKey, Solo 2, Nitrokey 3, CanoKey: asks once, then adds
keyroostctl otp import -i export.json               # a Token2 key's OTP storage
keyroostctl feitian import -i export.json           # a Feitian key's OTP applet
keyroostctl trustkey import -i export.json          # a TrustKey B210H's OTP storage
keyroostctl molto import -i export.json --slot 90   # a Molto2, from slot #90 on
keyroostctl oath import -i export.json --file-password env:EXPORT_PW   # an encrypted Aegis export
```

In the GUI, drop the file on the window, or click **Import file…** in a
key's Authenticator, On-device OTP, Feitian OTP, TrustKey OTP or Molto2 view. The **Import
authenticator codes** dialog lists the entries, lets you pick the key under
**Add to**, and shows what each entry will become before anything is
written. An encrypted export asks for its password in the dialog. A
certificate or key file dropped on the window gets a note saying where it
can be imported instead.

Before writing, keyroost reads what is already on the key and marks each
entry:

- **add**: it goes onto the key.
- **exists**: a code with the same name is already on the key, so it is
  left as is. `--replace` (in the GUI, "Replace codes already on the key
  that have the same name") replaces it instead. Some keys refuse a second
  code with the same name; there, replacing removes the old code first, and
  if adding the new one then fails, the old code is gone.
- **skip**: the key can't store it, and the preview says why (for example
  "Solo 2 doesn't take SHA-512 codes"). keyroost never changes an entry to
  make it fit. Steam codes are skipped on every key.

On a Feitian key, one app and account is one code, whatever its type or
period: an entry whose app and account the key already holds is **exists**
(or **replace**), and replacing removes the old code under its own stored
name. `feitian add` refuses such an account in the same way.

Imported codes can require a touch, as `add --touch` does: `--touch` for
every code the import writes, or `--touch-for NAME` (repeat it) for the
codes named as the preview shows them (in the GUI, "Require touch for every
code" or the box on each code's row). The preview marks them "(touch)". A
Nitrokey 3 asks for a touch to save each one. A Molto2 and a TrustKey have no touch
setting, and a Feitian key has none either: it asks for a touch to save every code,
and for each code it gives.

On a Molto2, entries fill consecutive slots from `--slot`. A slot already in
use is replaced (**replace**), an entry with no issuer or account is
skipped without using up a slot, and entries past slot #99 are skipped.

keyroost asks once before writing (a script adds `-y`). It writes one code
at a time and stops at the first error, saying what was added and what was
not. Running the same import again is safe: codes it already added now
show as **exists**. `--dry-run` writes nothing; for `oath import`, `otp
import`, `feitian import` and `trustkey import` the key must be connected, because the preview
depends on what is on it. `molto import --dry-run` reads slot use from a connected Molto2, and
works without one too. `--json` prints the plan and, after writing, what
happened to each entry.

An encrypted export's password comes from `--file-password env:NAME` or
`--file-password stdin`, or a terminal asks for it. When the export's
password and the key's password or PIN are both piped in, the export's
password is the first line. On `molto import`, `--customer-key stdin` is
the first line and the export's password the second.

What each key can store:

| Key | Holds | Limits |
|---|---|---|
| YubiKey | 32 codes, or 64 from firmware 5.7 | names up to 64 bytes; SHA-512 from firmware 4.3.1; 6 to 8 digits |
| Solo 2 | not reported (writing stops if it fills up) | names up to 127 bytes; no SHA-512; secrets up to 64 bytes |
| Nitrokey 3 | 50 codes | names up to 128 bytes; 30-second codes only (the key doesn't store the period); no SHA-512 |
| CanoKey | not reported (writing stops when it fills up) | names up to 64 bytes; SHA-1, SHA-256 or SHA-512; 6 to 8 digits; secrets up to 64 bytes; HOTP counters start one higher (an account from counter 0 starts at 1) |
| Token2 OTP storage | 50 codes | app and account up to 64 bytes each, plain ASCII only; no SHA-512; HOTP only with a counter of 0 (the key always starts at 0) |
| Feitian OTP | not known | names up to 64 bytes, counting the `30:` or `60:` period in front and the `_#_` between app and account; SHA-1 or SHA-256; 6 or 8 digits; TOTP 30 or 60 seconds; HOTP only with a counter of 0; secrets up to 64 bytes |
| TrustKey OTP | 50 (what the key reports) | names up to 64 bytes, `app:account` or the account alone; SHA-1 only; 6 to 8 digits; TOTP 30 seconds only; HOTP only with a counter of 0; secrets up to 64 bytes |
| Molto2 | 100 slots (#00 to #99) | TOTP only, 30 or 60 seconds; SHA-1 or SHA-256; 4, 6, 8 or 10 digits; titles shortened to 12 bytes |

On a YubiKey, Solo 2 or CanoKey, a TOTP code with a period other than 30 seconds is
stored under a name that starts with its period, such as `60/GitHub:alice`
(the naming Yubico's own tools use). `oath code` and the GUI compute
those codes with that period.

A Solo 2 name longer than 127 bytes is refused by `oath import`, `oath add`
and the GUI before anything is sent: on Solo 2 firmware 2.964, a 128-byte
name made the key stop responding until it was unplugged. On YubiKey 4
firmware 4.0 to 4.3.4, a name that is the start of another name already on
the key is skipped (and `oath add` refuses it), following the same rule as
Yubico's `ykman`.

Importing into a Token2 key's OTP storage and into a Nitrokey 3 is built
from the published specifications (Token2's OTP specification and
Nitrokey's secrets-app source). If you use one of these keys, reports in the
[issue tracker](https://github.com/framefilter/keyroost/issues) are welcome.

### Reading the output

A command prints its result on stdout and everything else (prompts,
progress, notes, warnings) on stderr. You see both at a terminal, but
redirecting saves only the result:

```bash
keyroostctl molto list > slots.txt      # the file gets just the table
keyroostctl piv cert export --slot 9a   # prints the certificate as PEM
```

With `--json` (on the commands that support it), a command prints one
object; a list sits under a named key such as `keys` or `accounts`, and
every field is there, `null` when unknown. Don't rely on key order. The
`--debug` output is for people reading along and may change between
releases. So may the human-readable text of any command; to read values in
a script, use `--json` where a command has it.

## Breaking changes & migration

Breaking changes are tracked per release on the site's
[migration notes](https://framefilter.github.io/keyroost/migration.html)
page, with the exact before → after for scripts and library consumers.
**v0.18.0** renames or removes no command or flag. `oath code`, `otp code`
and `feitian code` add a line on stderr saying how long a TOTP code is valid;
the code alone stays on stdout. `piv cert generate` and `piv cert request`
stop with an error if the card's signature does not verify. `list --json`
adds `key_serial`. Rust versions are unchanged. Library users: see the
migration page.
**v0.17.0** renames or removes no command or flag. `fido credential list
--json` gives `user_id` as hex, like `credential_id`. A Feitian key now shows
its own serial, so a name or `-d serial:` value set for one may need setting
again; a CanoKey shows its serial in decimal (`-d serial:` takes that form; a
name set before still applies). `piv mgmt-key change` refuses an algorithm
the key doesn't take unless `--force` is given. Rust versions are unchanged.
Library users: see the migration page.
**v0.16.0** removes `fido blob export --as-cert` (use `fido ssh export`).
A few `--json` values change: `openpgp info`'s `serial` is the key's own
serial, `fido pin status` adds `pin_set` with `pin_retries` null when no PIN
is set, `fido blob list` / `show` have no `ssh-cert` kind, and `list` names
a FIDO2 key by its model; `piv info`'s `version_firmware` is deprecated in
favor of `firmware`. Building from source needs Rust 1.89 for the CLI and
libraries and 1.95 for the app. Library users: see the migration page.
**v0.15.0** renames no command or flag; a PIN or touch policy on a
Nitrokey 3 is now refused without `--force`, Rust 1.87 is the new floor, and
`piv --json info` now reports
`"applet_fingerprint": "Trussed::Nitrokey"` (was `Trussed::NitroKey`), and
`fido --json info`'s `firmware` is the vendor's own string (a Solo 2's
`2.964`, a Token2's `R3.4`) or `null`. Library users: see the migration page.
**v0.14.0** changes `openpgp key import --generate`: it now needs
`--backup FILE` and `--name`, fills all three slots, and no longer takes
`--slot`. Library users: `usb_bus` / `usb_address` on `HidDevice`,
`ReaderProbe` and `YubiKeyCcid` are replaced by one `usb_device` field.
**v0.13.0** makes more commands ask before they erase or replace something
(scripts pass `--yes`), refuses, in a script, to pick among several keys, and
takes no secret on the command line (each secret flag takes `env:NAME` or
`stdin`, and a terminal asks when it is left out). Commands are regrouped
(`piv pin change`, `fido credential list`), five short flags mean the same
everywhere, and two commands read their stdin lines in a new order. It also
reshapes `--json` output, moves everything but the result to stderr, and
makes `piv cert export` write PEM.
Two older ones to know about: **v0.7.5** renames the global device selector from
`--name` to `--device`, and **v0.6.0** moved the Molto2 / FIDO commands under
the `molto` and `fido` groups.

One name to watch: in **≤0.5.x** `keyroostctl factory-reset` meant the Molto2
profile reset (now `keyroostctl molto reset`). The name is live again, but it
now wipes *every* applet on a key. See the migration page before re-running an
old script.

## Workspace layout

| Crate | Purpose | External deps |
|---|---|---|
| `keyroost-proto` | Pure-Rust Molto2 wire protocol (SM4, SHA-1, APDU, MAC) | none |
| `keyroost-transport` | PC/SC discovery, Molto2 session, CCID serial, OATH/OpenPGP/PIV applets, Token2 OTP, Feitian OTP, TrustKey OTP and CanoKey Admin sessions (in-tree `keyroost-canokey`), import writers for OATH / Token2 OTP / Feitian OTP / TrustKey OTP / Molto2 (in-tree `keyroost-import`), PIV key import from `.p12` / `.pfx` (in-tree `keyroost-p12`), the slot self-test and the check of a card-signed certificate or request (in-tree `keyroost-pivtest`) and FIDO2 password vault sessions (in-tree `keyroost-vault`) | `pcsc`, `aes`/`des`/`cipher` (mgmt-key auth), `getrandom`, `zeroize`, `miniz_oxide` (gzip-compressed PIV certificates); `hidapi` on macOS/Windows; in-tree `keyroost-windevtree` on Windows |
| `keyroost-hid` | USB HID enumeration of FIDO devices, and the "same physical USB device" evidence used to pair a key's FIDO and smart-card sides | none on Linux (`sysfs`); `hidapi` on macOS/Windows; in-tree `keyroost-windevtree` on Windows |
| `keyroost-ctap` | FIDO2/CTAP-HID transport, CBOR, PIN protocols, credential management, creating and reading credentials (makeCredential / getAssertion with `hmac-secret`, `largeBlobKey` and `credProtect`), large-blob storage (including the name a key carries), and the TrustKey B210H's OTP vendor commands (`0xBE`/`0xBF`, [docs/PROTOCOL-trustkey.md](docs/PROTOCOL-trustkey.md)) | RustCrypto (`sha2`/`hmac`/`aes`/`cbc`/`p256`) and `getrandom` for client-PIN, `aes-gcm` + `miniz_oxide` for largeBlob entries, `zeroize`; `hidapi` on macOS/Windows |
| `keyroost-oath` | Pure-Rust Yubico/Trussed OATH (TOTP/HOTP) byte layer | `zeroize` |
| `keyroost-openpgp` | Pure-Rust OpenPGP Card v3.4 byte layer (APDU + BER-TLV) | `zeroize` |
| `keyroost-piv` | Pure-Rust PIV (SP 800-73-4) byte layer; full management + SPKI/PEM, applet fingerprinting and per-device feature gates | `zeroize` |
| `keyroost-p12` | Host-side PKCS#12 (`.p12` / `.pfx`) reader for `piv key import`: legacy and modern encryption, MAC check, keys paired with their certificates | `rc2`, `des`, `cbc`, `aes`, `hmac`, `sha2`, `pbkdf2`, `p256`/`p384`, `ed25519-dalek`, `x25519-dalek`, `rsa`, `zeroize`; in-tree `keyroost-proto`, `keyroost-piv`, `keyroost-oath` |
| `keyroost-pivtest` | Host-side round-trip self-test for a PIV slot key (decrypt / key-agree / sign), checked against a public key: the slot certificate's, or one given (an imported key's); and the check that a certificate or request the card signed verifies against the slot's public key, before it is stored or returned | `rsa`, `p256`, `p384`, `p521`, `ed25519-dalek`, `x25519-dalek`, `zeroize` |
| `keyroost-token2otp` | Pure-Rust Token2 OTP-on-FIDO byte/codec layer (APDU + HID framing) | RustCrypto (`sha2`/`hmac`/`aes`/`cbc`/`p256`) and `getrandom` for ECDH seed encryption and the OTP-PIN session, `zeroize` |
| `keyroost-feitianotp` | Pure-Rust Feitian OTP applet byte layer (APDU builders and TLV parsers; [docs/PROTOCOL-feitianotp.md](docs/PROTOCOL-feitianotp.md)) | `zeroize`; in-tree `keyroost-proto` |
| `keyroost-canokey` | Pure-Rust CanoKey vendor byte layer: the Admin applet (firmware version, hardware variant, serial, configuration, applet and device resets), the PIV algorithm-ID table and the private FIDO selector | `zeroize`; in-tree `keyroost-proto` |
| `keyroost-token2prog` | Pure-Rust Token2 single-profile programmable-token wire protocol (SM4 seed/MAC, fixed device key, config TLV); reuses `keyroost-proto` | `zeroize` |
| `keyroost-keyring` | Friendly-name registry (`keys.json`, salted fingerprints) | `serde`, `serde_json`, `getrandom` (the per-computer salt); in-tree SHA-256 from `keyroost-proto` |
| `keyroost-resolve` | Shared key-identity resolution (USB + CCID serials, topology match), naming (names on the key and on this computer), the passkey comparison, the model table and bundled FIDO metadata the CLI and the app both show, and the compatibility report (`doctor --report`) | `serde`/`serde_json` (the bundled FIDO metadata); in-tree, including `keyroost-ctap` and `keyroost-piv` |
| `keyroost-rsakey` | Host-side RSA key loading (PKCS#1/PKCS#8, PEM/DER, 2048-4096 bits) for OpenPGP import | `rsa`, `zeroize` |
| `keyroost-pgpkey` | Host-side OpenPGP key sets: key generation, GnuPG-compatible passphrase-protected backups, reading backups and GnuPG exports, expiry changes; restore onto a card behind the `card` feature | `rsa`, `p256`, `p384`, `p521`, `k256`, `ed25519-dalek`, `x25519-dalek`, `sha2`, `aes`, `getrandom`, `zeroize`; in-tree `keyroost-transport` (behind `card`) |
| `keyroost-vault` | FIDO2 password vault kept in a key's large-blob store: the vault and backup formats of Token2's [FidoParole](https://github.com/token2/fidoparole) (reused with Token2's approval), merging a backup in, and a password generator; no hardware | `aes-gcm`, `hmac`, `sha2`, `miniz_oxide`, `serde`/`serde_json`, `getrandom`, `zeroize`, `argon2` (with `blake2`) for the backup passphrase |
| `keyroost-import` | `otpauth://` + Aegis / 2FAS / otpauth-list parsers, file classification, and the per-key import plan and write loop | `zeroize`; `serde`/`serde_json` (behind `bulk`); `scrypt`, `aes-gcm`, `base64` (behind `encrypted`, which implies `bulk`) |
| `keyroost-qr` | QR 2FA import from PNG/JPEG screenshots and Google Authenticator export batches — always built in; the GUI's *live screen* capture is behind the `qr` feature (on in the release archives and the AppImage, off in the Flatpak) | `rqrr`, `png`, `jpeg-decoder`, `zeroize` |
| `keyroost-winwebauthn` | Windows helper for the non-admin FIDO2 path: detect a FIDO key via the HID access-denied signal, open Windows' security-key settings, and relaunch elevated (inert on non-Windows); plus the CLI's console and terminal guards that erase a shown vault password on Ctrl+C, on every platform | `windows-sys` (Windows only); `libc` (Unix only) |
| `keyroost-windevtree` | Windows-only device-tree lookups that let a key's FIDO HID node and smart-card reader be recognized as one physical key, without opening the device or connecting to the card; isolates the unsafe Win32 FFI; inert on non-Windows | `windows-sys` (Windows only) |
| `keyroost-screengrab` | Windows-only still screen capture (GDI `BitBlt`) for QR-from-screen; isolates the unsafe Win32 FFI from the GUI crate; inert on non-Windows | `windows-sys` (Windows only) |
| `keyroostctl` | Command-line interface | `clap`, `clap_complete`, `clap_mangen`, `serde`/`serde_json`, `zeroize`, `rpassword` (hidden PIN/password prompt); in-tree `keyroost-vault` |
| `keyroost` | egui desktop GUI | `eframe`, `egui`, `egui_system_font_provider`, `arboard`, `rfd`, `pollster`, `png`, `base64`, `serde`/`serde_json`, `zeroize`; `x11rb`/`ashpd` on Linux (`qr` feature); `wgpu` (DirectX 12 only) on Windows; `winresource` build-dep on Windows |

## Protocol

The Molto2 wire protocol is documented in [`docs/PROTOCOL.md`](docs/PROTOCOL.md)
— the APDUs, the SM4-based MAC, and the TLV config payload, described as facts
about the device rather than any one implementation. The sibling single-profile
programmable token (OTPC / miniOTP / C30x) is documented the same way in
[`docs/PROTOCOL-token2prog.md`](docs/PROTOCOL-token2prog.md). The name a key
can carry in its FIDO2 large-blob array is documented, with test vectors, in
[`docs/PROTOCOL-device-label.md`](docs/PROTOCOL-device-label.md). The Feitian
OTP applet protocol is documented in
[`docs/PROTOCOL-feitianotp.md`](docs/PROTOCOL-feitianotp.md), and the TrustKey
B210H's OTP commands in [`docs/PROTOCOL-trustkey.md`](docs/PROTOCOL-trustkey.md). The FIDO2,
OATH, OpenPGP and PIV layers follow their respective public standards.

## Contact

General questions, packaging notes, and other non-security correspondence are
welcome at **framefilter@proton.me**.

Security issues should not go to email — please use GitHub's private
vulnerability reporting (see [`SECURITY.md`](SECURITY.md)) so the report stays
private until a fix ships.

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or
  <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. Unless you explicitly state otherwise, any contribution
intentionally submitted for inclusion in the work by you, as defined in the
Apache-2.0 license, shall be dual licensed as above, without any additional
terms or conditions.

This dual-license is the Rust ecosystem default and matches what `serde`,
`tokio`, `clap`, and most of the ecosystem use.
