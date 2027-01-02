# Context for Claude Code agents working on keyroost

## ⚠️ FIRST: sync with GitHub before doing any local work

Claude Code Web is making passes on this repo and **pushing commits to GitHub**,
so the GitHub remote is now the source of truth and the local checkout is
frequently behind. **Before starting any local work (and before committing),
check the remote and integrate it:**

```bash
git fetch origin
git log --oneline HEAD..origin/main   # what landed on the remote that we don't have
git status                            # branch + divergence
```

If `origin/main` (or the branch you're on) has moved ahead, **pull/rebase onto
it before writing code or committing** — do not build on a stale local tree, and
do not push a branch that diverged without reconciling first (we hit exactly
this and had to untangle a rejected push). When in doubt, stop and surface the
divergence to the user rather than committing on top of stale state.

## What this repository is

Independent, MIT/Apache-2.0 dual-licensed Rust toolchain for programming the
Token2 Molto2 / Molto2v2 programmable TOTP hardware token. Built from scratch
based on observation of the device protocol; not a fork of Token2's Python
tool. Workspace contains:

| Crate | Purpose | External deps |
|---|---|---|
| `keyroost-proto` | Pure-Rust protocol layer (SM4, SHA-1, APDU builders, MAC) | none |
| `keyroost-transport` | PC/SC reader discovery, Molto2 session, YubiKey CCID serial, OATH + OpenPGP applets, Feitian OTP session (in-tree `keyroost-feitianotp`), TrustKey OTP session, CanoKey Admin session (in-tree `keyroost-canokey`), import writers for OATH / Token2 OTP / Feitian OTP / TrustKey OTP / Molto2 (in-tree `keyroost-import`), PIV key import from .p12/.pfx (in-tree `keyroost-p12`), the slot self-test and the check of a card-signed certificate or request (in-tree `keyroost-pivtest`) and FIDO2 password vault sessions (in-tree `keyroost-vault`) | `pcsc`; `aes`/`des`/`cipher`/`getrandom`/`zeroize` (PIV mgmt-key auth); `miniz_oxide` (gzip-compressed PIV certificates); `hidapi` (non-Linux HID) |
| `keyroost-hid` | USB HID enumeration of FIDO devices via sysfs; the shared `UsbDeviceKey` "same physical USB device" evidence and the Windows device-tree decision (`usb_device_node`) | `hidapi` (non-Linux only; Linux uses sysfs); in-tree `keyroost-proto` (trace format), `keyroost-windevtree` (Windows only) |
| `keyroost-ctap` | FIDO2/CTAP-HID transport, CBOR, PIN protocols, credential mgmt, makeCredential / getAssertion with the `hmac-secret`, `largeBlobKey` and `credProtect` extensions, largeBlob (incl. the on-key name entry, `docs/PROTOCOL-device-label.md`, and per-credential entries), TrustKey B210H OTP vendor commands (`0xBE`/`0xBF`, `docs/PROTOCOL-trustkey.md`) | RustCrypto (`sha2`/`hmac`/`aes`/`cbc`/`p256`/`aes-gcm`), `getrandom`, `zeroize`, `miniz_oxide` (largeBlob DEFLATE); `hidapi` (non-Linux HID); in-tree `keyroost-vault` as a path-only **dev**-dependency (the unpublished `vault_smoke` hardware example and one test, both excluded from the package) |
| `keyroost-oath` | Pure-Rust Yubico/Trussed OATH (TOTP/HOTP) byte layer (APDU + TLV) | `zeroize` |
| `keyroost-openpgp` | Pure-Rust OpenPGP Card v3.4 byte layer (APDU + BER-TLV) | `zeroize` |
| `keyroost-piv` | Pure-Rust PIV (SP 800-73-4) byte layer; full management (status, GENERAL AUTHENTICATE, key-gen, cert import, PIN/PUK/mgmt-key, reset) + SPKI/PEM | `zeroize` |
| `keyroost-token2otp` | Pure-Rust Token2 OTP-on-FIDO management byte layer (APDU + HID framing, ECDH+AES seed encryption) | RustCrypto (`sha2`/`hmac`/`aes`/`cbc`/`p256`), `getrandom`, `zeroize` |
| `keyroost-feitianotp` | Pure-Rust Feitian OTP applet byte layer (APDU + TLV; `docs/PROTOCOL-feitianotp.md`) | `zeroize`; in-tree `keyroost-proto` |
| `keyroost-canokey` | Pure-Rust CanoKey vendor byte layer (Admin applet APDUs and parsers, PIV algorithm-ID table, private FIDO selector) | `zeroize`; in-tree `keyroost-proto` |
| `keyroost-token2prog` | Pure-Rust Token2 2nd-gen single-profile programmable-token protocol (SM4 seed/MAC, config TLV); reuses `keyroost-proto` | `zeroize` |
| `keyroost-vault` | FIDO2 password vault stored in a key's largeBlob: FidoParole-compatible vault and backup formats, merge, password generator; pure, no hardware | `aes-gcm`, `hmac`, `sha2`, `miniz_oxide`, `serde`/`serde_json`, `getrandom`, `zeroize`, `argon2` + its `blake2` (scoped exception, backup passphrase KDF) |
| `keyroost-keyring` | Friendly-name registry (`keys.json`, salted fingerprints); no hardware | `serde`, `serde_json`, `getrandom` (per-computer salt); in-tree `keyroost-proto` (SHA-256) |
| `keyroost-resolve` | Shared key-identity resolution (USB + CCID serials, topology match) and naming (on-key names, first-seen records); the AAGUID model table and the bundled FIDO metadata (MDS) the CLI and the app both show; the owner-only private-file writer (`private_file`) both write secret files with (vault backups, decrypted keys); the `doctor --report` compatibility report (`report`: serial shortening and redaction, per-key facts, the renderer, and the `fido info` rows both share); the passkey comparison behind `fido credential compare` and the app's Compare passkeys (`cred_compare`) | `serde`/`serde_json` (the bundled MDS JSON); in-tree (incl. `keyroost-ctap`, `keyroost-piv`) |
| `keyroost-rsakey` | Host-side RSA key loading (PKCS#1/PKCS#8 PEM/DER, 2048-4096 bits) for OpenPGP import | `rsa`, `zeroize` (scoped exception) |
| `keyroost-pgpkey` | Host-side OpenPGP key sets: packet/armor layer, keygen, GnuPG-compatible secret-key backups, restore (feature `card`: `import_set`/`import_loaded`/`CardSigner`) and expiry changes | `rsa`, `p256`/`p384`/`p521`/`k256`, `ed25519-dalek`, `x25519-dalek`, `sha2`, `aes`, `getrandom`, `zeroize` (scoped exception); in-tree `keyroost-transport` behind `card` |
| `keyroost-pivtest` | Host-side verification for the PIV slot self-test (`piv test`, and after `piv key import`): fixed challenges checked against a public key, the slot certificate's or a given one; also the check that a certificate or request the card signed (`piv cert generate`, `piv cert request`) verifies against the slot's public key before it is stored or returned | `rsa`, `p256`/`p384`/`p521` (ECDH), `ed25519-dalek`, `x25519-dalek`, `zeroize` (scoped exception) |
| `keyroost-p12` | Host-side PKCS#12 (.p12/.pfx) reader for PIV key import: BER, PKCS#12 PBE + PBES2, MAC, PKCS#8 → key parts | `rc2`, `des`, `cbc`, `aes`, `hmac`, `sha2`, `pbkdf2`, `p256`/`p384`, `ed25519-dalek`, `x25519-dalek`, `rsa` (RSA key-consistency check), `zeroize` (scoped exception); in-tree `keyroost-oath`, `keyroost-proto`, `keyroost-piv` |
| `keyroost-import` | otpauth:// + Aegis / 2FAS / otpauth-list parsers, file classification, per-key import plan and write loop | `zeroize`; `serde`/`serde_json` (behind `bulk`); `scrypt`/`aes-gcm`/`base64` (behind `encrypted`, for Aegis vaults) |
| `keyroost-qr` | QR 2FA import from PNG/JPEG screenshots + Google Authenticator migration batches (always built; the GUI's separate `qr` feature gates *screen capture*, not this) | `rqrr`, `png`, `jpeg-decoder`, `zeroize` |
| `keyroost-screengrab` | Windows-only GDI screen capture for QR-from-screen; an `unsafe` FFI shim like `keyroost-winwebauthn` / `keyroost-windevtree`; inert on non-Windows | `windows-sys` (Windows only) |
| `keyroost-winwebauthn` | Windows non-admin FIDO2 helper: detect a FIDO key, open Windows' security-key settings, relaunch elevated; plus the CLI's console/terminal guards for `fido vault entry show --reveal` (VT on the classic console; erase the shown password on Ctrl+C: a console control handler on Windows, a SIGINT/SIGTERM handler on Unix); unsafe FFI shim; the FIDO helpers are inert on non-Windows | `windows-sys` (Windows only); `libc` (Unix only, already in the tree via `rpassword`) |
| `keyroost-windevtree` | Windows-only device-tree lookups for key pairing (#51): a HID path's / PC/SC reader's ancestor devnode chain via cfgmgr32 + `SCardGetReaderDeviceInstanceIdA`, never opening the device or connecting to a card; unsafe FFI shim; inert on non-Windows | `windows-sys` (Windows only) |
| `keyroostctl` | CLI binary | `clap` (+ `clap_complete`/`clap_mangen`), `serde`/`serde_json`, `zeroize`, `rpassword` (=8.0.0, hidden PIN/password prompt; pulls `rtoolbox`, `libc`/`windows-sys` per platform); in-tree `keyroost-vault` |
| `keyroost` | egui desktop GUI | `eframe`, `egui`, `egui_system_font_provider` (borrows installed fonts, guarded in `ui/system_fonts.rs`), `serde`/`serde_json`, `zeroize`, `base64`, plus platform UI deps (`arboard`, `rfd`, `pollster`, `png`; Linux `ashpd`/`x11rb` behind the `qr` feature; Windows `wgpu`, DirectX 12 backend only, with OpenGL as fallback); `winresource` as a Windows-only **build**-dependency (embeds the icon + version info into `keyroost.exe`; never linked into any binary, never compiled off Windows); in-tree `keyroost-vault` (the Vault tab) |

## Where to start reading

1. **`docs/PROTOCOL.md`** — wire format reference. APDU opcodes, the SM4-CBC
   MAC, the config TLV. Written about the device itself; doesn't reference any
   third-party implementation.
2. **`docs/BRINGUP.md`** — step-by-step plan for first-time hardware bring-up.
   This is the runbook the user wants to execute. Steps 1, 2 and 4 are
   read-only; step 3 writes a title to slot #99, step 5 writes a seed there,
   and step 6 bulk-imports into #95 onwards. Step 3 also offers a full-device
   wipe as the forgotten-key recovery path.
3. **`crates/keyroost-proto/src/`** — the protocol layer is the cleanest place
   to understand command construction. Start with `commands.rs`.

## The user's immediate goal

Program their Molto2 from a machine they control, with Claude Code running
locally so debug output and APDU hex traces can be diagnosed in-context. The
workflow during bring-up is:

1. User runs `keyroostctl --debug <subcommand>`.
2. If something looks wrong (status word other than `9000`, garbled response,
   wrong on-device behavior), agent diffs the captured hex against
   `docs/PROTOCOL.md` and edits the offset / framing in
   `crates/keyroost-proto/src/commands.rs` (response parsing and command
   construction both live there).
3. `cargo build --release` and retry.

## Known soft spots — most likely places for first-contact bugs

- **`get info` response layout** — parsed by `keyroost_proto::commands::parse_info`
  (`crates/keyroost-proto/src/commands.rs`), not in the transport;
  `Session::read_info` only transmits and delegates. The 3-byte preamble and
  2-byte separator are still uninterpreted, and `info[3]` is still *assumed* to
  be the serial-string length. Malformed input is safe — the parser is
  bounds-checked and fuzzed (`fuzz/fuzz_targets/molto_parse.rs`), with a
  `serial_len = 0xFF` regression test — so the live risk is a wrong *meaning*,
  not a crash. If a real device's serial reads garbled, that offset is the
  first suspect.
- **MAC framing (RESOLVED — do not re-litigate).** The MAC AAD header uses CLA
  `0x80` while the wire APDU uses `0x84`. This is confirmed device behaviour,
  not a guess: it is pinned by the known-answer suite
  (`crates/keyroost-proto/tests/known_answer_vs_python.rs`), independently
  reproduced with byte-exact expected APDUs in `keyroost-token2prog`, and
  Molto2 writes are hardware-verified. If a secure command is rejected with
  `SW 6A 80`, look at the payload, not at the class byte.
- **Lock / unlock APDUs** are still intentionally not implemented — no `0xD8`
  builder exists in `keyroost-proto`. The evidence needed is now reachable
  though: the hidden `keyroostctl molto probe --yes --include-destructive`
  will exercise `0xD8` (it is listed in `DESTRUCTIVE_INS` and skipped by
  default). Probe before writing a builder.

## Conventions

- **Don't push to remote without explicit user permission.** Local commits are
  fine; `git push` only when the user says so.
- **Vendor over depend.** SM4, SHA-1, base32, hex, CBOR, TLV, and otpauth
  parsing are all in-tree. External deps are limited to a small, deliberate set
  of scoped exceptions — the transport/UI boundary (`pcsc`, `clap`,
  `eframe`/`egui` + platform UI crates, `serde`, `rpassword` for the hidden
  terminal prompt), FFI-only crates
  (`hidapi` off-Linux, `windows-sys` on Windows), and vetted RustCrypto/`rsa`/
  `scrypt`/`argon2`/`aes-gcm`/`zeroize`/`getrandom` where hand-rolling the primitive
  would be irresponsible (see the per-crate deps in the table above). No new
  deps without a discussion first.
- **No documentation files unless explicitly asked.** `docs/` holds the protocol
  references, the bring-up runbook, the device-research record, and the
  published Learn site (`docs/*.html`, deployed by `pages.yml`); don't add more
  without asking.
- **New CLI commands and flags** follow "Adding a command or flag" in
  `CONTRIBUTING.md` — reuse the existing words before inventing new ones.
- **Tests first when changing the protocol layer.** The known-answer suite in
  `crates/keyroost-proto/tests/known_answer_vs_python.rs` locks in byte-level
  agreement with an independent third-party SM4 implementation. Any change to
  command construction must keep those tests green or be paired with a written
  justification for the new expected bytes.
- **Device behaviour is confirmed, not inferred.** A finding about how a device
  or its firmware behaves — in a review, an audit, docs, a changelog, or an
  issue — needs hardware evidence or vendor confirmation before it is written
  or fixed as fact. Until then, call it unverified and ask. Describe what a
  device does neutrally: never label a vendor's feature insecure, weak, or a
  downgrade on the strength of reading a spec or source alone.
- **Linux build prerequisite:** `sudo apt install libpcsclite-dev pcscd` for the
  CLI; the GUI additionally needs `libxkbcommon-dev libwayland-dev libxcb1-dev
  libgl1-mesa-dev` (full per-distro list in the README's "Smart-card
  prerequisite" section). GUI crate MSRV is 1.95; the rest of the workspace 1.89.

## Running

```bash
# the whole workspace test suite
cargo test --workspace --offline

# CLI
cargo run -p keyroostctl -- --help
cargo run -p keyroostctl -- --debug molto info   # `info` lives under the `molto` group

# GUI
cargo run -p keyroost
```

## Release process

**`packaging/RELEASING.md` is the playbook — follow it top to bottom.** The one
rule to know here: before any version bump or tag, prove the packaging with the
mandatory build-only probe `gh workflow run linux-bundles.yml --ref <ref>` (no
tag input = build-only; an agent may approve that gate). Both the flatpak and
AppImage jobs must go green first. Packaging pulls from upstreams that drift
independently of our code (the v0.7.3 flatpak broke at release time because an
upstream source was pruned); such breaks must surface on a probe, not during the
release run.

## Commit style

The repo uses descriptive commits oriented around *why*, not *what*. See
`git log --oneline` for examples. Sign off via the standard footer the harness
appends (it carries the co-author and session lines); don't hand-write a model
identifier into the commit subject or body yourself.

## Privacy & secrets (enforced — see `.claude/`)

This is a security-key management tool. Treat PINs, credential listings, and
host secrets as untouchable. A PreToolUse hook (`.claude/hooks/guard.sh`)
enforces the rules below; **don't try to work around the guard** — if it
blocks something, that's intended.

- **Destructive FIDO ops** (`keyroostctl fido reset`, `fido credential delete`) are
  irreversible. This checkout is used only with disposable **test keys**, so
  the guard no longer blocks them — still treat them with care and never point
  them at a security key in real use.
- **Never print or read secrets.** Don't `printenv`, don't `echo` a
  PIN/password/token variable, don't read `.env`, `*.pem`, SSH keys, or
  NetworkManager / `wpa_supplicant` WiFi configs. (Hook-blocked.)
- **PIN entry is the user's job.** keyroostctl takes no secret in argv; with
  no `--pin env:NAME` / `--pin stdin` it asks at a hidden terminal prompt. The
  user types it there, or sets `--pin env:NAME` / `--pin stdin` up in their own
  shell.
  Don't ask for the PIN, don't place it in argv, don't read it back.
- **Credential listings are private.** `fido credential list` reveals which services
  the user has accounts with. Don't run it speculatively; if the user shares
  output, don't echo usernames / RP names beyond what the task needs.
- **Safe to run freely against any key:** `keyroostctl doctor`, `keyroostctl list`,
  `keyroostctl fido info`, `keyroostctl fido pin status` (read-only, no PIN, no
  counter change).
