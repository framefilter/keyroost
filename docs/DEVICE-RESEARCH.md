# Per-device research plan

A runbook for a future Claude to work through **when each device arrives**.
Two independent research threads. Keep findings in this file (it's the durable
record). This is an **outline**, not a finished design — go only as deep as each
step needs.

Devices this research covered: Token2 Molto2 (`349e:0300`), YubiKey 5
(`1050:0407`, firmware 5.7.1; two units) and SoloKeys Solo 2 (`1209:beee`,
Trussed, firmware 2.964). The Solo 2 carried the first successful
FIDO F1–F5 run (`docs/BRINGUP.md`), and the two-YubiKey case is what the
correlation work was verified against. Token2 PIN+ / FIDO2+ coverage
comes mostly from the vendor (PIN+ OTP over USB, #155, was also checked on a
PIN+ FIDO + PGP key, R3.4), and the OnlyKey facts from the
vendor and device surveys — see the identity note below; it is the interesting case.

- **Thread A — Device identity** (for local "friendly names"). Narrow, technical,
  has a privacy gate.
- **Thread B — Capabilities & day-to-day security uses** (feeds future in-UI
  guidance). Broad, user-facing, lower technical risk but needs accuracy review.

---

# Thread A — Per-device identity for friendly names

## The question

Let users label each physical unit locally ("yubikey 1", "Molto 1"). That needs
a **stable, per-unit identifier** we can read **without writing to the device**
and **without undermining the key's anti-tracking design**.

## Principles / constraints (hard, not preferences)

1. **Read-only.** No writing markers/UUIDs/largeBlob/credentials to establish identity.
   The name a user can store on a key (`name set --store key`,
   [PROTOCOL-device-label.md](PROTOCOL-device-label.md)) is a label they chose,
   never an identity: selection trusts only the fingerprints this computer recorded.
2. **Local-only storage.** Captured ID stays on this host; never transmitted, never shown to a relying party.
3. **Respect FIDO2 anti-correlation.** FIDO2 omits a global device ID on purpose. If the only per-unit ID lives on a non-FIDO interface (e.g. a USB iSerial via OTP/CCID), using it re-introduces a correlatable hardware ID. Local-only use is the mitigation — state the trade-off, gate on the privacy review.
4. **No PINs, no secrets** required for identity probing.
5. **Handle captured IDs as sensitive.** Abbreviate serials (first/last 2 chars) in commits/logs/this file. This governs *durable, shareable* artifacts; it is not a redaction rule for the tool's own terminal output to the device's owner — `keyroostctl list` prints full serials, deliberately, because that is how you tell two of your own keys apart.

## What we already know (code survey, 2026-05)

| Device | Candidate ID | Status |
|---|---|---|
| **Molto2** | `DeviceInfo.serial` (read on connect) | **Works** — stable, per-unit, no extra read, no write. |
| **FIDO (any)** | `HidDevice` path/vid/pid/name | `path` not stable across re-plug; vid:pid per-model; no serial. |
| **FIDO (any)** | CTAP `AuthenticatorInfo.aaguid` | **Per-model, not per-unit** — useless for two identical keys. |
| **OnlyKey** | USB iSerial | **Unusable as identity** — the firmware reports a fixed serial (`1000000000`) on *every* unit (issue #37; the README roadmap records it as "fixed, non-unique"). FIDO-HID only, no CCID interface, so no serial fallback either. Not on the bench — vendor/device-survey fact, not one of our captures. |

**A serial is not automatically a per-unit ID.** The OnlyKey row is the
counterexample that constrains E1: a candidate that is stable across re-plug can
still be identical across units. The `X_A != X_B` half of the decisive experiment
below is therefore not optional — with a single unit on the bench, a fixed
vendor-wide serial is indistinguishable from a good one. keyroost already detects
repeated serials across connected keys and surfaces an advisory rather than
merging them (`duplicate_serial_note` in the GUI); a device in that state needs
placeholder handling before friendly names mean anything (issue #37).

Molto2 is solved; the open research is entirely FIDO-side.

## The decisive experiment: two-unit comparison

A candidate ID `X` is usable iff, across units A and B of the same model:
`X_A == X_A'` (stable across re-plug) **and** `X_A != X_B` (unique per unit).
This is why the work waits for a second identical unit.

## Experiments (read-only; note where root is needed)

- **E1 — USB string descriptors.** `lsusb -v -d <vid:pid> | grep -i iSerial`; `/sys/bus/usb/devices/*/serial`. Note which interface owns the serial (whole-device vs FIDO-only) — matters for constraint #3.
- **E2 — HID uniq ioctl.** `HIDIOCGRAWUNIQ` on `/dev/hidrawN` (usually empty for USB HID). Confirm.
- **E3 — AAGUID is model-level (control).** `keyroostctl fido info` on both units; confirm AAGUID is byte-identical.
- **E4 — Other-interface serial (privacy-sensitive).** YubiKey exposes a device serial via OTP/CCID. Establish feasibility + cost only; weigh constraint #3. Do not build a reader during research. *(Overtaken by events: the reader was built and shipped — `keyroost_resolve::ccid_serial_for`.)*
- **E5 — Vendor/management IDs.** Solo 2 / Trussed reports a device UUID via `solo2-cli`. Determine whether it's readable from the **application** (FIDO) interface or only bootloader/management.

## Per-device worksheets

Filled from what shipped rather than from a formal lab run — the thread closed by
being implemented (see "Thread A outcome"). Cells marked *not tested* stayed
untested because an earlier row already answered the question.

### YubiKey 5 (`1050:0407`, fw 5.7.1; two units on the bench)
| Candidate | Stable re-plug? | Unique per unit? | Read-only? | Privacy cost | Verdict |
|---|---|---|---|---|---|
| USB iSerial (E1) | n/a | n/a | yes | cross-interface correlatable | **not available** — most YubiKeys publish no `iSerialNumber`; the serial is only reachable over CCID (`keyroost_resolve::ccid_serial_for`) |
| HID uniq (E2) | not tested | not tested | yes | none | not pursued — E4 answered it first |
| AAGUID (E3) | yes | NO | yes | none | reject (model-level) — confirmed; keyroost treats AAGUID as a static *model* table |
| OTP/CCID serial (E4) | yes | yes — two units told apart on hardware during the correlation work | yes | high (anti-tracking) — mitigated by local-only, opt-in storage | **adopted as the fallback** (`ccid_serial_for`) |

### SoloKey / Solo 2 (`1209:beee`, Trussed, fw 2.964)
| Candidate | Stable re-plug? | Unique per unit? | Read-only? | Privacy cost | Verdict |
|---|---|---|---|---|---|
| USB iSerial (E1) | yes | assumed — 32 hex chars, per-unit by design, but only **one** unit was on the bench, so `X_A != X_B` was never run for this model | yes | correlatable across interfaces; mitigated by local-only storage | **adopted as the primary** |
| HID uniq (E2) | not tested | not tested | yes | none | not pursued — E1 sufficed |
| AAGUID (E3) | yes | NO | yes | none | reject (model-level) |
| Trussed/solo2 UUID (E5) | not tested | not tested | — | — | not pursued — E1 sufficed, and this would have needed a management interface |

### Identiv/Hirsch uTrust FIDO2 NFC (`04e6:5a11`, fw 3.33; one unit, contributor's)

Measured on Windows by the contributor of
[#290](https://github.com/framefilter/keyroost/pull/290), on one key; there is
no uTrust key on our bench. The reporter of
[#271](https://github.com/framefilter/keyroost/issues/271) confirmed that
keyroost shows a serial and the firmware version on a key with firmware 3.30.

| Candidate | Stable re-plug? | Unique per unit? | Read-only? | Privacy cost | Verdict |
|---|---|---|---|---|---|
| USB iSerial (E1) | n/a | n/a | yes | — | **not available** — the key has no USB serial string; the reader's `VENDOR_IFD_SERIAL_NO` answers `?` on Windows. That attribute is never taken as the key's serial: on a separate reader (NFC, say) it would be the reader's own serial, shared by every key placed on it |
| PIV GET SERIAL | n/a | n/a | yes | — | **not available** — `6D00` |
| CPLC IC Serial Number (card manager) | not tested | **not verified** — one unit | yes (GlobalPlatform SELECT + GET DATA) | correlatable across interfaces; mitigated by local-only storage | **adopted** (`keyroost_piv::fingerprint::parse_utrust_serial`) |

**Where the serial read comes from.** The read itself is in Identiv/Hirsch's
[uTrust FIDO2 Technical Manual](https://go.hirschsecure.com/hubfs/44142801/LACS/manual/uTrust_FIDO2_Technical_Manual.pdf):
SELECT the security domain (`00 A4 04 00 07 A0 00 00 01 51 00 00 00`), then
GET DATA for tag `9F7F` (`80 CA 9F 7F 00`), 42 bytes, which the manual says
are on each key "to assure unique identification of the keys in CMS". Which
four bytes are shown as the serial is not in the manual: it was found in
Identiv/Hirsch's uTrust Token Manager (Windows), which shows the IC Serial
Number field (offset 12, four bytes, as hex). On the key measured that is the
last eight digits of the 17-digit serial printed on it.

**Not verified.** Whether the IC Serial Number differs from key to key: only
one key was measured. The manual says the bytes after the first two are random
and made anew when the security domain is initialized; the key measured has
the standard CPLC fields filled in instead, and neither reading has been
checked on a second key. Two connected keys with the same serial are not
merged (the duplicate-serial handling above). Also not verified: the key over
NFC, other uTrust models (NFC+, GOV), Linux and macOS, and `fido reset`
re-identifying the key by this serial after the replug.

## Privacy review (gate before any FIDO implementation)

1. Does the chosen ID create a tracking/correlation vector beyond this host?
2. Does reading it touch an interface FIDO2 keeps separate (constraint #3)? Worth it, or degrade gracefully?
3. **Graceful degradation:** if a unit exposes no usable per-unit ID, fall back to a non-persistent label ("the key in this port, now") and say so — don't fake stable identity.
4. Opt-in per device, with the stored ID visible/removable by the user?

## Thread A outcome — CLOSED (shipped)

Resolved in favor of **USB iSerial first, CCID-read serial as fallback**, local
and opt-in. Shipped as `keyroost-keyring` (friendly names keyed by a salted fingerprint
of the serial, never the serial itself, with an `IdSource` field recording how
the serial was obtained; a record is written only when the user names a key or
a key carrying its own name is first seen) and `keyroost-resolve` (`effective_serials`, with `ccid_serial_for` / `ccid_serials_for` covering
keys that expose no USB serial — experiment E4, built after all, despite the
"do not build a reader during research" note above). Surfaced as
`keyroostctl name` (`set`, `clear`, `list`) plus the global `-d`/`--device
<NAME>`. E3
resolved as predicted: AAGUID is model-level, which is why
`crates/keyroost-resolve/src/aaguid.rs` can be a static model table, shared by
the CLI and the app.

Two constraints the implementation had to add that this plan did not anticipate:

- **Non-unique serials are real.** See the OnlyKey note above — a serial is not
  automatically a per-unit ID. keyroost detects repeats among connected keys and
  shows an advisory rather than treating identical serials as one key.
- **Correlation fails closed where the platform reports no USB topology.**
  macOS reports no USB bus position (Windows does since 0.14.0, from the
  device tree), so a reader that two HID nodes could each own is not guessed
  at by vendor name; contended sets are shown
  separately. That is privacy-review item 3 ("graceful degradation") answered
  concretely: where identity can't be established, say so rather than fake it.
  ([#51](https://github.com/framefilter/keyroost/issues/51) follow-up below.)

The HID-only resolver (`read_effective_serial`, `connected_keys`) was removed in
v0.13.0; the GUI and CLI now share the device model (`keyroost_resolve::enumerate`),
and the CLI picks a row with `select::resolve_target_reading`.

## Identity matching across interfaces (#51, v0.13.0)

On macOS (and on Windows before 0.14.0) a key's FIDO-HID node and its
smart-card reader carry no USB position, so the two halves of one key could not be joined when two keys of
the same make were connected. Matching now runs in three steps: USB position
(where the OS reports it), then the identity each side reports, then the
existing vendor fallback. Identities are compared only within one encoding;
two encodings whose relation no real key has confirmed are never equated.

| Vendor | HID side | Smart-card side | Compared as |
|---|---|---|---|
| Yubico | management READ CONFIG over CTAPHID (vendor command `0xC2`, config page 0, as yubikit sends it); serial is TLV tag `0x02` (not sent to a YubiKey NEO, which doesn't answer it) | the serial already read by the reader probe (no extra traffic) | decimal serial |
| Solo 2 | USB `iSerialNumber` (the device UUID); fallback: admin UUID over CTAPHID (vendor command `0xE2`) | SELECT the admin applet `A0000008470000 0001`, then `00 62 00 00` → 16-byte UUID | lowercase hex UUID |
| Token2 | GET_INFO serial request (§6.10 of Token2's public OTP-on-FIDO protocol document) over HID, reply `D1 len …` | the same request after selecting the FIDO applet; if that fails, the OTP applet's reply, which is plain ASCII decimal | the FIDO-format reply with the FIDO-format reply only; the OTP-applet form only with itself |
| Feitian (keys with the OTP applet) | SELECT of the Feitian OTP applet in a `CTAPHID_MSG`, then of the FIDO applet again; the value under tag `51` | the same SELECT through the reader | lowercase hex of the eight bytes |

**Evidence.** YubiKey 5 (fw 5.7) and Solo 2 (fw 2.964) were matched by
identity alone on hardware: with USB-position matching switched off in a test
build, the device list came out identical to the USB-position result. The two
CTAPHID vendor commands were confirmed read-only on the same keys (YubiKey
configuration unchanged; Solo 2 returned its UUID, keys unchanged). Token2 is
implemented from its public protocol document; how the FIDO-format and
OTP-applet encodings relate is not yet confirmed on a real key, so they are
compared only like-for-like until it is. The identity reads ran on Windows
in the v0.16 test rounds (a YubiKey 5 and a Token2 PIN+ R3.4). A Feitian
ePass FIDO-NFC (USB `096E:0853`, OTP applet 1.0.2) gave the same value on both
sides on macOS and was matched by it; its U2F VERSION answer came back after
the FIDO applet was selected again
([#334](https://github.com/framefilter/keyroost/issues/334)).
The single-profile programmable tokens are never sent an identity read. A
Molto2 is sent its own keyless `get info` for the serial printed on it, on
a shared connection released without a reset: in the app once per plug-in
(at most three tries until it answers, kept until its reader is gone), in
`keyroostctl` once per run of a command that lists keys, names one or can
act on a Molto2. The app's UI-thread scans never connect to it.

**Privacy.** Identities are read only to join the two halves of a key, held in
memory (an answer over HID is kept while that key stays plugged in, so later
scans don't ask again; a replug asks again), and never written to disk: `keys.json` holds only a salted
fingerprint, saved when the user names the key or when a key carrying its own
name is first seen. Every read is read-only and traced under `--debug`;
the HID reads give up after 1.5 seconds. Reads are planned only for what USB
position leaves unmatched, so where USB position settles every key (Linux, and
Windows when the device tree resolves both sides) no identity read is sent. A
Windows device-tree position rules out a guess only when the reader's side
resolved too. Where several keys of one make are connected, a key
that doesn't answer is shown as two entries, not guessed at.

---

## YubiKey NEO: no FIDO firmware version over the smart-card interface

Yubico's old NEO Manager lists a version query for the NEO's U2F applet:
SELECT `A0000006472F0001`, then `00 42 00 00`. Tried on a real NEO over its
smart-card interface (2026-10): the SELECT answers `U2F_V2` with `9000`, and
the version query answers `6D00` (instruction not supported). keyroost
therefore doesn't use that query, and shows no FIDO firmware version for a
NEO from it.

## Identiv/Hirsch uTrust FIDO2: firmware version over the smart-card interface

A uTrust FIDO2 key's CTAPHID INIT version bytes are not the firmware version
printed on it (`0.0.1` on a key with firmware 3.33), and its getInfo carries
no `firmwareVersion`. The command keyroost sends for it, `B1 05 42 00 00`, is
not in Identiv/Hirsch's documentation (the uTrust FIDO2 Technical Manual does
not list it): it was found in Identiv/Hirsch's uTrust Token Manager (Windows).
On the contributor's uTrust FIDO2 NFC it answers `33 2E 33 33` `9000`
("3.33") whichever application is selected; the reporter of
[#271](https://github.com/framefilter/keyroost/issues/271) confirmed the
version shown on firmware 3.30. It is sent only to a key with USB vendor ID
`04E6` whose card's ATR names uTrust; any other answer leaves the INIT bytes
shown. Other uTrust models are not measured.

# Thread B — Capabilities & day-to-day security uses

**Goal of this thread:** for each device, build an accurate picture of what it
can *do* and how a normal person uses it day-to-day to be safer. This research
feeds an EVENTUAL UI deliverable (not built yet): **in-app helper tips,
plain-English explanations of each feature, and generic, vendor-neutral usage
examples** aimed at security-conscious but non-technical users.

Outline for a future Claude (don't over-research — breadth first, depth later):

1. **Enumerate capabilities per device.** FIDO2/WebAuthn (passkeys, resident
   keys), U2F, OATH-TOTP/HOTP, PIV, OpenPGP, Yubico OTP / HMAC challenge-response,
   PIN & policy features. Note which the device actually supports (Solo 2 / NK3
   differ from YubiKey — confirm against the device's own applet responses, not
   a stored table; see the "No device→capability matrix" standing decision in
   `TODO.md`).
2. **Map each capability to a day-to-day use.** Plain language, concrete:
   e.g. "phishing-resistant login to Google/GitHub" (passkey), "log into SSH
   with a hardware key" (FIDO2 SSH), "2FA codes for sites without push" (OATH),
   "sign your git commits" (OpenPGP/PIV). One or two everyday scenarios each.
3. **Frame the security benefit in plain English.** Why it's safer than the
   password/SMS alternative — short, non-alarmist, no jargon.
4. **Collect generic examples** suitable to surface in-UI later. Keep them
   vendor-neutral and provider-agnostic where possible.
5. **Accuracy guardrails.** This becomes user-facing security guidance, so:
   no overpromising ("unhackable"), note real caveats (backup/spare key, what
   happens if lost), and have claims reviewed before they ship in the UI.

## Thread B outcome

A per-device capability → everyday-use → plain-English-benefit table that the
future UI-guidance work draws from. Capture it here as the research progresses.
