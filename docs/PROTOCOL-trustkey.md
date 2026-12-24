# TrustKey B210H OTP wire protocol

This document describes how the TrustKey B210H stores TOTP/HOTP accounts and
reads its firmware version and serial, as implemented by the `trustkey`
modules of `keyroost-ctap` (byte layer) and `keyroost-transport` (session).

The B210H keeps its OTP accounts behind two CTAP2 vendor commands, `0xBE`
(device info) and `0xBF` (OTP management), sent over the key's FIDO HID
interface. It is not the Yubico/Trussed OATH applet (`oath` group), not
Token2's OTP applet (`otp` group) and not Feitian's (`feitian` group).

## How each statement here is known

No public TrustKey or eWBM description of these commands was found. Every fact
below comes from two USB captures of TrustKey Manager (1.1.3 for the second)
driving one B210H, supplied with issue
[#314](https://github.com/framefilter/keyroost/issues/314), and is marked with
how it is known:

- **Seen**: the bytes are in a capture.
  - *Capture 1*: about 220 seconds. TrustKey Manager reads the key's info,
    adds a 6-digit TOTP and a 6-digit HOTP account, shows a code for each,
    assigns the HOTP account to Short Touch and clears it, and deletes both.
  - *Capture 2*: about 64 seconds. It adds a 7-digit and an 8-digit TOTP
    account and shows a code for each.
- **Verified**: checked by recomputing something from a capture, such as a
  code from the seed written in the same capture.
- **Tested**: a B210H's answer to a request keyroost sent, from a run of the
  hidden `keyroostctl trustkey probe` or a `--debug` run of the regular
  `trustkey` commands, supplied with the same issue.
- **Reporter**: what the person who made the captures said TrustKey Manager
  offers, or which control they used at a given moment.
- **Inferred**: an interpretation that fits what was seen and is not
  confirmed.
- **keyroost's choice**: a limit or rule keyroost sets where nothing was seen.

Both captures used a throwaway seed, `48656c6c6f21deadbeef` (Base32
`JBSWY3DPEHPK3PXP`), which is quoted below. Serial numbers from the captures are
not.

keyroost's hidden `trustkey probe` has been run against one B210H. It settled
the pinUvAuthParam input (see
[PIN and the pinUvAuthParam](#pin-and-the-pinuvauthparam)), and a `--debug`
run of the regular commands on the same key had every subcommand keyroost
builds accepted.

## Transport

- **USB:** VID:PID `311F:4A2A`, manufacturer "TrustKey", product "TrustKey
  B210H". *(Seen.)*
- **Interfaces:** three. *(Seen.)*
  - Interface 0: FIDO HID (usage page `F1D0`), 64-byte reports. All the
    commands in this document go through it.
  - Interface 1: a boot keyboard.
  - Interface 2: vendor-specific, bulk endpoints. No traffic in either
    capture. It is not CCID: the key has no smart-card reader.
- **USB serial:** the device descriptor carries a 12-character serial, in a
  different format from the serial `0xBE` returns. *(Seen.)* keyroost uses
  the USB serial as the key's identity (names, `--device`) and shows the
  `0xBE` serial as a detail.
- **CTAPHID:** standard. INIT on the broadcast channel assigns a channel; its
  answer gives device version `CA 15 89` (202.21.137, the string `0xBE`
  returns) and capabilities `0D` (WINK, CBOR, NMSG). Every later message is
  `CTAPHID_CBOR` (`0x90`); messages over 57 bytes use continuation packets as
  usual. No KEEPALIVE frames: every answer arrived within about 30 to 150 ms,
  and no command waited for a touch. *(Seen.)*
- **Vendor commands:** `0xBE` and `0xBF` are CTAP2 command bytes in the
  vendor range (`0x40` to `0xBF`), each followed by a CBOR map. The answer is
  a status byte, then a CBOR map or nothing. Only status `00` was seen in
  the captures. *(Seen.)*
- **getInfo:** versions U2F_V2, FIDO_2_0, FIDO_2_1_PRE; options include
  `clientPin`; pinUvAuthProtocols `[1]`. The AAGUID is
  `361a3082-0278-4583-a16f-72a527f973e4`, which the FIDO metadata keyroost
  bundles lists as "eWBM eFA500 FIDO2 Authenticator". *(Seen.)*
- **Windows:** Windows lets only an administrator open a FIDO HID
  interface, so every `trustkey` command, and the app's TrustKey OTP tab, needs
  an administrator there.

### How keyroost recognizes a B210H

Both must hold: the USB IDs are `311F:4A2A`, and getInfo reports the AAGUID
above. getInfo is the first command keyroost sends; with any other AAGUID it
sends nothing further. Other eWBM or TrustKey models may report the same
AAGUID *(inferred, from the metadata entry's name)*, so the AAGUID alone is
not taken as a B210H, and keyroost doesn't rename that metadata entry.

## `0xBE`: device info

```
BE A1 01 <n>
```

No PIN, no touch. The answer map uses the key `n` that was asked for.
TrustKey Manager sends both reads right after getInfo. *(Seen.)*

| n | Answer | |
|---|---|---|
| 1 | `{1: text}`, the firmware version, `"202.21.137"` on the captured key: the same as the CTAPHID INIT version bytes | *Seen* |
| 2 | `{2: bytes}`, the key's serial: a CBOR **byte string** of 18 printable ASCII characters | *Seen* |

keyroost shows a serial of printable ASCII without spaces as text, and any
other bytes as uppercase hex. No other value of `n` was seen, and keyroost
sends none.

## `0xBF`: OTP management

### Outer map

Shaped like CTAP 2.1 authenticatorCredentialManagement. *(Seen.)*

| Key | Meaning |
|---|---|
| 1 | subCommand (uint) |
| 2 | subCommandParams (map). Left out for sub 6; an empty map (`A0`) for sub 1 and sub 2 |
| 3 | pinUvAuthProtocol, always 1 |
| 4 | pinUvAuthParam, 16 bytes |

TrustKey Manager writes the keys in the order **3, 1, 2, 4**, which is not
canonical CBOR, and keyroost writes them the same way. Whether the key also
takes canonical order is not known. *(Seen.)*

Every `0xBF` request carries a pinUvAuthParam, list and calculate included.
*(Seen.)* Whether the key answers any `0xBF` request without one is not
known.

### Subcommands

| Sub | keyroost's name | Params | Answer | |
|---|---|---|---|---|
| 1 | list-begin | `{}` | `{1: account, 2: count, 3: 50}`; key 1 left out when there are no accounts | *Seen* |
| 2 | list-next | `{}` | `{1: account}` | *Seen* |
| 3 | delete | `{1: slot}` | status only | *Seen* |
| 4 | add | `{1: slot, 2: name, 3: type, 4: algorithm, 5: period, 6: digits, 7: seed}` | status only | *Seen* |
| 5 | — | — | — | Never seen; keyroost doesn't send it |
| 6 | get-touch | none (no key 2) | `{5: slot or -1, 6: slot or -1}` | *Seen* |
| 7 | set-touch | `{11: slot or -1, 12: slot or -1}` | status only | *Seen* |
| 8 | calculate | `{1: slot, 8: Unix time, 9: 10}` | `{4: code}` | *Seen* |

Listing is list-begin, then one list-next for each further account: TrustKey
Manager sent list-next count − 1 times, and unlike credential management's
"next" it carries a pinUvAuthParam too. *(Seen.)* keyroost refuses a count
above 256 (slot indexes are one byte) rather than walk it.

Key 3 of list-begin stayed 50 with 0, 1 and 2 accounts on the key. *(Seen.)*
That it is the key's capacity, not the free slots, is *inferred*. keyroost
takes it as the capacity.

After every write, TrustKey Manager listed the accounts again and then sent
get-touch. *(Seen.)*

### The account map

The same map is the add request's params and each list answer's key 1, apart
from the seed.

| Key | Meaning | |
|---|---|---|
| 1 | Slot index, chosen by the host: 0 for the first account, 1 for the second. After slot 0 was deleted, the other account stayed in slot 1 | *Seen.* keyroost writes to the lowest free slot below the capacity |
| 2 | Name, a CBOR text string (`"TOTP Test"`, `"HOTP Test"`, `"TOTP 7 digits"`) | *Seen* |
| 3 | Type: 1 HOTP, 2 TOTP | *Verified*, by recomputing both codes |
| 4 | Algorithm: 1 HMAC-SHA-1 | *Verified.* 2 and 3 for SHA-256 and SHA-512 are *inferred* and never sent |
| 5 | Period in seconds: 30. Also sent and listed for HOTP accounts | *Verified* for TOTP |
| 6 | Digits: 6, 7 or 8, a plain uint (`06 06`, `06 07`, `06 08`) | *Verified* for TOTP. HOTP with 7 or 8 digits is *inferred*: the same field, and TrustKey Manager offers 6, 7 and 8 *(Reporter)* |
| 7 | Seed, as raw bytes (`4A` + 10 bytes in both captures). Add only: a list answer never carries it | *Verified* |

There is no counter field: an HOTP account starts at counter 0. *(Verified:
its first code is RFC 4226's for counter 0.)*

The add request for a 6-digit TOTP account, by offset in the message
(offset 0 is the command byte):

```
00     BF                 vendor command
01     A4                 map(4)
02-03  03 01              pinUvAuthProtocol = 1
04-05  01 04              subCommand = 4 (add)
06     02                 key 2: params
07     A7                 map(7)
08-09  01 00              slot 0
10-20  02 69 "TOTP Test"  name (text, 9 bytes)
21-22  03 02              type TOTP
23-24  04 01              SHA-1
25-27  05 18 1E           period 30
28-29  06 06              digits 6
30-31  07 4A              seed: byte string, 10 bytes
32-41  48 65 6C 6C 6F 21 DE AD BE EF
42-43  04 50              pinUvAuthParam: byte string, 16 bytes
44-59  <16 bytes>
```

*(Seen.)* The HOTP add has the same layout with slot 1 and type 1. A 7- or
8-digit add differs only in the name, the slot and the digits byte. The seed
bytes are in the request as they are, with no further encoding.

### Code calculation

```
BF A4 03 01 01 08 02 A3 01 <slot> 08 1A <Unix time, 4 bytes> 09 0A 04 50 <16 bytes>
```

- Key 8 is the current Unix time in seconds, not a TOTP step. The key
  works out `floor(t / period)` itself. *(Verified: RFC 6238 with HMAC-SHA-1
  over that step gives the code the key returned, for 6, 7 and 8 digits.)*
- Key 9 was 10 on every calculate, for 6, 7 and 8 digits and for HOTP.
  *(Seen.)* What it means is not known: it is neither the period nor the
  digit count. keyroost sends 10, as captured.
- The answer is `{4: uint}`, the code already reduced modulo 10^digits.
  The host pads it with leading zeros to the account's digits. *(Verified.)*
- An HOTP account gets the same request, time included. Its first code was
  RFC 4226's for counter 0, with an 8-byte counter. *(Verified.)* The key
  keeps the counter. That it moves the counter on after each calculate is
  *inferred*: only one HOTP code was read.
- No touch was needed. *(Seen.)*

Because the key computes a TOTP code for the time it is sent, keyroost takes
the code's 30-second window from that time, as it does for its other OTP
code commands.

### Touch assignments (Configure Touch)

TrustKey Manager's "Configure Touch", which it offers on HOTP accounts only,
picks the account whose code a "Short Touch" of the key types. *(Reporter.)*

| Read (sub 6) | Write (sub 7) | Meaning | |
|---|---|---|---|
| key 5 | key 11 | The slot on Short Touch, or -1 when none | *Seen*, with the meaning from the *Reporter*: writing 11 = 1 (the HOTP account's slot) made the next read answer 5 = 1; writing 11 = -1 cleared it |
| key 6 | key 12 | Not known. Same shape, and -1 throughout both captures | *Seen* |

```
set:    BF A4 03 01 01 07 02 A2 0B 01 0C 20 04 50 <16 bytes>   {11: 1, 12: -1}
clear:  BF A4 03 01 01 07 02 A2 0B 20 0C 20 04 50 <16 bytes>   {11: -1, 12: -1}
read:   BF A3 03 01 01 06 04 50 <16 bytes>                     no key 2
answer: 00 A2 05 01 06 20                                       {5: 1, 6: -1}
```

*(Seen.)* TrustKey Manager read sub 6 before each sub 7 and wrote both keys
each time, key 12 as the -1 it had read.

- One account per touch type for the whole key: the value is one slot, not a
  per-account flag. *(Inferred, from the shape; only one assignment was
  made.)*
- Whether the key takes a TOTP slot in key 11, and what it does when the
  account on Short Touch is deleted, are not known.

keyroost (`trustkey button set` / `clear`, the app's "Configure
HID-HOTP…") writes only the two forms seen: `{11: <HOTP slot>, 12: -1}` and
`{11: -1, 12: -1}`, each right after a sub 6 read. When that read answers key
6 ≠ -1, set by something else, keyroost writes nothing, since writing key 12 as
-1 would clear it. It puts only HOTP accounts on Short Touch.

## PIN and the pinUvAuthParam

- The key offers PIN protocol 1 only. TrustKey Manager asks for a token with
  clientPIN getKeyAgreement and then the legacy getPinToken (subCommand 5,
  a 16-byte pinHashEnc), not getPinUvAuthTokenUsingPinWithPermissions.
  *(Seen.)* keyroost does the same, with the key's FIDO2 PIN.
- One token served every later `0xBF` request in a session. *(Seen.)*
- `0xBE` needs no PIN; every `0xBF` subcommand carries a pinUvAuthParam.
  *(Seen.)* A key with no FIDO2 PIN set can't get a token, so keyroost
  sends no `0xBF` command to it and says a PIN is needed.
- TrustKey Manager also sent a prototype bioEnrollment (`0x40`) with
  subcommand `0xF0`, which listed a fingerprint template. *(Seen.)* keyroost
  doesn't send it.

The pinUvAuthParam is 16 bytes, consistent with PIN protocol 1: the first 16
bytes of HMAC-SHA-256 keyed with the token. *(Seen: the length.)* Identical
requests in a session carried identical values, and list-begin and list-next
with the same empty params carried different ones, so the subcommand is part
of the input. *(Seen.)* The input itself could not be checked from the
captures: the token crosses the wire only encrypted under the session's ECDH
key, whose host half isn't in a capture.

### What the probe showed

A run of `keyroostctl trustkey probe` on a B210H, each request signed with a
fresh token from the key's FIDO2 PIN: *(Tested.)*

- **Control:** the key's credential management getCredsMetadata (preview
  `0x41`), signed the standard way over the subcommand byte `01`, was
  accepted. The PIN token and the HMAC are as above.
- **list-begin** (params `{}`, sent as `A0`): signed over the subcommand byte
  alone, `01`, it was accepted. Every other input tried was refused with `33`:
  `01 A0` (the subcommand, then the params' CBOR), `A0` alone, `BF 01 A0`,
  32 bytes of `FF` then `BF 01 A0` (authenticatorConfig's layout), 32 zero
  bytes then `01 A0`, and the request map without key 4, with and without
  `BF` before it.

So for a request with empty params the input is

```
subCommand
```

That run can't tell two rules apart, because list-begin's params are empty:

- the input is the subcommand alone, always; or
- the input is `subCommand || CBOR(subCommandParams)`, with an empty map
  counted as no params (credential management leaves absent params out of
  its input the same way).

Both give the same bytes for list-begin, list-next (`{}`) and get-touch (no
params). They differ for delete, add, set-touch and calculate, whose params
are not empty. A second run settled it on calculate (read-only, for the
key's first TOTP account; its code is never shown):

- **calculate** signed over the subcommand byte alone, `08`: refused with
  `33`.
- **calculate** signed over `08` then the params' CBOR: accepted.

So the input is

```
subCommand || CBOR(subCommandParams)     (nothing after subCommand when the
                                          params are absent or an empty map)
```

the same as credential management's, with an empty map counted as no
params. *(Tested on every subcommand keyroost sends: list-begin, list-next,
get-touch and calculate, and add, delete and set-touch in a `--debug` run of
the regular commands.)* The choice lives in one place,
`keyroost_ctap::trustkey::auth_message`.

The probe still tries both forms on list-begin and, for a key with a TOTP
account, on calculate. It sends no calculate to a key without a TOTP account,
since a calculate may move an HOTP account's counter.

### When the key refuses the signature

keyroost sends one form per request and retries nothing. A key that refuses it
answers `33` (`CTAP2_ERR_PIN_AUTH_INVALID`), which keyroost reports as its
TrustKey request being refused, and asks you to repeat the step with
`keyroostctl --debug trustkey …`, then run `keyroostctl --debug trustkey
probe`, and share both outputs. With `--debug`, every `0xBF` exchange
adds one line naming the subcommand, the input form (`sub` for the subcommand
alone, `sub||cbor(params)` for the subcommand and the params' CBOR) and the
status byte, for example

```
! trustkey              otp list-begin auth sub -> status 0x00
```

The `0xBF` request and answer bytes themselves are left out of the trace,
since they carry account names, seeds and codes.

## Status bytes

| Status | Meaning | |
|---|---|---|
| `00` | Success | *Seen* |
| `33` | `CTAP2_ERR_PIN_AUTH_INVALID`: the pinUvAuthParam was refused | CTAP 2.1's meaning. *Tested*: the answer to list-begin signed over an input the key doesn't take |

Any other status is shown as the CTAP error it names.

## Limits

| | Value | |
|---|---|---|
| Accounts | 50 | Key 3 of list-begin *(Seen)*; that it is the capacity is *Inferred* |
| Types | TOTP, HOTP | *Verified* |
| Algorithm | SHA-1 | *Verified*; the only one TrustKey Manager offers *(Reporter)* |
| Digits | 6, 7 or 8 | *Verified* for TOTP; the only ones TrustKey Manager offers *(Reporter)* |
| TOTP period | 30 seconds | *Verified*; the only one TrustKey Manager offers *(Reporter)* |
| HOTP counter | starts at 0 | *Verified* |
| Name | up to 64 bytes | keyroost's choice; the captured names are up to 13 characters and no limit was seen. keyroost names an account `app:account`, or the account alone; TrustKey Manager's names have no app part |
| Seed | up to 64 bytes | keyroost's choice (SHA-1's HMAC block size); the captured seed is 10 bytes |

keyroost refuses any other algorithm, digit count or period before it opens
the key, with `TrustKey keys: only SHA-1, 6 to 8 digits, 30-second TOTP
confirmed so far`.

## Not implemented

Left out until seen:

- Subcommand 5 (TrustKey Manager has no rename or edit *(Reporter)*, so it
  was never captured).
- Any key 12 value other than -1, and any write while key 6 is set.
- Other parameters: SHA-256 or SHA-512, other periods, other digit counts,
  an HOTP starting counter, a touch-required flag.
- Resetting the OTP accounts: no command for it was seen. What a FIDO2 reset
  does to them is not known.
- `0xBE` values other than 1 and 2, and the `0x40` fingerprint listing.
