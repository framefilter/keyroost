# keyroost-winwebauthn

Helper for keyroost's **non-admin FIDO2 tab** on Windows, plus the CLI's
console and terminal guards for showing a password (Windows and Unix). The
Windows code can't be compiled or run off-Windows; CI builds and tests it on
Windows.

## Scope (deliberately small)

keyroost needs admin to manage a FIDO key directly on Windows (the FIDO-HID
interface is gated since Win10 1903). When keyroost is not elevated, this crate
provides just enough for an informational tab:

- `detect_fido_keys()` / `fido_key_present()` — detect a FIDO key WITHOUT admin,
  via the HID usage page `0xF1D0` (no FIDO interface is opened).
- `open_windows_security_key_settings()` — open Windows' built-in Settings >
  Accounts > Sign-in options > Security Key page, which does PIN / reset /
  biometrics WITHOUT admin (Settings is itself the privileged component).

It also holds the console and terminal FFI the CLI needs while
`fido vault entry show --reveal` shows a password (the CLI forbids `unsafe`):
`console_vt()` turns on VT processing in the classic Windows console, and
`erase_on_interrupt()` erases the password if the user presses Ctrl+C (a
console control handler on Windows; a SIGINT/SIGTERM handler on Unix, in
`src/unix.rs`, over `libc`).

No passkey enumeration, no PIN/reset via API. The `webauthn.dll` API
was investigated and proved a dead end for **external** keys: its credential
list/delete only cover Windows Hello / TPM credentials, and it has no PIN or
reset function at all. So the design is: detect + inform + link out to Windows.

## The tab (non-admin Windows, FIDO key detected)

> Managing this security key's FIDO2 settings (PIN, passkeys, reset,
> fingerprints) requires administrator rights, or you can use Windows' built-in
> security-key management.

with two buttons: **Open Windows security-key settings** →
`open_windows_security_key_settings()`, and **Restart as administrator** →
`relaunch_as_admin()` (restarts keyroost elevated, after Windows' own prompt,
for full FIDO2 management in the app).

## Verify on Windows

```
cargo run -p keyroost-winwebauthn --example probe
cargo run -p keyroost-winwebauthn --example probe -- --open-settings
```

Expect the probe to list your Token2 key, and `--open-settings` to open the
Windows security-key page. Risky FFI spots are marked `VERIFY:` in `src/sys.rs`
(the SetupAPI detail `cbSize`, the HID open flags, the usage-page read).

## Status

- Non-Windows: the Windows entry points are inert; the Unix Ctrl+C erase is
  built and tested on Linux.
- Windows path: built, linted and tested in CI on a Windows runner; the FFI was
  reviewed against Microsoft's documentation.
