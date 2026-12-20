//! Reading one key for the compatibility report. Every part is bounded, and
//! every read is one keyroost already makes in `list` or an `info` command:
//! nothing here sends a command those don't.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use keyroost_hid::{same_usb_device, HidDevice, UsbDeviceKey, UsbSmartCard};

use super::facts::{
    CanoKeyFacts, FeitianOtpFacts, FidoFacts, KeyFacts, MoltoFacts, OathFacts, OpenPgpFacts,
    PartOutcome, PivFacts, ProgFacts, TrustKeyOtpFacts, UsbFacts, YubiKeyOtpFacts,
};
use super::redact::{sanitize_text, KnownSerials, SerialPart};
use super::render::{hid_caps_text, render_key};
use crate::{Caps, Device, DeviceKind};

/// How long the report waits for each part before saying it did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// One part of one key (FIDO2, OATH, PIV, …).
    pub part: Duration,
    /// The operating-system lookup.
    pub os: Duration,
    /// Listing the connected keys before any is read (`doctor --report`).
    pub listing: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            part: Duration::from_secs(8),
            os: Duration::from_secs(3),
            listing: Duration::from_secs(30),
        }
    }
}

/// Reads shared by every key of one report, each made at most once, and the
/// serials known across the report. Clones share the same reads. When the
/// first key's read is still running, a later key's waits for it, within
/// that key's own budget.
#[derive(Clone, Default)]
pub struct SharedReads {
    /// Every YubiKey reader's serial: reading it connects to each YubiKey
    /// reader, so one report reads it once, not once per key.
    yubikey_ccid: Arc<OnceLock<Result<Vec<keyroost_transport::YubiKeyCcid>, String>>>,
    /// The serials of every connected key and reader name
    /// ([`known_serials`]): each key's section shortens them too, so a text
    /// that names another key (a shared read's error) is cleaned as well.
    known: KnownSerials,
}

impl SharedReads {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads for one report whose keys and readers know `known`.
    pub fn with_known(known: KnownSerials) -> Self {
        Self {
            known,
            ..Self::default()
        }
    }

    /// The YubiKey readers and their serials, read on first use.
    fn yubikey_ccid(&self) -> Result<Vec<keyroost_transport::YubiKeyCcid>, String> {
        self.yubikey_ccid_with(|| keyroost_transport::yubikey_ccid_serials().map_err(err))
    }

    /// [`Self::yubikey_ccid`] with the read given. A failed read is kept
    /// too, so a later key doesn't try again.
    fn yubikey_ccid_with(
        &self,
        read: impl FnOnce() -> Result<Vec<keyroost_transport::YubiKeyCcid>, String>,
    ) -> Result<Vec<keyroost_transport::YubiKeyCcid>, String> {
        self.yubikey_ccid.get_or_init(read).clone()
    }
}

/// What a part that panicked says.
const STOPPED: &str = "the read stopped unexpectedly";
/// What a reader part says when an earlier one on its reader timed out.
const EARLIER_UNFINISHED: &str = "an earlier read on this reader did not finish";

/// Run one part on a thread of its own and wait for it at most `budget`.
/// A part that doesn't answer in time is left to finish on its own; its
/// answer is dropped. A part that panics reads as failed.
pub fn run_part<T: Send + 'static>(
    budget: Duration,
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> PartOutcome<T> {
    let (tx, rx) = mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("keyroost-report-part".into())
        .spawn(move || {
            // The receiver may be gone (the wait ended): nothing to tell.
            let _ = tx.send(f());
        });
    if let Err(e) = spawned {
        return PartOutcome::Failed(format!("could not start the read: {e}"));
    }
    match rx.recv_timeout(budget) {
        Ok(Ok(v)) => PartOutcome::Done(v),
        Ok(Err(e)) => PartOutcome::Failed(e),
        Err(RecvTimeoutError::Timeout) => PartOutcome::TimedOut(budget),
        // The sender dropped without sending: the part panicked.
        Err(RecvTimeoutError::Disconnected) => PartOutcome::Failed(STOPPED.to_string()),
    }
}

/// One reader part: its label and the read.
pub(crate) type ReaderPart<T> = (&'static str, Box<dyn FnOnce() -> Result<T, String> + Send>);

/// The reads that touch one reader, run one at a time, each bounded by
/// `budget`. Once one times out it may still hold the reader, so every
/// later one is skipped without running.
pub(crate) struct ReaderSequence {
    budget: Duration,
    stuck: bool,
}

impl ReaderSequence {
    pub(crate) fn new(budget: Duration) -> Self {
        Self {
            budget,
            stuck: false,
        }
    }

    /// Run one read in the sequence.
    pub(crate) fn run<T: Send + 'static>(
        &mut self,
        f: impl FnOnce() -> Result<T, String> + Send + 'static,
    ) -> PartOutcome<T> {
        if self.stuck {
            return PartOutcome::Skipped(EARLIER_UNFINISHED);
        }
        let outcome = run_part(self.budget, f);
        self.stuck = matches!(outcome, PartOutcome::TimedOut(_));
        outcome
    }

    /// Whether a read in this sequence timed out (later ones are skipped).
    pub(crate) fn stuck(&self) -> bool {
        self.stuck
    }

    /// Run `parts` in order, labels kept.
    pub(crate) fn run_all<T: Send + 'static>(
        &mut self,
        parts: Vec<ReaderPart<T>>,
    ) -> Vec<(&'static str, PartOutcome<T>)> {
        parts
            .into_iter()
            .map(|(label, f)| (label, self.run(f)))
            .collect()
    }
}

/// The report's top lines: what it is, the program and the operating system.
pub struct ReportHeader {
    /// `keyroostctl` or `keyroost`.
    pub program: &'static str,
    pub version: &'static str,
}

/// The header lines, without a trailing newline.
pub fn header_text(h: &ReportHeader, budget: &Budget) -> String {
    format!(
        "keyroost compatibility report\nProgram: {} {}\n{}",
        h.program,
        h.version,
        os_description(budget)
    )
}

/// The report for one key, header first: what the app copies. `connected`
/// is every key the app lists and `readers` the PC/SC reader names: their
/// serials are shortened in this key's section too.
pub fn key_report(
    dev: &Device,
    connected: &[Device],
    readers: &[String],
    h: &ReportHeader,
) -> String {
    let budget = Budget::default();
    let shared = SharedReads::with_known(known_serials(connected, readers));
    format!(
        "{}\n\n{}",
        header_text(h, &budget),
        key_section(dev, None, &budget, &shared)
    )
}

/// The report section for one key (`number` is its number in `list`).
/// Every key of one report gets the same `shared`.
pub fn key_section(
    dev: &Device,
    number: Option<usize>,
    budget: &Budget,
    shared: &SharedReads,
) -> String {
    render_key(&collect_key(dev, number, budget, shared))
}

/// The `OS:` line: `OS: {name} {version} ({arch})`, then ` · {packaging}`
/// for a Flatpak or AppImage build. An empty name or version is left out.
pub(crate) fn os_line(name: &str, version: &str, arch: &str, packaging: Option<&str>) -> String {
    let arch = format!("({arch})");
    let words: Vec<&str> = [name.trim(), version.trim(), &arch]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let mut line = format!("OS: {}", words.join(" "));
    if let Some(p) = packaging {
        line.push_str(" \u{b7} ");
        line.push_str(p);
    }
    sanitize_text(&line)
}

/// This computer's `OS:` line, the lookup bounded by `budget.os`. Falls
/// back to the platform's family name when the lookup gives nothing.
pub fn os_description(budget: &Budget) -> String {
    let arch = std::env::consts::ARCH;
    match run_part(budget.os, || Ok(os_name_version())) {
        PartOutcome::Done(Some((name, version, packaging))) => {
            os_line(&name, &version, arch, packaging)
        }
        _ => os_line(std::env::consts::OS, "", arch, None),
    }
}

/// The OS name, version and packaging (Flatpak, AppImage) on Linux, from
/// os-release: the host's file inside a Flatpak, else `/etc/os-release`.
#[cfg(target_os = "linux")]
fn os_name_version() -> Option<(String, String, Option<&'static str>)> {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let text = pick_os_release(
        read("/run/host/os-release").as_deref(),
        read("/etc/os-release").as_deref(),
    )?;
    let (name, version) = os_release_name_version(&text)?;
    let packaging = if Path::new("/.flatpak-info").exists() {
        Some("Flatpak")
    } else if std::env::var_os("APPIMAGE").is_some() {
        Some("AppImage")
    } else {
        None
    };
    Some((name, version, packaging))
}

/// `macOS {version}` from `sw_vers -productVersion`.
#[cfg(target_os = "macos")]
fn os_name_version() -> Option<(String, String, Option<&'static str>)> {
    let out = std::process::Command::new("sw_vers")
        .arg("-productVersion")
        .output()
        .ok()?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!version.is_empty()).then(|| ("macOS".to_string(), version, None))
}

/// `Windows {version}` from `cmd /C ver`, run without a console window.
#[cfg(windows)]
fn os_name_version() -> Option<(String, String, Option<&'static str>)> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    let name = parse_windows_ver(&String::from_utf8_lossy(&out.stdout))?;
    Some((name, String::new(), None))
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn os_name_version() -> Option<(String, String, Option<&'static str>)> {
    None
}

/// Which os-release text to read: the host's (seen from inside a Flatpak)
/// when there is one, else this system's.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn pick_os_release(host: Option<&str>, etc: Option<&str>) -> Option<String> {
    host.or(etc).map(str::to_owned)
}

/// One os-release value, quotes stripped; `None` when missing or empty.
fn os_release_value(text: &str, key: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let value = line.trim().strip_prefix(key)?.strip_prefix('=')?.trim();
        let value = value
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .or_else(|| value.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
            .unwrap_or(value)
            .trim();
        (!value.is_empty()).then(|| value.to_string())
    })
}

/// os-release's `PRETTY_NAME`, quotes stripped.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_os_release(text: &str) -> Option<String> {
    os_release_value(text, "PRETTY_NAME")
}

/// The name and version for [`os_line`]: `NAME` and `VERSION_ID` when both
/// are there (`Example Linux`, `1.0`); else `PRETTY_NAME`, else `NAME`,
/// with no version (a rolling release has none).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn os_release_name_version(text: &str) -> Option<(String, String)> {
    let name = os_release_value(text, "NAME");
    match (name, os_release_value(text, "VERSION_ID")) {
        (Some(name), Some(version)) => Some((name, version)),
        (name, None) | (name, Some(_)) => {
            parse_os_release(text).or(name).map(|n| (n, String::new()))
        }
    }
}

/// `Windows 10.0.22631.4602` from `cmd /C ver`'s
/// `Microsoft Windows [Version 10.0.22631.4602]`.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn parse_windows_ver(text: &str) -> Option<String> {
    let (_, rest) = text.split_once("[Version ")?;
    let (version, _) = rest.split_once(']')?;
    let version = version.trim();
    (!version.is_empty()).then(|| format!("Windows {version}"))
}

/// `list --json`'s word for a row's kind.
fn kind_word(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Key => "key",
        DeviceKind::Token => "token",
        DeviceKind::ProgToken => "prog-token",
    }
}

/// The serials compared for "match/differ": the USB serial of the FIDO node
/// (`hid_serial`; else the row's FIDO-side serial), then the card parts'.
/// None for a Molto2 or a programmable token: their serials come from one
/// place each, with nothing to compare.
fn serial_parts(dev: &Device, hid_serial: Option<&str>, card: Vec<SerialPart>) -> Vec<SerialPart> {
    if matches!(dev.kind, DeviceKind::Token | DeviceKind::ProgToken) {
        return Vec::new();
    }
    let nonempty = |s: &str| !s.trim().is_empty();
    let usb = match hid_serial.filter(|s| nonempty(s)) {
        Some(s) => Some(SerialPart {
            label: "USB",
            value: s.to_string(),
        }),
        None => dev
            .hid_serial
            .as_deref()
            .filter(|s| nonempty(s))
            .map(|s| SerialPart {
                label: "FIDO",
                value: s.to_string(),
            }),
    };
    usb.into_iter().chain(card).collect()
}

/// The serials `list` knows for `dev`: its own, the HID one, a former
/// one, and the one its reader name carries.
fn device_serials(dev: &Device) -> Vec<String> {
    [
        Some(dev.serial.clone()),
        dev.hid_serial.clone(),
        dev.former_serial.clone(),
        dev.reader.as_deref().and_then(reader_name_serial),
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.trim().is_empty())
    .collect()
}

/// Every serial of `devices` and the serials in the `readers`' names, for
/// text printed before any key is read (the environment check): a serial
/// there is shortened as it is in that key's own section.
pub fn known_serials(devices: &[Device], readers: &[String]) -> KnownSerials {
    let mut known = KnownSerials::new();
    let from_readers = readers.iter().filter_map(|r| reader_name_serial(r));
    let key_serials = devices.iter().filter_map(|d| d.key_serial.clone());
    for s in devices
        .iter()
        .flat_map(device_serials)
        .chain(from_readers)
        .chain(key_serials)
    {
        known.add(&s);
    }
    known
}

/// The serial a reader name carries in parentheses (`… (0123456789) 00 00`),
/// when that text has a digit in it and eight characters or more: a word
/// such as `(CCID)` is no serial, and neither is the `(0024)` of a Token2
/// PIN+'s `TOKEN2 FIDO2 Security Key(0024) 0`, its USB product ID. A
/// Molto2's reader-name serial has 16.
fn reader_name_serial(reader: &str) -> Option<String> {
    crate::molto_reader_serial(reader)
        .filter(|s| s.chars().any(|c| c.is_ascii_digit()) && s.chars().count() >= 8)
        .map(str::to_owned)
}

/// Whether the report may ask for the reader's USB device. On Windows that
/// reads the device tree and opens no connection; on Linux it connects
/// (sending nothing), so a Molto2 or a programmable token, connected only
/// by its own session, is left alone. Elsewhere the answer can't be
/// matched to anything, so it isn't asked.
fn reader_usb_read_allowed(kind: DeviceKind) -> bool {
    cfg!(windows) || (cfg!(target_os = "linux") && kind == DeviceKind::Key)
}

/// `(VID, PID)` from a Windows USB device instance ID
/// (`USB\VID_1234&PID_5678\…`).
fn vid_pid_from_instance_id(id: &str) -> Option<(u16, u16)> {
    let hex4 = |tag: &str| {
        let at = id.to_ascii_uppercase().find(tag)? + tag.len();
        u16::from_str_radix(id.get(at..at + 4)?, 16).ok()
    };
    Some((hex4("VID_")?, hex4("PID_")?))
}

/// What the USB part found.
struct UsbRead {
    facts: UsbFacts,
    /// The FIDO node's USB serial.
    fido_serial: Option<String>,
    /// The serial of every HID node matched to this key.
    node_serials: Vec<String>,
}

/// The key's USB side from HID enumeration (`nodes`), with nothing sent.
/// `reader_key` is the reader's USB device, for a key with no FIDO node;
/// `cards` the USB devices with a smart-card interface. A keyboard node is
/// the key's when it sits on the same USB device as the FIDO node (or the
/// reader), or carries one of the key's `serials`.
fn usb_read(
    nodes: &[HidDevice],
    hid_path: Option<&Path>,
    reader_key: Option<UsbDeviceKey>,
    cards: &[UsbSmartCard],
    serials: &[String],
    ccid: bool,
) -> UsbRead {
    let fido = hid_path.and_then(|p| nodes.iter().find(|d| d.path == p));
    let anchor = fido.and_then(|d| d.usb_device.clone()).or(reader_key);
    let keyboards: Vec<&HidDevice> = nodes
        .iter()
        .filter(|d| d.usage_page == 0x01 && d.usage == 0x06)
        .filter(|d| {
            same_usb_device(d.usb_device.as_ref(), anchor.as_ref())
                || d.serial_number.as_deref().is_some_and(|s| {
                    !s.trim().is_empty() && serials.iter().any(|k| k.eq_ignore_ascii_case(s))
                })
        })
        .collect();
    let card = anchor
        .as_ref()
        .and_then(|a| cards.iter().find(|c| &c.usb_device == a));
    let nonempty = |s: &str| (!s.trim().is_empty()).then(|| s.to_string());
    let (vid_pid, product) = if let Some(d) = fido {
        (Some((d.vendor_id, d.product_id)), nonempty(&d.product_name))
    } else if let Some(c) = card {
        (Some((c.vendor_id, c.product_id)), nonempty(&c.product_name))
    } else if let Some(ids) = match &anchor {
        Some(UsbDeviceKey::WinNode(id)) => vid_pid_from_instance_id(id),
        _ => None,
    } {
        (Some(ids), None)
    } else if let Some(d) = keyboards.first() {
        (Some((d.vendor_id, d.product_id)), nonempty(&d.product_name))
    } else {
        (None, None)
    };
    let keyboard_hid = if !keyboards.is_empty() {
        Some(true)
    } else if anchor.is_some() {
        Some(false)
    } else {
        None
    };
    let node_serials = fido
        .into_iter()
        .chain(keyboards.iter().copied())
        .filter_map(|d| d.serial_number.clone())
        .collect();
    UsbRead {
        facts: UsbFacts {
            vid_pid,
            product,
            fido_hid: hid_path.is_some(),
            keyboard_hid,
            ccid,
        },
        fido_serial: fido.and_then(|d| d.serial_number.clone()),
        node_serials,
    }
}

/// What one reader part read.
enum Read {
    Fido(FidoFacts),
    Atr(Vec<u8>),
    /// The YubiKey management serial, when it was read.
    YubiKeyOtp(Option<String>),
    Oath(OathFacts),
    /// The facts, and the AID's serial bytes as hex.
    OpenPgp(OpenPgpFacts, Vec<String>),
    Piv(PivFacts, Option<u128>),
    FeitianOtp(FeitianOtpFacts),
    CanoKey(CanoKeyFacts),
    /// The facts and the card's ATR.
    Molto(MoltoFacts, Option<Vec<u8>>),
    Prog(ProgFacts),
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// An error's text with the HID `path` it names left out: a HID path names
/// the device it opens (on Windows, its instance ID).
fn without_path(e: impl std::fmt::Display, path: &Path) -> String {
    e.to_string()
        .replace(&path.display().to_string(), "the key's HID device")
}

/// The FIDO2 part over HID, as `fido info` reads it: one open for INIT and
/// getInfo (when the key speaks CBOR), closed, then the firmware, which may
/// open the key again.
fn fido_hid(
    path: PathBuf,
    serial: Option<String>,
    reader: Option<String>,
) -> Result<FidoFacts, String> {
    let hide = |e: &dyn std::fmt::Display| without_path(e, &path);
    let (mut dev, init) = keyroost_ctap::CtapHidDevice::open(&path).map_err(|e| hide(&e))?;
    let info = if init.supports_cbor() {
        Some(keyroost_ctap::get_info(&mut dev).map_err(|e| hide(&e))?)
    } else {
        None
    };
    drop(dev);
    let version = (init.device_major, init.device_minor, init.device_build);
    let firmware =
        crate::firmware::key_firmware(&path, version, serial.as_deref(), reader.as_deref(), false);
    Ok(FidoFacts {
        firmware,
        hid_caps: Some(hid_caps_text(&init)),
        info,
    })
}

/// The Feitian OTP applet's version, opened as `ftotp` opens it: through the
/// reader when there is one, else (or when that fails) through FIDO HID.
fn feitian(reader: Option<String>, path: Option<PathBuf>) -> Result<FeitianOtpFacts, String> {
    use keyroost_transport::FeitianOtpSession;
    let session = match (reader.as_deref(), path.as_deref()) {
        (Some(r), None) => FeitianOtpSession::open(r).map_err(err)?,
        (Some(r), Some(p)) => match FeitianOtpSession::open(r) {
            Ok(s) => s,
            Err(card) => FeitianOtpSession::open_hid(p).map_err(|hid| {
                let both = keyroost_transport::TransportError::FeitianOtpBothFailed {
                    reader: Box::new(card),
                    hid: Box::new(hid),
                };
                without_path(both, p)
            })?,
        },
        (None, Some(p)) => FeitianOtpSession::open_hid(p).map_err(|e| without_path(e, p))?,
        (None, None) => return Err("no interface to reach it over".into()),
    };
    Ok(FeitianOtpFacts {
        version: session.version(),
    })
}

/// The TrustKey B210H's OTP part, read as `trustkey info` reads it:
/// getInfo (the session goes no further unless the AAGUID is the B210H's),
/// then the `0xBE` firmware and serial reads. No PIN, no `0xBF` command.
fn trustkey(path: PathBuf) -> Result<TrustKeyOtpFacts, String> {
    let mut session =
        keyroost_transport::TrustKeySession::open(&path).map_err(|e| without_path(e, &path))?;
    Ok(TrustKeyOtpFacts {
        firmware: session
            .firmware_version()
            .map_err(|e| without_path(e, &path)),
        serial: session.serial().map_err(|e| without_path(e, &path)),
    })
}

/// The PIV part: what the applet says it is (the identity `piv info`
/// starts with) and the management key's algorithm. The latter is GET
/// METADATA, which `piv info` sends per slot and management-key
/// authentication sends for the management key, sent only to a card that
/// gets GET METADATA at all ([`piv_mgmt_key_algorithm`]). No PIN, and no
/// read of the card's state: no retries, CHUID or slots.
fn piv(reader: &str) -> Result<(PivFacts, Option<u128>), String> {
    keyroost_transport::PivSession::with_transaction(reader, |s| {
        let id = s.applet_identity();
        let sends = s.sends_metadata();
        let mgmt = piv_mgmt_key_algorithm(sends, || s.reported_management_key_algorithm());
        let facts = PivFacts::from_identity(&id, mgmt);
        Ok::<_, keyroost_transport::TransportError>((facts, id.serial))
    })
    .map_err(err)
}

/// The management key's algorithm, read only when `sends` (the card gets
/// GET METADATA at all); not read otherwise.
fn piv_mgmt_key_algorithm<M>(sends: bool, read: impl FnOnce() -> Option<M>) -> Option<M> {
    if sends {
        read()
    } else {
        None
    }
}

/// Run `read` on the open session `s`, then end it with `leave`, whatever
/// the read answered. For a Molto2 or a programmable token, `leave` closes
/// without resetting the card: the app may hold its own, authenticated,
/// session on the same token while its report is read, and a reset would
/// end that one too. A read that times out is left to finish on its own
/// thread, and still ends here.
fn read_then_leave<S, T>(
    mut s: S,
    read: impl FnOnce(&mut S) -> Result<T, String>,
    leave: impl FnOnce(S),
) -> Result<T, String> {
    let out = read(&mut s);
    leave(s);
    out
}

/// The OpenPGP part: the status read `openpgp info` makes. Returns the
/// serials read too, for redaction.
fn openpgp(reader: &str) -> Result<(OpenPgpFacts, Vec<String>), String> {
    let mut s = keyroost_transport::OpenPgpSession::open(reader).map_err(err)?;
    let st = s.status().map_err(err)?;
    let mut serials: Vec<String> = [st.serial_text(), st.serial_text_long()]
        .into_iter()
        .flatten()
        .collect();
    if let Some(b) = st.aid.get(10..14) {
        serials.push(b.iter().map(|x| format!("{x:02X}")).collect());
    }
    Ok((OpenPgpFacts::from_status(&st), serials))
}

/// What the report knows of `dev` before reading it: the row's own facts,
/// and as known serials the report's (`shared`) and the row's.
fn facts_before_reading(dev: &Device, number: Option<usize>, shared: &SharedReads) -> KeyFacts {
    let mut kf = KeyFacts {
        number,
        vendor: dev.vendor.clone(),
        model: dev.model.clone(),
        kind: kind_word(dev.kind),
        firmware: dev.firmware.clone(),
        reader: dev.reader.clone(),
        ..Default::default()
    };
    kf.known.extend(&shared.known);
    for s in &device_serials(dev) {
        kf.known.add(s);
    }
    // A key's own serial shown beside its row's (a B210H's): known, never
    // compared.
    if let Some(s) = &dev.key_serial {
        kf.known.add(s);
    }
    let set = |s: &&str| !s.trim().is_empty();
    if let (Some(old), Some(now)) = (
        dev.former_serial.as_deref().filter(set),
        Some(dev.serial.as_str()).filter(set),
    ) {
        kf.serial_alias = Some((old.to_string(), now.to_string()));
    }
    kf
}

/// Read every part of `dev` the report covers, each bounded by
/// `budget.part`. The parts on its reader run one at a time, in a fixed
/// order. Never reads or shows the key's name (`Device::name`). Reads in
/// `shared` are made once for all the keys that get it.
pub fn collect_key(
    dev: &Device,
    number: Option<usize>,
    budget: &Budget,
    shared: &SharedReads,
) -> KeyFacts {
    let mut kf = facts_before_reading(dev, number, shared);
    let reader = dev.reader.clone();
    let hid_path = dev.hid_path.clone();
    let row_serials = device_serials(dev);

    // Everything that touches the reader runs in one sequence, so a read
    // that stops answering there skips the rest.
    let mut seq = ReaderSequence::new(budget.part);

    // USB: HID enumeration reads the system's device list, nothing sent.
    let nodes = match run_part(budget.part, || keyroost_hid::enumerate().map_err(err)) {
        PartOutcome::Done(nodes) => Some(nodes),
        _ => None,
    };
    let has_node = hid_path
        .as_deref()
        .is_some_and(|p| nodes.iter().flatten().any(|d| d.path == p));
    // A key with no FIDO node: its reader's USB device, for VID:PID.
    let (reader_key, cards) = match reader.clone() {
        Some(r) if !has_node && reader_usb_read_allowed(dev.kind) => {
            match seq.run(move || {
                let key = keyroost_transport::reader_usb_device(&r);
                let cards = if key.is_some() {
                    keyroost_hid::usb_smart_cards()
                } else {
                    Vec::new()
                };
                Ok((key, cards))
            }) {
                PartOutcome::Done(found) => found,
                _ => (None, Vec::new()),
            }
        }
        _ => (None, Vec::new()),
    };
    let usb = usb_read(
        nodes.as_deref().unwrap_or_default(),
        hid_path.as_deref(),
        reader_key,
        &cards,
        &row_serials,
        reader.is_some(),
    );
    for s in &usb.node_serials {
        kf.known.add(s);
    }
    let fido_serial = usb.fido_serial;
    kf.usb = usb.facts;
    if nodes.is_none() {
        // Without the HID list, a missing keyboard node proves nothing.
        kf.usb.keyboard_hid = None;
    }
    let yubico = kf
        .usb
        .vid_pid
        .is_some_and(|(vid, _)| vid == crate::VID_YUBICO);

    // FIDO2 over HID, as `fido info` reads it. Its firmware read may connect
    // to the key's reader too, so with a reader it runs in the sequence.
    if let Some(path) = hid_path.clone() {
        let serial = dev
            .hid_serial
            .clone()
            .or(Some(dev.serial.clone()))
            .filter(|s| !s.is_empty());
        let reader = reader.clone();
        let with_reader = reader.is_some();
        let read = move || fido_hid(path, serial, reader);
        kf.fido = Some(if with_reader {
            seq.run(read)
        } else {
            run_part(budget.part, read)
        });
    }

    let mut card_serials = Vec::new();
    if let Some(r) = reader.clone() {
        let parts = reader_parts(dev, &r);
        let mut outcomes = seq.run_all(parts);
        if yubico {
            // Its serial comes from the read shared by every key of the
            // report, which may be waiting on another key's reader: run
            // outside this reader's sequence, so a wait that runs out shows
            // on this line alone and skips nothing here.
            let read = yubikey_otp_read(r, shared.clone());
            outcomes.insert(0, (YUBIKEY_OTP, after_sequence(&seq, budget.part, read)));
        }
        for (label, outcome) in outcomes {
            match outcome {
                PartOutcome::Done(read) => take_read(&mut kf, &mut card_serials, read),
                other => take_unread(&mut kf, label, other),
            }
        }
    } else if dev.caps.has(Caps::FEITIAN_OTP) {
        // No reader: the Feitian OTP applet over FIDO HID alone.
        let path = hid_path.clone();
        kf.feitian_otp = Some(run_part(budget.part, move || feitian(None, path)));
    }
    if let Some(path) = hid_path
        .clone()
        .filter(|_| dev.caps.has(Caps::TRUSTKEY_OTP))
    {
        // The B210H has no reader: its OTP part is FIDO HID only.
        let read = run_part(budget.part, move || trustkey(path));
        if let PartOutcome::Done(TrustKeyOtpFacts { serial: Ok(s), .. }) = &read {
            // Known, so free text never shows it, but not compared: its
            // format differs from the USB serial's, so they'd read "differ".
            kf.known.add(s);
        }
        kf.trustkey_otp = Some(read);
    }
    kf.token2_otp = dev.caps.has(Caps::OTP);
    kf.serials = serial_parts(dev, fido_serial.as_deref(), card_serials);
    kf
}

/// File what a reader part read, and the serials it read: every one into
/// `known`, and the ones compared into `card_serials`.
fn take_read(kf: &mut KeyFacts, card_serials: &mut Vec<SerialPart>, read: Read) {
    let mut compare = |label, value: &str| {
        card_serials.push(SerialPart {
            label,
            value: value.to_string(),
        })
    };
    match read {
        Read::Fido(f) => kf.fido = Some(PartOutcome::Done(f)),
        Read::Atr(a) => kf.atr = Some(PartOutcome::Done(a)),
        Read::YubiKeyOtp(serial) => {
            if let Some(s) = serial.as_deref() {
                kf.known.add(s);
                compare("YubiKey", s);
            }
            kf.yubikey_otp = Some(PartOutcome::Done(YubiKeyOtpFacts {
                serial_read: serial.is_some(),
            }));
        }
        Read::Oath(f) => kf.oath = Some(PartOutcome::Done(f)),
        Read::OpenPgp(f, serials) => {
            for s in &serials {
                kf.known.add(s);
            }
            if let Some(s) = &f.serial {
                compare("OpenPGP", s);
            }
            kf.openpgp = Some(PartOutcome::Done(f));
        }
        Read::Piv(f, serial) => {
            if let Some(s) = serial {
                let short = keyroost_piv::format_serial_short(s);
                kf.known.add(&short);
                kf.known.add(&format!("{s:X}"));
                kf.known.add(&format!("{s:08X}"));
                compare("PIV", &short);
            }
            kf.piv = Some(PartOutcome::Done(f));
        }
        Read::FeitianOtp(f) => kf.feitian_otp = Some(PartOutcome::Done(f)),
        Read::CanoKey(f) => kf.canokey = Some(PartOutcome::Done(f)),
        Read::Molto(f, atr) => {
            // Known for redaction only: a Molto2's serial is not compared.
            kf.known.add(&f.serial);
            kf.atr = atr.map(PartOutcome::Done);
            kf.molto = Some(PartOutcome::Done(f));
        }
        Read::Prog(f) => {
            kf.known.add(&f.serial);
            kf.prog = Some(PartOutcome::Done(f));
        }
    }
}

/// File a reader part that gave no facts (failed, timed out, skipped)
/// under its label.
fn take_unread(kf: &mut KeyFacts, label: &str, o: PartOutcome<Read>) {
    match label {
        FIDO => kf.fido = Some(no_facts(o)),
        ATR => kf.atr = Some(no_facts(o)),
        YUBIKEY_OTP => kf.yubikey_otp = Some(no_facts(o)),
        OATH => kf.oath = Some(no_facts(o)),
        OPENPGP => kf.openpgp = Some(no_facts(o)),
        PIV => kf.piv = Some(no_facts(o)),
        FEITIAN_OTP => kf.feitian_otp = Some(no_facts(o)),
        CANOKEY => kf.canokey = Some(no_facts(o)),
        MOLTO => kf.molto = Some(no_facts(o)),
        PROG => kf.prog = Some(no_facts(o)),
        _ => debug_assert!(false, "no field for the reader part {label:?}"),
    }
}

/// An outcome without facts, retyped. Never given `Done`.
fn no_facts<T, U>(o: PartOutcome<T>) -> PartOutcome<U> {
    match o {
        PartOutcome::Done(_) => PartOutcome::Failed("internal error: facts filed twice".into()),
        PartOutcome::Failed(e) => PartOutcome::Failed(e),
        PartOutcome::TimedOut(d) => PartOutcome::TimedOut(d),
        PartOutcome::Skipped(why) => PartOutcome::Skipped(why),
    }
}

// The reader parts' labels.
const FIDO: &str = "FIDO2";
const ATR: &str = "ATR";
const YUBIKEY_OTP: &str = "YubiKey OTP";
const OATH: &str = "OATH";
const OPENPGP: &str = "OpenPGP";
const PIV: &str = "PIV";
const FEITIAN_OTP: &str = "Feitian OTP";
const CANOKEY: &str = "CanoKey";
const MOLTO: &str = "Molto2";
const PROG: &str = "Programmable token";

/// A read run after `seq`, outside it: skipped when the sequence's reader
/// stopped answering (the read may need that reader too), else bounded by
/// `budget` on its own. Its timing out never skips a part of the sequence.
fn after_sequence<T: Send + 'static>(
    seq: &ReaderSequence,
    budget: Duration,
    f: impl FnOnce() -> Result<T, String> + Send + 'static,
) -> PartOutcome<T> {
    if seq.stuck() {
        PartOutcome::Skipped(EARLIER_UNFINISHED)
    } else {
        run_part(budget, f)
    }
}

/// The YubiKey OTP part: this reader's serial, from the YubiKey readers'
/// serials `shared` reads once for the whole report.
fn yubikey_otp_read(
    reader: String,
    shared: SharedReads,
) -> impl FnOnce() -> Result<Read, String> + Send + 'static {
    move || {
        let all = shared.yubikey_ccid()?;
        let this = all
            .into_iter()
            .find(|y| y.reader_name == reader)
            .ok_or_else(|| "not listed among the YubiKey readers".to_string())?;
        Ok(Read::YubiKeyOtp(this.serial))
    }
}

/// The parts read through `reader`, in the order they run. The YubiKey OTP
/// part is not among them ([`yubikey_otp_read`]).
fn reader_parts(dev: &Device, reader: &str) -> Vec<ReaderPart<Read>> {
    let mut parts: Vec<ReaderPart<Read>> = Vec::new();
    let r = reader.to_string();
    let molto = dev.kind == DeviceKind::Token;
    let prog = dev.kind == DeviceKind::ProgToken;
    if dev.hid_path.is_none() && dev.caps.has(Caps::FIDO2) && !molto && !prog {
        let r = r.clone();
        parts.push((
            FIDO,
            Box::new(move || {
                let mut d = keyroost_transport::CtapPcscDevice::open(&r).map_err(err)?;
                let info = d.get_info_unless_u2f_only().map_err(err)?;
                Ok(Read::Fido(FidoFacts {
                    firmware: None,
                    hid_caps: None,
                    info,
                }))
            }),
        ));
    }
    // A Molto2's ATR comes from its own session below; a programmable
    // token's is not read (no second connection).
    if !molto && !prog && !keyroost_proto::is_molto2_reader(reader) {
        let r = r.clone();
        parts.push((
            ATR,
            Box::new(move || {
                keyroost_transport::reader_atr(&r)
                    .map(Read::Atr)
                    .map_err(err)
            }),
        ));
    }
    if dev.caps.has(Caps::OATH) {
        let r = r.clone();
        parts.push((
            OATH,
            Box::new(move || {
                let s = keyroost_transport::OathSession::open(&r).map_err(err)?;
                Ok(Read::Oath(OathFacts {
                    version: s.version(),
                }))
            }),
        ));
    }
    if dev.caps.has(Caps::PGP) {
        let r = r.clone();
        parts.push((
            OPENPGP,
            Box::new(move || openpgp(&r).map(|(f, s)| Read::OpenPgp(f, s))),
        ));
    }
    if dev.caps.has(Caps::PIV) {
        let r = r.clone();
        parts.push((PIV, Box::new(move || piv(&r).map(|(f, s)| Read::Piv(f, s)))));
    }
    if dev.caps.has(Caps::FEITIAN_OTP) {
        let (r, path) = (r.clone(), dev.hid_path.clone());
        parts.push((
            FEITIAN_OTP,
            Box::new(move || feitian(Some(r), path).map(Read::FeitianOtp)),
        ));
    }
    if dev.vendor == crate::canokey::VENDOR {
        let r = r.clone();
        parts.push((
            CANOKEY,
            Box::new(move || {
                let mut s =
                    keyroost_transport::CanoKeyAdminSession::open_traced(&r, false).map_err(err)?;
                Ok(Read::CanoKey(CanoKeyFacts {
                    firmware: s.firmware().map(|v| v.to_string()),
                }))
            }),
        ));
    }
    if molto {
        let r = r.clone();
        parts.push((
            MOLTO,
            Box::new(move || {
                let s = keyroost_transport::Session::open_named(&r).map_err(err)?;
                let (info, atr) = read_then_leave(
                    s,
                    |s| Ok((s.read_info().map_err(err)?, s.atr())),
                    keyroost_transport::Session::close_leaving_card,
                )?;
                let facts = MoltoFacts {
                    serial: info.serial,
                };
                Ok(Read::Molto(facts, atr))
            }),
        ));
    }
    if prog {
        parts.push((
            PROG,
            Box::new(move || {
                let s = keyroost_transport::Token2ProgSession::open_named(&r).map_err(err)?;
                let info = read_then_leave(
                    s,
                    |s| s.read_info().map_err(err),
                    keyroost_transport::Token2ProgSession::close_leaving_card,
                )?;
                Ok(Read::Prog(ProgFacts {
                    model: info.model().map(str::to_owned),
                    serial: info.serial,
                }))
            }),
        ));
    }
    parts
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Caps, DeviceKind, Naming};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// The session is ended with the given close after a read that worked
    /// and after one that failed, exactly once each time.
    #[test]
    fn read_then_leave_closes_the_session_whatever_the_read_answered() {
        use std::cell::Cell;
        struct Fake<'a>(&'a Cell<u32>);
        let closes = Cell::new(0);
        let ok = read_then_leave(Fake(&closes), |_| Ok(7), |s: Fake| s.0.set(s.0.get() + 1));
        assert_eq!(ok, Ok(7));
        assert_eq!(closes.get(), 1);
        let failed: Result<u8, String> = read_then_leave(
            Fake(&closes),
            |_| Err("no answer".into()),
            |s: Fake| s.0.set(s.0.get() + 1),
        );
        assert_eq!(failed, Err("no answer".into()));
        assert_eq!(closes.get(), 2);
    }

    /// Every Molto2 and programmable-token session the report opens is
    /// ended with the close that leaves the card, never dropped (a drop
    /// resets the card, ending a session the app holds on it).
    #[test]
    fn token_sessions_are_closed_leaving_the_card() {
        let src = include_str!("collect.rs");
        let src = &src[..src.find("#[cfg(test)]").expect("tests")];
        for session in ["Session", "Token2ProgSession"] {
            let open = format!("keyroost_transport::{session}::open_named(");
            let close = format!("keyroost_transport::{session}::close_leaving_card,");
            assert_eq!(src.matches(&open).count(), 1, "{session}");
            assert_eq!(src.matches(&close).count(), 1, "{session}");
            // The close goes with the open: in the same part.
            let at = src.find(&open).unwrap();
            let part = &src[at..at + src[at..].find("}),").unwrap()];
            assert!(part.contains("read_then_leave("), "{session}: {part}");
            assert!(part.contains(&close), "{session}: {part}");
        }
    }

    #[test]
    fn shared_reads_read_the_yubikey_readers_once_per_report() {
        use std::sync::atomic::AtomicUsize;
        let shared = SharedReads::new();
        let calls = AtomicUsize::new(0);
        let read = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Ok(vec![keyroost_transport::YubiKeyCcid {
                reader_name: "Reader A".into(),
                usb_device: None,
                serial: Some("12345678".into()),
            }])
        };
        // Two keys of one report, the second through a clone.
        let first = shared.yubikey_ccid_with(read).unwrap();
        let second = shared.clone().yubikey_ccid_with(read).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(first.len(), 1);
        assert_eq!(second[0].reader_name, "Reader A");
        // A failed read is kept too: not retried for the next key.
        let failed = SharedReads::new();
        let once = || {
            calls.fetch_add(1, Ordering::SeqCst);
            Err("no service".to_string())
        };
        assert!(failed.yubikey_ccid_with(once).is_err());
        assert!(failed.yubikey_ccid_with(once).is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    fn device(kind: DeviceKind, reader: Option<&str>, caps: &[Caps]) -> Device {
        let mut all = Caps::default();
        for c in caps {
            all.insert(*c);
        }
        Device {
            id: "row".into(),
            name: Some("my work key".into()),
            vendor: "Vendor".into(),
            model: "Model".into(),
            serial: String::new(),
            transport: String::new(),
            firmware: String::new(),
            caps: all,
            unverified: Caps::default(),
            kind,
            hid_path: None,
            reader: reader.map(str::to_owned),
            hid_serial: None,
            former_serial: None,
            naming: Naming::default(),
            smart_card_unlisted: false,
            key_serial: None,
        }
    }

    fn part(label: &'static str, value: &str) -> SerialPart {
        SerialPart {
            label,
            value: value.into(),
        }
    }

    #[test]
    fn run_part_returns_done_failed_and_timed_out() {
        assert!(matches!(
            run_part(Duration::from_secs(1), || Ok::<_, String>(7)),
            PartOutcome::Done(7)
        ));
        assert!(matches!(
            run_part(Duration::from_secs(1), || Err::<u8, _>("x".into())),
            PartOutcome::Failed(e) if e == "x"
        ));
        let t = std::time::Instant::now();
        assert!(matches!(
            run_part(Duration::from_millis(100), || {
                std::thread::sleep(Duration::from_secs(3));
                Ok::<_, String>(())
            }),
            PartOutcome::TimedOut(_)
        ));
        assert!(t.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn run_part_reports_a_panic_as_failed() {
        assert!(matches!(
            run_part(Duration::from_secs(1), || -> Result<(), String> {
                panic!("boom")
            }),
            PartOutcome::Failed(_)
        ));
    }

    #[test]
    fn a_failing_part_does_not_stop_the_others() {
        let parts: Vec<ReaderPart<u8>> = vec![
            ("a", Box::new(|| Ok(1))),
            ("b", Box::new(|| Err("no".to_string()))),
            ("c", Box::new(|| Ok(3))),
        ];
        let out = ReaderSequence::new(Duration::from_secs(1)).run_all(parts);
        let labels: Vec<&str> = out.iter().map(|(l, _)| *l).collect();
        assert_eq!(labels, ["a", "b", "c"]);
        assert!(matches!(out[0].1, PartOutcome::Done(1)));
        assert!(matches!(&out[1].1, PartOutcome::Failed(e) if e == "no"));
        assert!(matches!(out[2].1, PartOutcome::Done(3)));
    }

    #[test]
    fn reader_parts_skip_after_a_timeout() {
        let ran = Arc::new(AtomicBool::new(false));
        let (r1, r2) = (ran.clone(), ran.clone());
        let parts: Vec<ReaderPart<()>> = vec![
            (
                "slow",
                Box::new(|| {
                    std::thread::sleep(Duration::from_secs(3));
                    Ok(())
                }),
            ),
            (
                "next",
                Box::new(move || {
                    r1.store(true, Ordering::SeqCst);
                    Ok(())
                }),
            ),
            (
                "last",
                Box::new(move || {
                    r2.store(true, Ordering::SeqCst);
                    Ok(())
                }),
            ),
        ];
        let t = std::time::Instant::now();
        let out = ReaderSequence::new(Duration::from_millis(100)).run_all(parts);
        assert!(t.elapsed() < Duration::from_secs(1));
        assert!(matches!(out[0].1, PartOutcome::TimedOut(_)));
        for (_, o) in &out[1..] {
            assert!(matches!(
                o,
                PartOutcome::Skipped("an earlier read on this reader did not finish")
            ));
        }
        assert!(!ran.load(Ordering::SeqCst), "a later part ran");
    }

    #[test]
    fn molto_and_prog_serials_are_not_compared() {
        for kind in [DeviceKind::Token, DeviceKind::ProgToken] {
            let mut dev = device(kind, Some("Token2 Molto2 (TEST12345678) 00 00"), &[]);
            dev.serial = "TEST12345678".into();
            let parts = serial_parts(&dev, Some("TEST12345678"), Vec::new());
            assert!(parts.is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn key_serials_list_usb_then_the_card_parts() {
        let dev = device(DeviceKind::Key, Some("Reader 00 00"), &[Caps::PIV]);
        let parts = serial_parts(&dev, Some("1234567890"), vec![part("PIV", "1234567890")]);
        let labels: Vec<&str> = parts.iter().map(|p| p.label).collect();
        assert_eq!(labels, ["USB", "PIV"]);

        // No serial on the FIDO node: the row's FIDO-side serial stands in.
        let mut dev = dev;
        dev.hid_serial = Some("ABCDEF0123".into());
        let parts = serial_parts(&dev, None, Vec::new());
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].label, "FIDO");
        assert_eq!(parts[0].value, "ABCDEF0123");
    }

    fn node(path: &str, page: u16, usage: u16, serial: Option<&str>, at: Option<u8>) -> HidDevice {
        HidDevice {
            path: PathBuf::from(path),
            vendor_id: 0x1234,
            product_id: 0x5678,
            product_name: "Example Key".into(),
            usage_page: page,
            usage,
            serial_number: serial.map(str::to_owned),
            usb_device: at.map(|a| UsbDeviceKey::BusAddr(1, a)),
        }
    }

    #[test]
    fn usb_read_finds_the_keys_keyboard_by_device_or_serial() {
        let fido = node("/dev/hidraw1", 0xF1D0, 0x01, Some("S1"), Some(5));
        let own_kbd = node("/dev/hidraw2", 0x01, 0x06, None, Some(5));
        let other_kbd = node("/dev/hidraw3", 0x01, 0x06, Some("OTHER"), Some(9));
        let nodes = [fido.clone(), own_kbd, other_kbd.clone()];
        let path = Path::new("/dev/hidraw1");
        let u = usb_read(&nodes, Some(path), None, &[], &[], false);
        assert_eq!(u.facts.keyboard_hid, Some(true));
        assert_eq!(u.facts.vid_pid, Some((0x1234, 0x5678)));
        assert_eq!(u.facts.product.as_deref(), Some("Example Key"));
        assert!(u.facts.fido_hid);
        assert_eq!(u.fido_serial.as_deref(), Some("S1"));

        // Same USB device known, no keyboard on it: none.
        let u = usb_read(
            &[fido.clone(), other_kbd.clone()],
            Some(path),
            None,
            &[],
            &[],
            true,
        );
        assert_eq!(u.facts.keyboard_hid, Some(false));
        assert!(u.facts.ccid);

        // No USB device to compare: can't tell, unless a serial matches.
        let loose = node("/dev/hidraw1", 0xF1D0, 0x01, None, None);
        let u = usb_read(
            &[loose.clone(), other_kbd.clone()],
            Some(path),
            None,
            &[],
            &[],
            false,
        );
        assert_eq!(u.facts.keyboard_hid, None);
        let serials = ["other".to_string()];
        let u = usb_read(&[loose, other_kbd], Some(path), None, &[], &serials, false);
        assert_eq!(u.facts.keyboard_hid, Some(true));
        assert_eq!(u.node_serials, ["OTHER"]);
    }

    #[test]
    fn usb_read_without_a_fido_node_uses_the_readers_device() {
        let card = UsbSmartCard {
            vendor_id: 0x1050,
            product_id: 0x0404,
            product_name: "Smart Card Key".into(),
            usb_device: UsbDeviceKey::BusAddr(1, 7),
        };
        let u = usb_read(
            &[],
            None,
            Some(UsbDeviceKey::BusAddr(1, 7)),
            &[card],
            &[],
            true,
        );
        assert_eq!(u.facts.vid_pid, Some((0x1050, 0x0404)));
        assert_eq!(u.facts.product.as_deref(), Some("Smart Card Key"));
        assert!(!u.facts.fido_hid);
        assert_eq!(u.facts.keyboard_hid, Some(false));
    }

    #[test]
    fn os_release_name_and_version() {
        let versioned =
            "PRETTY_NAME=\"Example Linux 13 (code)\"\nNAME=\"Example Linux\"\nVERSION_ID=\"13\"\n";
        assert_eq!(
            os_release_name_version(versioned),
            Some(("Example Linux".into(), "13".into()))
        );
        // A rolling release has no VERSION_ID.
        let rolling = "NAME=\"Rolling\"\nPRETTY_NAME=\"Rolling Linux\"\n";
        assert_eq!(
            os_release_name_version(rolling),
            Some(("Rolling Linux".into(), String::new()))
        );
        assert_eq!(os_release_name_version("ID=x\n"), None);
    }

    #[test]
    fn reader_parts_run_in_the_set_order_and_only_where_they_apply() {
        let labels = |dev: &Device| -> Vec<&'static str> {
            reader_parts(dev, dev.reader.as_deref().unwrap())
                .into_iter()
                .map(|(l, _)| l)
                .collect()
        };
        let all = [
            Caps::FIDO2,
            Caps::OATH,
            Caps::PGP,
            Caps::PIV,
            Caps::FEITIAN_OTP,
        ];
        let mut key = device(DeviceKind::Key, Some("Reader 00 00"), &all);
        key.vendor = crate::canokey::VENDOR.into();
        // The YubiKey OTP part runs after these, outside the sequence.
        assert_eq!(
            labels(&key),
            [FIDO, ATR, OATH, OPENPGP, PIV, FEITIAN_OTP, CANOKEY]
        );
        // FIDO2 goes over HID when the key has a node there.
        key.hid_path = Some(PathBuf::from("/dev/hidraw1"));
        assert!(!labels(&key).contains(&FIDO));

        let molto = device(DeviceKind::Token, Some("Token2 Molto2 (TEST) 00 00"), &[]);
        assert_eq!(labels(&molto), [MOLTO]);
        let prog = device(DeviceKind::ProgToken, Some("Token2 Reader 00 00"), &[]);
        assert_eq!(labels(&prog), [PROG]);
    }

    #[test]
    fn every_serial_read_is_known_and_key_serials_are_compared() {
        let mut kf = KeyFacts::default();
        let mut compared = Vec::new();
        take_read(
            &mut kf,
            &mut compared,
            Read::Piv(PivFacts::default(), Some(0x1A2B3C4D)),
        );
        take_read(
            &mut kf,
            &mut compared,
            Read::YubiKeyOtp(Some("987654321".into())),
        );
        take_read(
            &mut kf,
            &mut compared,
            Read::Molto(
                MoltoFacts {
                    serial: "MOLTOSERIAL1".into(),
                },
                Some(vec![0x3B]),
            ),
        );
        let labels: Vec<&str> = compared.iter().map(|p| p.label).collect();
        assert_eq!(labels, ["PIV", "YubiKey"]);
        assert!(matches!(&kf.atr, Some(PartOutcome::Done(a)) if a == &[0x3B]));
        let text = "439041101 0x1A2B3C4D 1a2b3c4d 987654321 MOLTOSERIAL1";
        let out = kf.known.redact(text);
        for full in text.split(' ') {
            assert!(!out.contains(full), "{full} in {out}");
        }
    }

    #[test]
    fn a_part_without_facts_is_filed_under_its_label() {
        let mut kf = KeyFacts::default();
        take_unread(&mut kf, OATH, PartOutcome::Skipped(EARLIER_UNFINISHED));
        take_unread(&mut kf, PIV, PartOutcome::TimedOut(Duration::from_secs(8)));
        assert!(matches!(kf.oath, Some(PartOutcome::Skipped(_))));
        assert!(matches!(kf.piv, Some(PartOutcome::TimedOut(_))));
        assert!(kf.openpgp.is_none());
    }

    #[test]
    fn os_release_prefers_host_file_in_flatpak() {
        let host = "PRETTY_NAME=\"Host OS 1\"\n";
        let runtime = "PRETTY_NAME=\"Runtime 2\"\n";
        assert_eq!(
            pick_os_release(Some(host), Some(runtime)).as_deref(),
            Some(host)
        );
        assert_eq!(
            pick_os_release(None, Some(runtime)).as_deref(),
            Some(runtime)
        );
        assert_eq!(pick_os_release(None, None), None);
    }

    #[test]
    fn parse_os_release_pretty_name() {
        assert_eq!(
            parse_os_release("NAME=X\nPRETTY_NAME=\"Example Linux 1.0\"\n"),
            Some("Example Linux 1.0".into())
        );
        assert_eq!(parse_os_release("NAME=X\n"), None);
    }

    #[test]
    fn parse_windows_ver_line() {
        assert_eq!(
            parse_windows_ver("\r\nMicrosoft Windows [Version 10.0.22631.4602]\r\n"),
            Some("Windows 10.0.22631.4602".into())
        );
        assert_eq!(parse_windows_ver("nothing here"), None);
    }

    #[test]
    fn os_line_format() {
        assert_eq!(
            os_line("Example Linux", "1.0", "x86_64", None),
            "OS: Example Linux 1.0 (x86_64)"
        );
        assert_eq!(
            os_line("Sample OS", "2", "aarch64", Some("Flatpak")),
            "OS: Sample OS 2 (aarch64) · Flatpak"
        );
        // An empty name or version leaves no double space.
        assert_eq!(
            os_line("Windows 10.0.1", "", "x86_64", None),
            "OS: Windows 10.0.1 (x86_64)"
        );
        assert_eq!(os_line("", " ", "x86_64", None), "OS: (x86_64)");
    }

    #[test]
    fn a_timed_out_reader_read_skips_every_later_part() {
        let ran = Arc::new(AtomicBool::new(false));
        let r = ran.clone();
        let mut seq = ReaderSequence::new(Duration::from_millis(100));
        // A read before the parts (the reader's USB device, the FIDO
        // firmware read) that stops answering.
        let first = seq.run(|| {
            std::thread::sleep(Duration::from_secs(3));
            Ok::<_, String>(())
        });
        assert!(matches!(first, PartOutcome::TimedOut(_)));
        let parts: Vec<ReaderPart<()>> = vec![(
            OATH,
            Box::new(move || {
                r.store(true, Ordering::SeqCst);
                Ok(())
            }),
        )];
        let out = seq.run_all(parts);
        assert!(matches!(
            out[0].1,
            PartOutcome::Skipped("an earlier read on this reader did not finish")
        ));
        assert!(!ran.load(Ordering::SeqCst), "a later part ran");
    }

    #[test]
    fn piv_mgmt_key_algorithm_is_skipped_where_metadata_is_not_sent() {
        let ran = AtomicBool::new(false);
        let read = || {
            ran.store(true, Ordering::SeqCst);
            Some("AES-192")
        };
        assert_eq!(piv_mgmt_key_algorithm(false, read), None);
        assert!(
            !ran.load(Ordering::SeqCst),
            "read on a card the gate refuses"
        );
        assert_eq!(piv_mgmt_key_algorithm(true, read), Some("AES-192"));
        assert!(ran.load(Ordering::SeqCst));
    }

    #[test]
    fn only_a_key_reader_is_connected_for_its_usb_device() {
        for kind in [DeviceKind::Token, DeviceKind::ProgToken] {
            // A Molto2 or programmable token is connected only by its own
            // session; Windows answers from the device tree, no connection.
            assert_eq!(reader_usb_read_allowed(kind), cfg!(windows), "{kind:?}");
        }
        assert_eq!(
            reader_usb_read_allowed(DeviceKind::Key),
            cfg!(any(windows, target_os = "linux"))
        );
    }

    #[test]
    fn known_serials_cover_every_key_and_reader_name() {
        // A non-hex serial in a reader name: only `known` can shorten it.
        let reader = "Token2 PIN+ (SEED20220712345) 00 00";
        let mut dev = device(DeviceKind::Key, Some(reader), &[]);
        dev.serial = "SN1234".into();
        let other = "Vendor Key (ABCXYZ0042) 00 00";
        let known = known_serials(&[dev], &[other.to_string()]);
        let shown = super::super::redact_device_text(reader, &known);
        assert!(!shown.contains("SEED20220712345"), "{shown}");
        assert!(
            shown.contains(&super::super::shorten_serial("SEED20220712345")),
            "{shown}"
        );
        let shown = super::super::redact_device_text(other, &known);
        assert!(!shown.contains("ABCXYZ0042"), "{shown}");
        let shown = super::super::redact_device_text("Key SN1234", &known);
        assert!(!shown.contains("SN1234"), "{shown}");
    }

    #[test]
    fn a_keys_own_serial_is_known_but_never_compared() {
        // A B210H row: its USB serial is the identity, its own serial a
        // detail of another format.
        let mut dev = device(DeviceKind::Key, None, &[Caps::FIDO2, Caps::TRUSTKEY_OTP]);
        dev.serial = "A00000000042".into();
        dev.key_serial = Some("TKTEST000000000042".into());
        let text = "read failed on TKTEST000000000042";
        let shown = known_serials(std::slice::from_ref(&dev), &[]).redact(text);
        assert!(!shown.contains("TKTEST000000000042"), "{shown}");
        let kf = facts_before_reading(&dev, None, &SharedReads::new());
        let shown = kf.known.redact(text);
        assert!(!shown.contains("TKTEST000000000042"), "{shown}");
        assert!(kf.serials.is_empty());
    }

    #[test]
    fn reader_name_serials_need_a_digit() {
        assert_eq!(
            reader_name_serial("Vendor Key (0A1B2C3D4E) 00 00").as_deref(),
            Some("0A1B2C3D4E")
        );
        assert_eq!(reader_name_serial("Vendor Key (CCID) 00 00"), None);
        assert_eq!(reader_name_serial("Vendor Key 00 00"), None);
        // A Token2 PIN+'s product ID is no serial.
        assert_eq!(
            reader_name_serial("TOKEN2 FIDO2 Security Key(0024) 0"),
            None
        );
        assert_eq!(
            reader_name_serial("TOKEN2 Molto2 (5C7D6241EF67245B) 02 00").as_deref(),
            Some("5C7D6241EF67245B")
        );
    }

    #[test]
    fn windows_instance_id_gives_vid_and_pid() {
        assert_eq!(
            vid_pid_from_instance_id("USB\\VID_1050&PID_0407\\ABC"),
            Some((0x1050, 0x0407))
        );
        assert_eq!(
            vid_pid_from_instance_id("usb\\vid_349e&pid_0300\\x"),
            Some((0x349E, 0x0300))
        );
        assert_eq!(vid_pid_from_instance_id("ROOT\\SOMETHING\\0000"), None);
        let u = usb_read(
            &[],
            None,
            Some(UsbDeviceKey::WinNode("USB\\VID_1050&PID_0407\\ABC".into())),
            &[],
            &[],
            true,
        );
        assert_eq!(u.facts.vid_pid, Some((0x1050, 0x0407)));
    }

    /// A shared YubiKey read that never finishes (stuck on another key's
    /// reader) times out on its own line: this reader's parts still run.
    #[test]
    fn a_stuck_shared_yubikey_read_skips_no_part_of_another_reader() {
        let shared = SharedReads::new();
        // The first key's read holds the shared read and never answers.
        let holder = shared.clone();
        let (started_tx, started) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = holder.yubikey_ccid_with(|| {
                started_tx.send(()).unwrap();
                std::thread::sleep(Duration::from_secs(30));
                Ok(Vec::new())
            });
        });
        started.recv().unwrap();

        // The second key: its reader's parts answer, then its YubiKey OTP
        // part waits on the shared read.
        let budget = Duration::from_millis(200);
        let mut seq = ReaderSequence::new(budget);
        let parts: Vec<ReaderPart<Read>> = vec![
            (ATR, Box::new(|| Ok(Read::Atr(vec![0x3B])))),
            (
                OATH,
                Box::new(|| {
                    Ok(Read::Oath(OathFacts {
                        version: Some((5, 7, 1)),
                    }))
                }),
            ),
        ];
        let out = seq.run_all(parts);
        let otp = after_sequence(&seq, budget, yubikey_otp_read("Reader B".into(), shared));
        assert!(matches!(otp, PartOutcome::TimedOut(_)));
        assert!(out.iter().all(|(_, o)| matches!(o, PartOutcome::Done(_))));
        // Nothing on this reader is marked as stuck by it.
        assert!(!seq.stuck());
        assert!(matches!(
            seq.run(|| Ok::<_, String>(1)),
            PartOutcome::Done(1)
        ));
    }

    /// When this reader itself stopped answering, the YubiKey OTP part,
    /// which may need it too, is skipped like the other parts.
    #[test]
    fn the_yubikey_otp_part_is_skipped_on_a_stuck_reader() {
        let mut seq = ReaderSequence::new(Duration::from_millis(100));
        let first = seq.run(|| {
            std::thread::sleep(Duration::from_secs(3));
            Ok::<_, String>(())
        });
        assert!(matches!(first, PartOutcome::TimedOut(_)));
        let ran = Arc::new(AtomicBool::new(false));
        let r = ran.clone();
        let otp = after_sequence(&seq, Duration::from_secs(1), move || {
            r.store(true, Ordering::SeqCst);
            Ok(())
        });
        assert!(matches!(otp, PartOutcome::Skipped(EARLIER_UNFINISHED)));
        assert!(!ran.load(Ordering::SeqCst));
    }

    /// Each key's section knows the serials of every key of the report.
    #[test]
    fn each_key_knows_the_reports_serials() {
        let mut other = device(DeviceKind::Key, Some("Other (OTHERKEY0042) 00 00"), &[]);
        other.serial = "OTHERKEY0042".into();
        let this = device(DeviceKind::Key, None, &[]);
        let shared = SharedReads::with_known(known_serials(&[this.clone(), other], &[]));
        let kf = facts_before_reading(&this, None, &shared);
        let out = kf.known.redact("scan failed on Other (OTHERKEY0042) 00 00");
        assert!(!out.contains("OTHERKEY0042"), "{out}");
    }
}
