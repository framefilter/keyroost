//! Reading one key for the compatibility report. Every part is bounded, and
//! every read is one keyroost already makes in `list` or an `info` command:
//! nothing here sends a command those don't.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use keyroost_hid::{same_usb_device, HidDevice, UsbDeviceKey, UsbSmartCard};

use super::facts::{
    CanoKeyFacts, FeitianOtpFacts, FidoFacts, KeyFacts, MoltoFacts, OathFacts, OpenPgpFacts,
    PartOutcome, PivFacts, ProgFacts, UsbFacts, YubiKeyOtpFacts,
};
use super::redact::{sanitize_text, SerialPart};
use super::render::{hid_caps_text, render_key};
use crate::{Caps, Device, DeviceKind};

/// How long the report waits for each part before saying it did not answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    /// One part of one key (FIDO2, OATH, PIV, …).
    pub part: Duration,
    /// The operating-system lookup.
    pub os: Duration,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            part: Duration::from_secs(8),
            os: Duration::from_secs(3),
        }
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

/// Run the parts that share one reader, in order and one at a time, each
/// bounded by `budget`. Once one times out, it may still hold the reader, so
/// every later part is skipped without running.
pub(crate) fn run_reader_parts<T: Send + 'static>(
    budget: Duration,
    parts: Vec<ReaderPart<T>>,
) -> Vec<(&'static str, PartOutcome<T>)> {
    let mut stuck = false;
    parts
        .into_iter()
        .map(|(label, f)| {
            if stuck {
                return (label, PartOutcome::Skipped(EARLIER_UNFINISHED));
            }
            let outcome = run_part(budget, f);
            stuck = matches!(outcome, PartOutcome::TimedOut(_));
            (label, outcome)
        })
        .collect()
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

/// The report for one key, header first: what the app copies.
pub fn key_report(dev: &Device, h: &ReportHeader) -> String {
    let budget = Budget::default();
    format!(
        "{}\n\n{}",
        header_text(h, &budget),
        key_section(dev, None, &budget)
    )
}

/// The report section for one key (`number` is its number in `list`).
pub fn key_section(dev: &Device, number: Option<usize>, budget: &Budget) -> String {
    render_key(&collect_key(dev, number, budget))
}

/// The `OS:` line: `OS: {name} {version} ({arch})`, then ` · {packaging}`
/// for a Flatpak or AppImage build. An empty name or version is left out.
pub fn os_line(name: &str, version: &str, arch: &str, packaging: Option<&str>) -> String {
    let what: Vec<&str> = [name.trim(), version.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    let mut line = format!("OS: {} ({arch})", what.join(" "));
    if let Some(p) = packaging {
        line.push_str(" \u{b7} ");
        line.push_str(p);
    }
    sanitize_text(&line)
}

/// This computer's [`os_line`], the lookup bounded by `budget.os`. Falls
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
pub fn parse_os_release(text: &str) -> Option<String> {
    os_release_value(text, "PRETTY_NAME")
}

/// The name and version for [`os_line`]: `NAME` and `VERSION_ID` when both
/// are there (`Debian GNU/Linux`, `13`); else `PRETTY_NAME`, else `NAME`,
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
pub fn parse_windows_ver(text: &str) -> Option<String> {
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

/// Seconds the device clock is ahead of this computer's.
fn clock_drift(device_utc: u32) -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    i64::from(device_utc) - i64::try_from(now).unwrap_or(i64::MAX)
}

/// The FIDO2 part over HID, as `fido info` reads it: one open for INIT and
/// getInfo (when the key speaks CBOR), closed, then the firmware, which may
/// open the key again.
fn fido_hid(
    path: PathBuf,
    serial: Option<String>,
    reader: Option<String>,
) -> Result<FidoFacts, String> {
    // A HID path names the device it opens: keep it out of the error text.
    let shown = path.display().to_string();
    let hide = |e: String| e.replace(&shown, "the key's HID device");
    let (mut dev, init) = keyroost_ctap::CtapHidDevice::open(&path).map_err(|e| hide(err(e)))?;
    let info = if init.supports_cbor() {
        Some(keyroost_ctap::get_info(&mut dev).map_err(|e| hide(err(e)))?)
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
                err(keyroost_transport::TransportError::FeitianOtpBothFailed {
                    reader: Box::new(card),
                    hid: Box::new(hid),
                })
            })?,
        },
        (None, Some(p)) => FeitianOtpSession::open_hid(p).map_err(err)?,
        (None, None) => return Err("no interface to reach it over".into()),
    };
    Ok(FeitianOtpFacts {
        version: session.version(),
    })
}

/// The PIV part: the app's status read, the retired slots `piv info` lists,
/// the management key's algorithm and the PUK's retries (the same GET
/// METADATA the status read sends per slot). No PIN, no certificate
/// subjects.
fn piv(reader: &str) -> Result<(PivFacts, Option<u128>), String> {
    keyroost_transport::PivSession::with_transaction(reader, |s| {
        let detailed = s.status_detailed()?;
        let retired = s.retired_slots();
        let mut algorithms: Vec<_> = detailed
            .slots
            .iter()
            .map(|d| (d.slot, d.algorithm))
            .collect();
        for st in &retired.in_use {
            // Sends nothing new: `retired_slots` has already read this
            // slot's key answer and certificate.
            algorithms.push((st.slot, s.slot_key_algorithm(st.slot)));
        }
        let mgmt = s.reported_management_key_algorithm();
        let puk = s
            .metadata(keyroost_piv::PIN_REF_PUK)
            .and_then(|m| m.retries)
            .map(|(remaining, _)| remaining);
        let status = detailed.status;
        let facts = PivFacts::from_status(&status, &algorithms, &retired.in_use, mgmt, puk);
        Ok::<_, keyroost_transport::TransportError>((facts, status.serial))
    })
    .map_err(err)
}

/// The OpenPGP part, as `openpgp info` reads it: the status and whether each
/// slot holds a key. Returns the serials read too, for redaction.
fn openpgp(reader: &str) -> Result<(OpenPgpFacts, Vec<String>), String> {
    use keyroost_openpgp::KeyCrt;
    let mut s = keyroost_transport::OpenPgpSession::open(reader).map_err(err)?;
    let st = s.status().map_err(err)?;
    let present = [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth].map(|crt| s.key_present(crt));
    let mut serials: Vec<String> = [st.serial_text(), st.serial_text_long()]
        .into_iter()
        .flatten()
        .collect();
    if let Some(b) = st.aid.get(10..14) {
        serials.push(b.iter().map(|x| format!("{x:02X}")).collect());
    }
    Ok((OpenPgpFacts::from_status(&st, present), serials))
}

/// Read every part of `dev` the report covers, each bounded by
/// `budget.part`. The parts on its reader run one at a time, in a fixed
/// order. Never reads or shows the key's name (`Device::name`).
pub fn collect_key(dev: &Device, number: Option<usize>, budget: &Budget) -> KeyFacts {
    let mut kf = KeyFacts {
        number,
        vendor: dev.vendor.clone(),
        model: dev.model.clone(),
        kind: kind_word(dev.kind),
        firmware: dev.firmware.clone(),
        reader: dev.reader.clone(),
        ..Default::default()
    };
    let reader = dev.reader.clone();
    let hid_path = dev.hid_path.clone();
    let molto_serial = reader
        .as_deref()
        .filter(|r| keyroost_proto::is_molto2_reader(r))
        .and_then(crate::molto_reader_serial)
        .map(str::to_owned);
    let row_serials: Vec<String> = [
        Some(dev.serial.clone()),
        dev.hid_serial.clone(),
        dev.former_serial.clone(),
        molto_serial,
    ]
    .into_iter()
    .flatten()
    .filter(|s| !s.trim().is_empty())
    .collect();
    for s in &row_serials {
        kf.known.add(s);
    }
    let set = |s: &&str| !s.trim().is_empty();
    if let (Some(old), Some(now)) = (
        dev.former_serial.as_deref().filter(set),
        Some(dev.serial.as_str()).filter(set),
    ) {
        kf.serial_alias = Some((old.to_string(), now.to_string()));
    }

    // USB: enumeration only, nothing sent.
    let usb = {
        let (hid_path, reader, serials) = (hid_path.clone(), reader.clone(), row_serials.clone());
        let ccid = reader.is_some();
        run_part(budget.part, move || {
            let nodes = keyroost_hid::enumerate().map_err(err)?;
            let has_node = hid_path
                .as_deref()
                .is_some_and(|p| nodes.iter().any(|d| d.path == p));
            let (reader_key, cards) = match reader.as_deref() {
                Some(r) if !has_node && cfg!(target_os = "linux") => {
                    let key = keyroost_transport::reader_usb_device(r);
                    let cards = if key.is_some() {
                        keyroost_hid::usb_smart_cards()
                    } else {
                        Vec::new()
                    };
                    (key, cards)
                }
                _ => (None, Vec::new()),
            };
            Ok(usb_read(
                &nodes,
                hid_path.as_deref(),
                reader_key,
                &cards,
                &serials,
                ccid,
            ))
        })
    };
    let (fido_serial, usb) = match usb {
        PartOutcome::Done(u) => {
            for s in &u.node_serials {
                kf.known.add(s);
            }
            (u.fido_serial, u.facts)
        }
        _ => (
            None,
            UsbFacts {
                fido_hid: hid_path.is_some(),
                ccid: reader.is_some(),
                ..Default::default()
            },
        ),
    };
    let yubico = usb.vid_pid.is_some_and(|(vid, _)| vid == crate::VID_YUBICO);
    kf.usb = usb;

    // FIDO2 over HID, as `fido info` reads it.
    if let Some(path) = hid_path.clone() {
        let serial = dev
            .hid_serial
            .clone()
            .or(Some(dev.serial.clone()))
            .filter(|s| !s.is_empty());
        let reader = reader.clone();
        kf.fido = Some(run_part(budget.part, move || {
            fido_hid(path, serial, reader)
        }));
    }

    let mut card_serials = Vec::new();
    if let Some(r) = reader.clone() {
        let parts = reader_parts(dev, &r, yubico);
        for (label, outcome) in run_reader_parts(budget.part, parts) {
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
        _ => {}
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

/// The parts read through `reader`, in the order they run.
fn reader_parts(dev: &Device, reader: &str, yubico: bool) -> Vec<ReaderPart<Read>> {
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
    if yubico {
        let r = r.clone();
        parts.push((
            YUBIKEY_OTP,
            Box::new(move || {
                let all = keyroost_transport::yubikey_ccid_serials().map_err(err)?;
                let this = all
                    .into_iter()
                    .find(|y| y.reader_name == r)
                    .ok_or_else(|| "not listed among the YubiKey readers".to_string())?;
                Ok(Read::YubiKeyOtp(this.serial))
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
                    password_set: s.password_required(),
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
                let mut s = keyroost_transport::Session::open_named(&r).map_err(err)?;
                let info = s.read_info().map_err(err)?;
                let facts = MoltoFacts {
                    clock_drift_s: clock_drift(info.utc_time),
                    serial: info.serial,
                };
                Ok(Read::Molto(facts, s.atr()))
            }),
        ));
    }
    if prog {
        parts.push((
            PROG,
            Box::new(move || {
                let mut s = keyroost_transport::Token2ProgSession::open_named(&r).map_err(err)?;
                let info = s.read_info().map_err(err)?;
                Ok(Read::Prog(ProgFacts {
                    model: info.model().map(str::to_owned),
                    clock_drift_s: clock_drift(info.utc_time),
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
        let out = run_reader_parts(Duration::from_secs(1), parts);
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
        let out = run_reader_parts(Duration::from_millis(100), parts);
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
        let debian =
            "PRETTY_NAME=\"Example Linux 13 (code)\"\nNAME=\"Example Linux\"\nVERSION_ID=\"13\"\n";
        assert_eq!(
            os_release_name_version(debian),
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
        let labels = |dev: &Device, yubico| -> Vec<&'static str> {
            reader_parts(dev, dev.reader.as_deref().unwrap(), yubico)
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
        assert_eq!(
            labels(&key, true),
            [
                FIDO,
                ATR,
                YUBIKEY_OTP,
                OATH,
                OPENPGP,
                PIV,
                FEITIAN_OTP,
                CANOKEY
            ]
        );
        // FIDO2 goes over HID when the key has a node there.
        key.hid_path = Some(PathBuf::from("/dev/hidraw1"));
        assert!(!labels(&key, false).contains(&FIDO));

        let molto = device(DeviceKind::Token, Some("Token2 Molto2 (TEST) 00 00"), &[]);
        assert_eq!(labels(&molto, false), [MOLTO]);
        let prog = device(DeviceKind::ProgToken, Some("Token2 Reader 00 00"), &[]);
        assert_eq!(labels(&prog, false), [PROG]);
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
                    clock_drift_s: 0,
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
            parse_os_release("NAME=X\nPRETTY_NAME=\"Fedora Linux 41\"\n"),
            Some("Fedora Linux 41".into())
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
            os_line("Debian GNU/Linux", "13", "x86_64", None),
            "OS: Debian GNU/Linux 13 (x86_64)"
        );
        assert_eq!(
            os_line("Fedora Linux", "41", "x86_64", Some("Flatpak")),
            "OS: Fedora Linux 41 (x86_64) · Flatpak"
        );
    }
}
