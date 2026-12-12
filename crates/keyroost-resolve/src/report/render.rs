//! Turn one key's [`KeyFacts`] into the report text.
//!
//! Every line passes through [`redact_device_text`] on its way out, except
//! the FIDO getInfo rows: their AAGUID groups look like the hex runs that
//! rule shortens, so they get [`KnownSerials::redact`] only.

use std::time::Duration;

use super::facts::{
    CanoKeyFacts, FeitianOtpFacts, FidoFacts, KeyFacts, MoltoFacts, OathFacts, OpenPgpFacts,
    PartOutcome, PivFacts, ProgFacts, TrustKeyOtpFacts, UsbFacts, YubiKeyOtpFacts,
};
use super::redact::{
    redact_device_text, sanitize_text, serial_agreement, shorten_serial, KnownSerials,
    SerialAgreement,
};

/// The name of a COSE algorithm ID, for the common FIDO2 ones; `"unknown"`
/// for the rest.
pub fn cose_algorithm_name(alg: i64) -> &'static str {
    cose_name(alg).unwrap_or("unknown")
}

fn cose_name(alg: i64) -> Option<&'static str> {
    Some(match alg {
        -7 => "ES256",
        -8 => "EdDSA",
        -47 => "ES256K",
        -48 => "ML-DSA-44",
        -49 => "ML-DSA-65",
        -50 => "ML-DSA-87",
        -35 => "ES384",
        -36 => "ES512",
        -257 => "RS256",
        _ => return None,
    })
}

/// The CTAPHID capability words `fido info` shows (`WINK`, `CBOR`, `U2F`),
/// in that order.
pub fn hid_cap_words(init: &keyroost_ctap::InitResponse) -> Vec<&'static str> {
    let mut caps = Vec::new();
    if init.supports_wink() {
        caps.push("WINK");
    }
    if init.supports_cbor() {
        caps.push("CBOR");
    }
    if init.supports_u2f() {
        caps.push("U2F");
    }
    caps
}

/// `fido info`'s `Caps` value: the words, then the raw flags
/// (`CBOR+U2F (raw 0x05)`).
pub fn hid_caps_text(init: &keyroost_ctap::InitResponse) -> String {
    format!(
        "{} (raw 0x{:02X})",
        hid_cap_words(init).join("+"),
        init.capabilities
    )
}

/// `fido info`'s CTAP2 block, one `(label, value)` row per field the
/// authenticator reported; a field it left out has no row. The report
/// shows the same rows.
pub fn fido_info_rows(info: &keyroost_ctap::AuthenticatorInfo) -> Vec<(&'static str, String)> {
    // versions/extensions/option-keys come from the device's getInfo CBOR;
    // flatten any control bytes before they reach the terminal.
    let mut rows = vec![("Versions", sanitize_text(&info.versions.join(", ")))];
    if !info.extensions.is_empty() {
        rows.push(("Extensions", sanitize_text(&info.extensions.join(", "))));
    }
    rows.push(("AAGUID", crate::aaguid::format_aaguid(&info.aaguid)));
    if let Some(m) = crate::mds::fido_metadata(&info.aaguid) {
        if let Some(model) = m.model {
            rows.push(("Model", sanitize_text(&model)));
        }
        if let Some(cert) = m.certification {
            let cert = match m.since {
                Some(since) => format!("{cert}, since {since}"),
                None => cert,
            };
            rows.push(("Certification", sanitize_text(&cert)));
        }
        if let Some(family) = m.protocol_family {
            rows.push(("Protocol family", sanitize_text(&family)));
        }
    }
    if !info.options.is_empty() {
        let opts: Vec<String> = info
            .options
            .iter()
            .map(|(k, v)| format!("{}={}", sanitize_text(k), v))
            .collect();
        rows.push(("Options", opts.join(", ")));
    }
    if let Some(n) = info.max_msg_size {
        rows.push(("Max message size", n.to_string()));
    }
    if !info.pin_uv_auth_protocols.is_empty() {
        let v: Vec<String> = info
            .pin_uv_auth_protocols
            .iter()
            .map(|n| n.to_string())
            .collect();
        rows.push(("PIN/UV protocols", v.join(", ")));
    }
    if !info.transports.is_empty() {
        rows.push(("Transports", sanitize_text(&info.transports.join(", "))));
    }
    if !info.algorithms.is_empty() {
        let v: Vec<String> = info
            .algorithms
            .iter()
            .map(|&a| cose_name(a).map_or_else(|| a.to_string(), str::to_owned))
            .collect();
        rows.push(("Algorithms", v.join(", ")));
    }
    if let Some(n) = info.min_pin_length {
        rows.push(("Min PIN length", n.to_string()));
    }
    if info.force_pin_change == Some(true) {
        rows.push((FORCE_PIN_CHANGE, "yes".to_owned()));
    }
    if info.long_touch_for_reset == Some(true) {
        rows.push(("Reset", "needs a long touch".to_owned()));
    }
    if let Some(v) = info.firmware_version {
        rows.push(("CTAP firmware version", v.to_string()));
    }
    rows
}

const UNAVAILABLE: &str = "(unavailable)";

/// The getInfo row `fido info` shows and the report leaves out.
const FORCE_PIN_CHANGE: &str = "Force PIN change";

/// How a row's value is cleaned before it is printed.
#[derive(Clone, Copy)]
enum Clean {
    /// [`redact_device_text`]: known serials and long hex runs.
    Device,
    /// [`KnownSerials::redact`] only (FIDO getInfo rows).
    Known,
}

/// One block of aligned `Label: value` rows, then any free lines.
#[derive(Default)]
struct Rows {
    rows: Vec<(String, String, Clean)>,
    notes: Vec<String>,
}

impl Rows {
    fn add(&mut self, label: impl Into<String>, value: impl Into<String>) {
        self.rows.push((label.into(), value.into(), Clean::Device));
    }

    /// Lines in the layout of the CLI's `kv_block`: every value starts one
    /// space after the longest `Label:`.
    fn lines(&self, known: &KnownSerials) -> Vec<String> {
        let w = self
            .rows
            .iter()
            .map(|(k, _, _)| k.chars().count() + 1)
            .max()
            .unwrap_or(0);
        let mut out: Vec<String> = self
            .rows
            .iter()
            .map(|(k, v, clean)| {
                let k = redact_device_text(k, known);
                let v = match clean {
                    Clean::Device => redact_device_text(v, known),
                    Clean::Known => known.redact(v),
                };
                format!("{:<w$} {v}", format!("{k}:"))
            })
            .collect();
        out.extend(self.notes.iter().map(|n| redact_device_text(n, known)));
        out
    }
}

/// The words for a part that did not give its facts.
fn outcome_text<T>(o: &PartOutcome<T>) -> Option<String> {
    match o {
        PartOutcome::Done(_) => None,
        PartOutcome::Failed(e) => Some(format!("(unavailable: {e})")),
        PartOutcome::TimedOut(d) => Some(format!("(no answer within {} s)", seconds(*d))),
        PartOutcome::Skipped(why) => Some(format!("(skipped: {why})")),
    }
}

fn seconds(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        d.as_secs().to_string()
    } else {
        format!("{:.1}", d.as_secs_f64())
    }
}

fn or_unavailable(v: Option<String>) -> String {
    v.unwrap_or_else(|| UNAVAILABLE.to_string())
}

fn version3(v: Option<(u8, u8, u8)>) -> String {
    or_unavailable(v.map(|(a, b, c)| format!("{a}.{b}.{c}")))
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "yes"
    } else {
        "no"
    }
}

fn interfaces(usb: &UsbFacts) -> String {
    let mut v = Vec::new();
    if usb.fido_hid {
        v.push("FIDO HID");
    }
    match usb.keyboard_hid {
        Some(true) => v.push("keyboard HID"),
        Some(false) => {}
        // Couldn't tell: the usual label with a `?`.
        None => v.push("keyboard HID?"),
    }
    if usb.ccid {
        v.push("CCID");
    }
    if v.is_empty() {
        "(none)".to_string()
    } else {
        v.join(", ")
    }
}

/// The ATR in hex. Its historical bytes may carry card data, so bytes that
/// spell a serial in `known` are shown as `XX`.
fn atr_text(atr: &[u8], known: &KnownSerials) -> String {
    if atr.is_empty() {
        return "(none)".to_string();
    }
    let masked = known.mask_bytes(atr);
    let hex = masked
        .iter()
        .map(|b| b.map_or_else(|| "XX".to_string(), |b| format!("{b:02X}")))
        .collect::<Vec<_>>()
        .join(" ");
    if masked.contains(&None) {
        format!("{hex} (serial bytes hidden)")
    } else {
        hex
    }
}

fn fido_rows(f: &FidoFacts) -> Rows {
    let mut r = Rows::default();
    if let Some(fw) = &f.firmware {
        r.add("Firmware", fw.clone());
    }
    if let Some(caps) = &f.hid_caps {
        r.add("Caps", caps.clone());
    }
    match &f.info {
        // `fido info`'s rows, less "Force PIN change": that is the key's
        // state, which the report leaves out.
        Some(info) => r.rows.extend(
            fido_info_rows(info)
                .into_iter()
                .filter(|(k, _)| *k != FORCE_PIN_CHANGE)
                .map(|(k, v)| (k.to_string(), v, Clean::Known)),
        ),
        None => r
            .notes
            .push("(device is U2F-only; CTAP2 GetInfo not available)".to_string()),
    }
    r
}

fn oath_rows(f: &OathFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Version", version3(f.version));
    r
}

fn openpgp_rows(f: &OpenPgpFacts) -> Rows {
    let mut r = Rows::default();
    r.add(
        "Version",
        or_unavailable(f.version.map(|(a, b)| format!("{a}.{b}"))),
    );
    let manufacturer = f
        .manufacturer
        .map(|id| match keyroost_openpgp::manufacturer_name(id) {
            Some(name) => format!("{name} (0x{id:04X})"),
            None => format!("0x{id:04X}"),
        });
    r.add("Manufacturer", or_unavailable(manufacturer));
    r.add(
        "Serial",
        f.serial
            .as_deref()
            .map_or_else(|| "(none)".to_string(), shorten_serial),
    );
    let [sig, dec, aut] = &f.algorithms;
    r.add("Key algorithms", format!("sig={sig} dec={dec} aut={aut}"));
    r.add("KDF", or_unavailable(f.kdf.clone()));
    r
}

fn piv_rows(f: &PivFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Applet", f.applet.clone());
    r.add("Version", or_unavailable(f.version.clone()));
    r.add(
        "Serial",
        or_unavailable(f.serial.as_deref().map(shorten_serial)),
    );
    r.add("Management key", or_unavailable(f.mgmt_key.clone()));
    r
}

fn feitian_rows(f: &FeitianOtpFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Version", version3(f.version));
    r
}

fn trustkey_rows(f: &TrustKeyOtpFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Firmware", read_or_reason(&f.firmware, str::to_owned));
    r.add("Serial", read_or_reason(&f.serial, shorten_serial));
    r
}

/// A read's value through `show`, or `(unavailable: <why>)` as a failed
/// part says it.
fn read_or_reason(read: &Result<String, String>, show: impl Fn(&str) -> String) -> String {
    match read {
        Ok(v) => show(v),
        Err(why) => format!("(unavailable: {why})"),
    }
}

fn canokey_rows(f: &CanoKeyFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Firmware", or_unavailable(f.firmware.clone()));
    r
}

fn yubikey_otp_rows(f: &YubiKeyOtpFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Serial read", yes_no(f.serial_read));
    r
}

fn molto_rows(f: &MoltoFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Serial", shorten_serial(&f.serial));
    r.add("Slots", "100 (0\u{2013}99)");
    r
}

fn prog_rows(f: &ProgFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Model", or_unavailable(f.model.clone()));
    r.add("Serial", shorten_serial(&f.serial));
    r
}

/// The key's own block: what it is, how it is connected, its serials.
fn key_rows(f: &KeyFacts) -> Rows {
    let mut r = Rows::default();
    r.add("Kind", f.kind);
    // What `list` shows for the key; nothing when it shows none (each part
    // below carries its own firmware).
    if !f.firmware.trim().is_empty() {
        r.add("Firmware", f.firmware.trim());
    }
    if let Some(reader) = &f.reader {
        r.add("Reader", reader.clone());
    }
    if let Some((vid, pid)) = f.usb.vid_pid {
        r.add("USB ID", format!("{vid:04x}:{pid:04x}"));
    }
    if let Some(product) = &f.usb.product {
        r.add("Product", product.clone());
    }
    r.add("Interfaces", interfaces(&f.usb));
    if let Some(atr) = &f.atr {
        let v = match atr {
            PartOutcome::Done(bytes) => atr_text(bytes, &f.known),
            other => outcome_text(other).unwrap_or_default(),
        };
        r.add("ATR", v);
    }
    for p in &f.serials {
        r.add(format!("Serial ({})", p.label), shorten_serial(&p.value));
    }
    let alias = f
        .serial_alias
        .as_ref()
        .map(|(old, new)| (old.as_str(), new.as_str()));
    match serial_agreement(&f.serials, alias) {
        Some(SerialAgreement::Match) => r.add("Serials", "match"),
        Some(SerialAgreement::Differ) => {
            let labels: Vec<&str> = f.serials.iter().map(|p| p.label).collect();
            r.add("Serials", format!("differ ({})", labels.join(", ")));
        }
        None => {}
    }
    r
}

/// Append one part's block: a blank line, its heading, then its rows or
/// the words for why there are none.
fn push_part<T>(
    out: &mut Vec<String>,
    known: &KnownSerials,
    heading: &str,
    part: Option<&PartOutcome<T>>,
    rows: impl FnOnce(&T) -> Rows,
) {
    let Some(part) = part else { return };
    out.push(String::new());
    out.push(heading.to_string());
    match part {
        PartOutcome::Done(facts) => out.extend(rows(facts).lines(known)),
        other => out.push(redact_device_text(
            &outcome_text(other).unwrap_or_default(),
            known,
        )),
    }
}

/// The report section for one key: a `Key {n}: {vendor model}` heading, the
/// key's own rows, then one block per part it has. No trailing newline.
/// Never shows a name stored on the key or on this computer.
pub fn render_key(f: &KeyFacts) -> String {
    let k = &f.known;
    let name = [f.vendor.trim(), f.model.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let heading = match f.number {
        Some(n) => format!("Key {n}: {name}"),
        None => format!("Key: {name}"),
    };
    let mut out = vec![redact_device_text(&heading, k)];
    out.extend(key_rows(f).lines(k));
    push_part(&mut out, k, "FIDO2", f.fido.as_ref(), fido_rows);
    push_part(&mut out, k, "OATH", f.oath.as_ref(), oath_rows);
    push_part(&mut out, k, "OpenPGP", f.openpgp.as_ref(), openpgp_rows);
    push_part(&mut out, k, "PIV", f.piv.as_ref(), piv_rows);
    if f.token2_otp {
        // No read of its own: the scan's SELECT already answered.
        let mut r = Rows::default();
        r.add("Applet", "answers");
        out.push(String::new());
        out.push("Token2 OTP".to_string());
        out.extend(r.lines(k));
    }
    push_part(
        &mut out,
        k,
        "Feitian OTP",
        f.feitian_otp.as_ref(),
        feitian_rows,
    );
    push_part(
        &mut out,
        k,
        "TrustKey OTP",
        f.trustkey_otp.as_ref(),
        trustkey_rows,
    );
    push_part(&mut out, k, "CanoKey", f.canokey.as_ref(), canokey_rows);
    push_part(
        &mut out,
        k,
        "YubiKey OTP",
        f.yubikey_otp.as_ref(),
        yubikey_otp_rows,
    );
    push_part(&mut out, k, "Molto2", f.molto.as_ref(), molto_rows);
    push_part(
        &mut out,
        k,
        "Programmable token",
        f.prog.as_ref(),
        prog_rows,
    );
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::facts::*;
    use crate::report::redact::SerialPart;
    use std::time::Duration;

    const PGP_AID: [u8; 16] = [
        0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0xDE, 0xAD, 0x12, 0x34, 0x00,
        0x00,
    ];

    fn part(label: &'static str, value: &str) -> SerialPart {
        SerialPart {
            label,
            value: value.into(),
        }
    }

    fn pgp() -> OpenPgpFacts {
        OpenPgpFacts::from_parts(
            &PGP_AID,
            ["RSA-2048".into(), "ECC P-256".into(), "none".into()],
            Some("off".into()),
            Some("3735949876".into()),
        )
    }

    fn base() -> KeyFacts {
        KeyFacts {
            number: Some(1),
            vendor: "Token2".into(),
            model: "PIN+ Dual Ace".into(),
            kind: "key",
            firmware: "3.4".into(),
            ..Default::default()
        }
    }

    /// The value after `label:` on the line that starts with it.
    fn row<'a>(text: &'a str, label: &str) -> Option<&'a str> {
        let head = format!("{label}:");
        text.lines()
            .find_map(|l| l.strip_prefix(head.as_str()))
            .map(str::trim)
    }

    #[test]
    fn key_firmware_row_only_when_the_key_list_has_one() {
        // The key's own Firmware row is what `list` shows; when that is
        // nothing, the row is left out (each part carries its own).
        let mut f = base();
        assert_eq!(row(&render_key(&f), "Firmware"), Some("3.4"));
        f.firmware = String::new();
        let text = render_key(&f);
        assert_eq!(row(&text, "Firmware"), None, "{text}");
        assert!(!text.contains("(unavailable)"), "{text}");
    }

    #[test]
    fn report_never_contains_seeded_sensitive_strings() {
        let mut f = base();
        f.reader = Some("Token2 PIN+ (SEED20220712345) 00 00".into());
        f.usb = UsbFacts {
            vid_pid: Some((0x349e, 0x0022)),
            product: Some("Key SEEDABCDEF0123".into()),
            fido_hid: true,
            keyboard_hid: Some(false),
            ccid: true,
        };
        f.openpgp = Some(PartOutcome::Done(pgp()));
        let mut id = keyroost_transport::PivAppletIdentity::default();
        id.serial = Some(0x1234_5678_9ABC);
        let piv = PivFacts::from_identity(&id, Some(keyroost_piv::MgmtAlg::Aes192));
        f.piv = Some(PartOutcome::Done(piv));
        f.molto = Some(PartOutcome::Done(MoltoFacts {
            serial: "SEEDM0LT0987654".into(),
        }));
        f.prog = Some(PartOutcome::Done(ProgFacts {
            model: Some("C301".into()),
            serial: "SEEDPR0G5550123".into(),
        }));
        f.atr = Some(PartOutcome::Done(vec![
            0x3B, 0x88, 0x80, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC,
        ]));
        f.fido = Some(PartOutcome::Failed(
            "reader Token2 PIN+ (SEED20220712345) 00 00 not answering".into(),
        ));
        f.serials = vec![
            part("USB", "SEED20220712345"),
            part("PIV", "20015998343868"),
        ];
        for s in [
            "SEED20220712345",
            "SEEDABCDEF0123",
            "3735949876",
            "20015998343868",
            "123456789ABC",
            "SEEDM0LT0987654",
            "SEEDPR0G5550123",
        ] {
            f.known.add(s);
        }
        let text = render_key(&f);
        let upper = text.to_ascii_uppercase();
        for seeded in [
            "SEED20220712345",
            "SEEDABCDEF0123",
            "3735949876",
            "20015998343868",
            "123456789ABC",
            "SEEDM0LT0987654",
            "SEEDPR0G5550123",
            "D2760001240103",
            "DEAD1234",
            "12 34 56 78 9A BC",
            "My Bank Key",
        ] {
            assert!(
                !upper.contains(&seeded.to_ascii_uppercase()),
                "{seeded} leaked:\n{text}"
            );
        }
        assert!(text.contains("ends …"), "{text}");
        // Each seeded field still says something, shortened.
        assert!(text.contains("15 chars, ends …2345"), "{text}");
        assert!(text.contains("14 chars, ends …0123"), "{text}");
        assert_eq!(row(&text, "Management key"), Some("AES-192"));
    }

    /// The report says what the key is and supports, never the state it is
    /// in: no PIN or PUK retries, no password or reset code, no keys or
    /// certificates held, no CHUID, no clock, no forced PIN change.
    #[test]
    fn report_shows_no_key_state() {
        let mut f = base();
        f.fido = Some(PartOutcome::Done(FidoFacts {
            firmware: Some("5.7.1".into()),
            hid_caps: None,
            info: Some(keyroost_ctap::AuthenticatorInfo {
                versions: vec!["FIDO_2_1".into()],
                options: vec![("clientPin".into(), true)],
                force_pin_change: Some(true),
                long_touch_for_reset: Some(true),
                ..Default::default()
            }),
        }));
        f.oath = Some(PartOutcome::Done(OathFacts {
            version: Some((5, 7, 1)),
        }));
        f.openpgp = Some(PartOutcome::Done(pgp()));
        let mut id = keyroost_transport::PivAppletIdentity::default();
        id.serial = Some(12345678);
        f.piv = Some(PartOutcome::Done(PivFacts::from_identity(&id, None)));
        f.molto = Some(PartOutcome::Done(MoltoFacts {
            serial: "MOLTO0001".into(),
        }));
        f.prog = Some(PartOutcome::Done(ProgFacts {
            model: None,
            serial: "PROG0001".into(),
        }));
        let text = render_key(&f);
        for label in [
            "PIN set",
            "Password",
            "PIN retries",
            "PUK retries",
            "Reset code",
            "Keys",
            "CHUID",
            "Clock drift",
            "Force PIN change",
        ] {
            assert_eq!(row(&text, label), None, "{label}:\n{text}");
        }
        assert!(!text.lines().any(|l| l.starts_with("Slot ")), "{text}");
        // The FIDO2 options still say whether a PIN is set, and a reset's
        // long touch (a capability) stays.
        assert_eq!(row(&text, "Options"), Some("clientPin=true"));
        assert_eq!(row(&text, "Reset"), Some("needs a long touch"));
    }

    #[test]
    fn aaguid_is_left_whole() {
        let mut aaguid = [0u8; 16];
        let hex = "cb69481e8ff7403993ec0a2729a154a8";
        for (i, b) in aaguid.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        let mut f = base();
        f.fido = Some(PartOutcome::Done(FidoFacts {
            firmware: Some("5.7.1".into()),
            hid_caps: Some("WINK+CBOR (raw 0x05)".into()),
            info: Some(keyroost_ctap::AuthenticatorInfo {
                versions: vec!["FIDO_2_1".into()],
                aaguid,
                options: vec![("clientPin".into(), true)],
                ..Default::default()
            }),
        }));
        let text = render_key(&f);
        assert!(
            text.contains("cb69481e-8ff7-4039-93ec-0a2729a154a8"),
            "{text}"
        );
        assert_eq!(row(&text, "Caps"), Some("WINK+CBOR (raw 0x05)"));
    }

    #[test]
    fn u2f_only_fido_says_so() {
        let mut f = base();
        f.fido = Some(PartOutcome::Done(FidoFacts {
            firmware: None,
            hid_caps: Some("U2F (raw 0x00)".into()),
            info: None,
        }));
        let text = render_key(&f);
        assert!(text.contains("U2F-only"), "{text}");
    }

    #[test]
    fn failed_and_timed_out_parts_say_so_and_others_still_render() {
        let mut f = base();
        f.oath = Some(PartOutcome::Failed("SELECT -> 6A82".into()));
        f.piv = Some(PartOutcome::TimedOut(Duration::from_secs(8)));
        f.canokey = Some(PartOutcome::Skipped(
            "an earlier read on this reader did not finish",
        ));
        f.openpgp = Some(PartOutcome::Done(pgp()));
        let text = render_key(&f);
        assert!(text.contains("(unavailable: SELECT -> 6A82)"), "{text}");
        assert!(text.contains("(no answer within 8 s)"), "{text}");
        assert!(
            text.contains("(skipped: an earlier read on this reader did not finish)"),
            "{text}"
        );
        assert_eq!(
            row(&text, "Key algorithms"),
            Some("sig=RSA-2048 dec=ECC P-256 aut=none")
        );
        assert_eq!(row(&text, "Manufacturer"), Some("Yubico (0x0006)"));
        for heading in ["OATH", "PIV", "OpenPGP", "CanoKey"] {
            assert!(text.lines().any(|l| l == heading), "{heading}:\n{text}");
        }
    }

    #[test]
    fn serials_line_says_match_or_differ() {
        let mut f = base();
        f.serials = vec![part("USB", "1A2B3C4D"), part("PIV", "439041101")];
        assert_eq!(row(&render_key(&f), "Serials"), Some("match"));
        f.serials = vec![part("USB", "12345678"), part("PIV", "87654321")];
        assert_eq!(row(&render_key(&f), "Serials"), Some("differ (USB, PIV)"));
        f.serials = vec![part("USB", "12345678")];
        let text = render_key(&f);
        assert_eq!(row(&text, "Serials"), None);
        assert_eq!(row(&text, "Serial (USB)"), Some("8 digits, ends …5678"));
    }

    #[test]
    fn heading_uses_the_list_number_when_given() {
        let mut f = base();
        assert_eq!(
            render_key(&f).lines().next(),
            Some("Key 1: Token2 PIN+ Dual Ace")
        );
        f.number = None;
        assert_eq!(
            render_key(&f).lines().next(),
            Some("Key: Token2 PIN+ Dual Ace")
        );
    }

    #[test]
    fn openpgp_from_parts_reads_version_and_manufacturer_from_the_aid() {
        let p = pgp();
        assert_eq!(p.version, Some((3, 4)));
        assert_eq!(p.manufacturer, Some(0x0006));
        let short = OpenPgpFacts::from_parts(
            &PGP_AID[..5],
            ["none".into(), "none".into(), "none".into()],
            None,
            None,
        );
        assert_eq!(short.version, None);
        assert_eq!(short.manufacturer, None);
    }

    #[test]
    fn fido_info_rows_unchanged_labels() {
        let info = keyroost_ctap::AuthenticatorInfo {
            versions: vec!["FIDO_2_0".into(), "FIDO_2_1".into()],
            extensions: vec!["credProtect".into()],
            options: vec![("rk".into(), true), ("clientPin".into(), false)],
            max_msg_size: Some(1200),
            pin_uv_auth_protocols: vec![2, 1],
            transports: vec!["usb".into()],
            min_pin_length: Some(4),
            force_pin_change: Some(true),
            firmware_version: Some(7),
            ..Default::default()
        };
        let labels: Vec<&str> = fido_info_rows(&info).iter().map(|(k, _)| *k).collect();
        assert_eq!(
            labels,
            [
                "Versions",
                "Extensions",
                "AAGUID",
                "Options",
                "Max message size",
                "PIN/UV protocols",
                "Transports",
                "Min PIN length",
                "Force PIN change",
                "CTAP firmware version",
            ]
        );
        // An absent field has no row, as before.
        let bare = fido_info_rows(&keyroost_ctap::AuthenticatorInfo::default());
        let labels: Vec<&str> = bare.iter().map(|(k, _)| *k).collect();
        assert_eq!(labels, ["Versions", "AAGUID"]);
    }

    #[test]
    fn fido_info_rows_name_the_algorithms() {
        let info = keyroost_ctap::AuthenticatorInfo {
            versions: vec!["FIDO_2_1".into()],
            transports: vec!["usb".into()],
            algorithms: vec![-7, -8, -999],
            min_pin_length: Some(4),
            ..Default::default()
        };
        let rows = fido_info_rows(&info);
        let labels: Vec<&str> = rows.iter().map(|(k, _)| *k).collect();
        assert_eq!(
            labels,
            [
                "Versions",
                "AAGUID",
                "Transports",
                "Algorithms",
                "Min PIN length"
            ]
        );
        assert_eq!(rows[3].1, "ES256, EdDSA, -999");
    }

    #[test]
    fn cose_names() {
        assert_eq!(cose_algorithm_name(-7), "ES256");
        assert_eq!(cose_algorithm_name(-47), "ES256K");
        assert_eq!(cose_algorithm_name(-48), "ML-DSA-44");
        assert_eq!(cose_algorithm_name(-49), "ML-DSA-65");
        assert_eq!(cose_algorithm_name(-50), "ML-DSA-87");
        assert_eq!(cose_algorithm_name(-257), "RS256");
        // An unregistered ID stays unnamed.
        assert_eq!(cose_algorithm_name(-54), "unknown");
    }

    #[test]
    fn part_outcome_debug_never_shows_the_failure_text() {
        let failed = PartOutcome::<u8>::Failed("reader Key (SEED20220712345) 00".into());
        let shown = format!("{failed:?}");
        assert!(!shown.contains("SEED20220712345"), "{shown}");
        assert_eq!(shown, "Failed(..)");
        assert_eq!(format!("{:?}", PartOutcome::Done(7u8)), "Done(7)");
    }

    /// The block after `heading`: its lines up to the next blank line.
    fn block<'a>(text: &'a str, heading: &str) -> Vec<&'a str> {
        text.split("\n\n")
            .find_map(|b| {
                let mut lines = b.lines();
                (lines.next() == Some(heading)).then(|| lines.collect())
            })
            .unwrap_or_else(|| panic!("no {heading} block:\n{text}"))
    }

    #[test]
    fn every_block_renders_its_heading_and_rows() {
        let mut f = base();
        f.usb = UsbFacts {
            fido_hid: true,
            keyboard_hid: None,
            ..Default::default()
        };
        f.atr = Some(PartOutcome::Done(vec![0x3B, 0x8F, 0x01]));
        f.token2_otp = true;
        f.feitian_otp = Some(PartOutcome::Done(FeitianOtpFacts {
            version: Some((1, 2, 3)),
        }));
        f.yubikey_otp = Some(PartOutcome::Done(YubiKeyOtpFacts { serial_read: true }));
        f.oath = Some(PartOutcome::Done(OathFacts {
            version: Some((5, 7, 1)),
        }));
        f.canokey = Some(PartOutcome::Done(CanoKeyFacts { firmware: None }));
        f.prog = Some(PartOutcome::Done(ProgFacts {
            model: Some("C301".into()),
            serial: "1234567890".into(),
        }));
        f.molto = Some(PartOutcome::Done(MoltoFacts {
            serial: "TKN212345678".into(),
        }));
        let text = render_key(&f);
        assert_eq!(row(&text, "ATR"), Some("3B 8F 01"));
        assert_eq!(row(&text, "Interfaces"), Some("FIDO HID, keyboard HID?"));
        assert_eq!(block(&text, "Token2 OTP"), ["Applet: answers"]);
        assert_eq!(block(&text, "Feitian OTP"), ["Version: 1.2.3"]);
        assert_eq!(block(&text, "YubiKey OTP"), ["Serial read: yes"]);
        assert_eq!(block(&text, "OATH"), ["Version: 5.7.1"]);
        assert_eq!(block(&text, "CanoKey"), ["Firmware: (unavailable)"]);
        assert_eq!(
            block(&text, "Programmable token"),
            ["Model:  C301", "Serial: 10 digits, ends …7890"]
        );
        assert_eq!(
            block(&text, "Molto2"),
            ["Serial: 12 chars, ends …5678", "Slots:  100 (0\u{2013}99)"]
        );

        f.atr = Some(PartOutcome::Done(Vec::new()));
        f.usb = UsbFacts {
            keyboard_hid: Some(false),
            ..Default::default()
        };
        let text = render_key(&f);
        assert_eq!(row(&text, "ATR"), Some("(none)"));
        assert_eq!(row(&text, "Interfaces"), Some("(none)"));
        f.atr = Some(PartOutcome::Failed("card removed".into()));
        assert_eq!(
            row(&render_key(&f), "ATR"),
            Some("(unavailable: card removed)")
        );
    }

    #[test]
    fn trustkey_block_shows_firmware_and_a_shortened_serial() {
        let mut f = base();
        f.trustkey_otp = Some(PartOutcome::Done(TrustKeyOtpFacts {
            firmware: Ok("202.21.137".into()),
            serial: Ok("TKTEST000000000042".into()),
        }));
        let text = render_key(&f);
        assert_eq!(
            block(&text, "TrustKey OTP"),
            ["Firmware: 202.21.137", "Serial:   18 chars, ends …0042"]
        );
        assert!(!text.contains("TKTEST000000000042"), "{text}");

        // A read that failed says why on its row, with a serial in the
        // reason hidden as everywhere else.
        f.known.add("TKTEST000000000042");
        f.trustkey_otp = Some(PartOutcome::Done(TrustKeyOtpFacts {
            firmware: Err("CTAP status 0x01 (invalid command)".into()),
            serial: Err("no answer from TKTEST000000000042".into()),
        }));
        let text = render_key(&f);
        assert_eq!(
            block(&text, "TrustKey OTP")[0],
            "Firmware: (unavailable: CTAP status 0x01 (invalid command))"
        );
        let serial = block(&text, "TrustKey OTP")[1];
        assert!(
            serial.starts_with("Serial:   (unavailable: no answer from "),
            "{serial}"
        );
        assert!(!text.contains("TKTEST000000000042"), "{text}");
    }

    #[test]
    fn atr_bytes_that_spell_a_known_serial_are_hidden() {
        let mut f = base();
        // A PIV serial read as 439041101 (0x1A2B3C4D), here in the ATR's
        // historical bytes.
        f.known.add("439041101");
        f.atr = Some(PartOutcome::Done(vec![
            0x3B, 0x88, 0x80, 0x1A, 0x2B, 0x3C, 0x4D, 0x90,
        ]));
        assert_eq!(
            row(&render_key(&f), "ATR"),
            Some("3B 88 80 XX XX XX XX 90 (serial bytes hidden)")
        );
        f.atr = Some(PartOutcome::Done(vec![0x3B, 0x8F, 0x01]));
        assert_eq!(row(&render_key(&f), "ATR"), Some("3B 8F 01"));
    }
}
