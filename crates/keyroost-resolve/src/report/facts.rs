//! What the compatibility report says about one key, as plain data: what
//! the key is and what it supports, not the state it is in (no PIN retries,
//! no keys or certificates held, no clock).
//!
//! These structs are the report's only input, and they have no field for
//! anything the report must never show: no names stored on a key or on this
//! computer, no account or credential names, no certificate subjects, no
//! OpenPGP name, URL, fingerprints or AID hex, no CHUID, no slot titles. A full serial is held only where the renderer shortens it, and
//! nothing that can hold one (a serial field, a reader name, a USB product
//! string, a failure text) shows it through `Debug`: those structs don't
//! derive it, and [`PartOutcome`]'s elides the failure text.

use std::time::Duration;

use super::redact::{KnownSerials, SerialPart};

/// How one part of the report went: read, failed, timed out or not tried.
/// Its `Debug` elides the failure text, which can quote a reader name with
/// a full serial in it.
#[derive(Clone, PartialEq, Eq)]
pub enum PartOutcome<T> {
    Done(T),
    /// The read failed; the text says why.
    Failed(String),
    /// The part did not answer within its budget.
    TimedOut(Duration),
    /// The part was not tried; the text says why.
    Skipped(&'static str),
}

impl<T: std::fmt::Debug> std::fmt::Debug for PartOutcome<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PartOutcome::Done(t) => f.debug_tuple("Done").field(t).finish(),
            PartOutcome::Failed(_) => f.write_str("Failed(..)"),
            PartOutcome::TimedOut(d) => f.debug_tuple("TimedOut").field(d).finish(),
            PartOutcome::Skipped(why) => f.debug_tuple("Skipped").field(why).finish(),
        }
    }
}

/// The key's USB side, as enumeration sees it. Reading it sends nothing.
/// No `Debug`: a product string can carry a serial.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct UsbFacts {
    pub vid_pid: Option<(u16, u16)>,
    /// The USB product string.
    pub product: Option<String>,
    pub fido_hid: bool,
    /// `None` when keyroost couldn't tell.
    pub keyboard_hid: Option<bool>,
    pub ccid: bool,
}

/// The FIDO2 part: CTAPHID facts and getInfo.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct FidoFacts {
    pub firmware: Option<String>,
    /// The CTAPHID capability flags as `fido info` words them.
    pub hid_caps: Option<String>,
    /// `None` = the key is U2F-only (no getInfo).
    pub info: Option<keyroost_ctap::AuthenticatorInfo>,
}

/// The OATH applet: its version.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct OathFacts {
    pub version: Option<(u8, u8, u8)>,
}

/// The OpenPGP applet.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct OpenPgpFacts {
    /// Card spec version from the AID (`(3, 4)`).
    pub version: Option<(u8, u8)>,
    /// Manufacturer ID from the AID.
    pub manufacturer: Option<u16>,
    /// The full serial; shortened when rendered.
    pub serial: Option<String>,
    /// The KDF label (`off`, `on (SHA-256)`, …); `None` when unreadable.
    pub kdf: Option<String>,
    /// The key algorithm attributes as `openpgp info` words them:
    /// signature, decryption, authentication.
    pub algorithms: [String; 3],
}

impl OpenPgpFacts {
    /// Build the facts from the AID and the reads `openpgp info` makes. The
    /// AID gives only the spec version and the manufacturer; it is never
    /// kept.
    pub fn from_parts(
        aid: &[u8],
        algorithms: [String; 3],
        kdf: Option<String>,
        serial: Option<String>,
    ) -> Self {
        Self {
            version: keyroost_openpgp::aid_version(aid),
            manufacturer: keyroost_openpgp::aid_manufacturer_id(aid),
            serial,
            kdf,
            algorithms,
        }
    }

    /// [`Self::from_parts`] from an `openpgp info` status read. Name, URL,
    /// fingerprints and retry counters are never passed on.
    pub fn from_status(st: &keyroost_transport::OpenPgpStatus) -> Self {
        use keyroost_openpgp::KeyCrt;
        Self::from_parts(
            &st.aid,
            [
                st.algorithm_label(KeyCrt::Sign),
                st.algorithm_label(KeyCrt::Decrypt),
                st.algorithm_label(KeyCrt::Auth),
            ],
            st.kdf.as_ref().map(|k| k.label()),
            st.serial_text(),
        )
    }
}

/// The PIV applet.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct PivFacts {
    /// Applet name and fingerprint, as `piv info` prints them.
    pub applet: String,
    pub version: Option<String>,
    /// The serial as `format_serial_short` gives it; shortened when rendered.
    pub serial: Option<String>,
    /// Management key algorithm (`AES-192`).
    pub mgmt_key: Option<String>,
}

impl PivFacts {
    /// Build the facts from what the applet says it is and the management
    /// key's algorithm.
    pub fn from_identity(
        id: &keyroost_transport::PivAppletIdentity,
        mgmt: Option<keyroost_piv::MgmtAlg>,
    ) -> Self {
        // `applet_name` is empty when the token named nothing itself; fall
        // back to the fingerprint's name, as `piv info` does.
        let name = if id.applet_name.is_empty() {
            id.applet_fingerprint.applet_name().to_string()
        } else {
            id.applet_name.clone()
        };
        let applet = format!("{name} ({})", id.applet_fingerprint);
        // The token's own firmware, appended only when it differs from the
        // applet version (as `piv info` prints it).
        let fw_suffix = id
            .version_firmware
            .as_deref()
            .filter(|fw| Some(*fw) != id.version.as_deref())
            .map(|fw| format!(" (FW v{})", keyroost_piv::format_version_bytes(fw)));
        let version = match (id.version.as_deref(), fw_suffix) {
            (Some(v), suffix) => Some(format!(
                "{}{}",
                keyroost_piv::fingerprint::format_applet_version(id.applet_fingerprint, v),
                suffix.unwrap_or_default()
            )),
            (None, Some(suffix)) => Some(format!("(unavailable){suffix}")),
            (None, None) => None,
        };
        Self {
            applet,
            version,
            serial: id.serial.map(keyroost_piv::format_serial_short),
            mgmt_key: mgmt.map(|m| m.label().to_string()),
        }
    }
}

/// The Feitian OTP applet.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct FeitianOtpFacts {
    pub version: Option<(u8, u8, u8)>,
}

/// The TrustKey B210H's OTP part: what its `0xBE` info command answers,
/// read without a PIN. Each read keeps its error's text when it fails, for
/// the report to show. No `Debug`: it holds the key's full serial.
#[derive(Clone)]
#[non_exhaustive]
pub struct TrustKeyOtpFacts {
    pub firmware: Result<String, String>,
    /// The key's own serial, in full; shortened when rendered. Not compared
    /// with the USB serial, whose format differs.
    pub serial: Result<String, String>,
}

/// The CanoKey admin applet.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct CanoKeyFacts {
    pub firmware: Option<String>,
}

/// The YubiKey OTP/management serial read.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct YubiKeyOtpFacts {
    pub serial_read: bool,
}

/// A Molto2 (100 slots, 0–99).
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct MoltoFacts {
    /// The full serial; shortened when rendered.
    pub serial: String,
}

/// A single-profile programmable token.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct ProgFacts {
    pub model: Option<String>,
    /// The full serial; shortened when rendered.
    pub serial: String,
}

/// Everything the report says about one key. A part set to `None` is one
/// the key doesn't have.
#[derive(Default)]
#[non_exhaustive]
pub struct KeyFacts {
    /// The key's number in `list`; `None` when the report covers one key.
    pub number: Option<usize>,
    pub vendor: String,
    pub model: String,
    /// `"key"`, `"token"` or `"prog-token"`, as `list --json` says.
    pub kind: &'static str,
    /// The firmware `list` shows for the key (empty when it shows none).
    pub firmware: String,
    pub reader: Option<String>,
    pub usb: UsbFacts,
    pub atr: Option<PartOutcome<Vec<u8>>>,
    pub fido: Option<PartOutcome<FidoFacts>>,
    /// The Token2 OTP applet answered the scan's SELECT.
    pub token2_otp: bool,
    pub yubikey_otp: Option<PartOutcome<YubiKeyOtpFacts>>,
    pub oath: Option<PartOutcome<OathFacts>>,
    pub openpgp: Option<PartOutcome<OpenPgpFacts>>,
    pub piv: Option<PartOutcome<PivFacts>>,
    pub feitian_otp: Option<PartOutcome<FeitianOtpFacts>>,
    pub trustkey_otp: Option<PartOutcome<TrustKeyOtpFacts>>,
    pub canokey: Option<PartOutcome<CanoKeyFacts>>,
    pub molto: Option<PartOutcome<MoltoFacts>>,
    pub prog: Option<PartOutcome<ProgFacts>>,
    /// The serials read from the key's parts, compared for "match/differ".
    pub serials: Vec<SerialPart>,
    /// `(former serial, serial)`: a former serial counts as the current one.
    pub serial_alias: Option<(String, String)>,
    /// Every full serial read, so free text can be cleaned of them.
    pub known: KnownSerials,
}
