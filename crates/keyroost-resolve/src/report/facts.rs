//! What the compatibility report says about one key, as plain data.
//!
//! These structs are the report's only input, and they have no field for
//! anything the report must never show: no names stored on a key or on this
//! computer, no account or credential names, no certificate subjects, no
//! OpenPGP name, URL, fingerprints or AID hex, no CHUID contents, no slot
//! titles. A full serial is held only where the renderer shortens it, and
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

/// The OATH applet: its version and whether a password is set.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct OathFacts {
    pub version: Option<(u8, u8, u8)>,
    pub password_set: bool,
}

/// One OpenPGP key slot.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct PgpSlotFacts {
    /// The algorithm attributes as `openpgp info` words them.
    pub algorithm: String,
    /// `Some(true)` a key is there, `Some(false)` none, `None` unknown.
    pub key_present: Option<bool>,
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
    /// Retry counters: PW1, reset code, PW3.
    pub tries: (u8, u8, u8),
    /// The KDF label (`off`, `on (SHA-256)`, …); `None` when unreadable.
    pub kdf: Option<String>,
    pub reset_code_set: bool,
    /// Signature, decryption, authentication.
    pub slots: [PgpSlotFacts; 3],
}

impl OpenPgpFacts {
    /// Build the facts from the AID and the reads `openpgp info` makes. The
    /// AID gives only the spec version and the manufacturer; it is never
    /// kept.
    pub fn from_parts(
        aid: &[u8],
        algorithms: [String; 3],
        tries: (u8, u8, u8),
        kdf: Option<String>,
        serial: Option<String>,
        key_present: [Option<bool>; 3],
    ) -> Self {
        let [sig, dec, aut] = algorithms;
        let [p_sig, p_dec, p_aut] = key_present;
        let slot = |algorithm, key_present| PgpSlotFacts {
            algorithm,
            key_present,
        };
        Self {
            version: keyroost_openpgp::aid_version(aid),
            manufacturer: keyroost_openpgp::aid_manufacturer_id(aid),
            serial,
            tries,
            kdf,
            reset_code_set: tries.1 > 0,
            slots: [slot(sig, p_sig), slot(dec, p_dec), slot(aut, p_aut)],
        }
    }

    /// [`Self::from_parts`] from an `openpgp info` status read. Name, URL
    /// and fingerprints are never passed on: a fingerprint only says whether
    /// its slot holds a key ([`pgp_key_present`]), together with
    /// `key_read`, whether each slot's public key read back.
    pub fn from_status(
        st: &keyroost_transport::OpenPgpStatus,
        key_read: [Option<bool>; 3],
    ) -> Self {
        use keyroost_openpgp::KeyCrt;
        let [r_sig, r_dec, r_aut] = key_read;
        let key_present = [
            pgp_key_present(&st.fingerprint_sig, r_sig),
            pgp_key_present(&st.fingerprint_dec, r_dec),
            pgp_key_present(&st.fingerprint_aut, r_aut),
        ];
        Self::from_parts(
            &st.aid,
            [
                st.algorithm_label(KeyCrt::Sign),
                st.algorithm_label(KeyCrt::Decrypt),
                st.algorithm_label(KeyCrt::Auth),
            ],
            (st.tries_pw1, st.tries_rc, st.tries_pw3),
            st.kdf.as_ref().map(|k| k.label()),
            st.serial_text(),
            key_present,
        )
    }
}

/// Whether an OpenPGP slot holds a key, as `openpgp info` tells: its
/// fingerprint in the application data is set, or its public key read back
/// (`key_read`). An all-zero fingerprint with no key read back is no key.
pub fn pgp_key_present(fingerprint: &[u8; 20], key_read: Option<bool>) -> Option<bool> {
    Some(fingerprint.iter().any(|&b| b != 0) || key_read == Some(true))
}

/// One PIV slot: occupancy only, never a certificate's subject or contents.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct PivSlotFacts {
    /// The slot as `piv info` names it (`authentication (9A)`).
    pub slot: String,
    pub cert_present: bool,
    /// `"present"`, `"absent"` or `"unknown"`.
    pub key: &'static str,
    /// The key algorithm, when the card names one.
    pub algorithm: Option<String>,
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
    pub pin_retries: Option<u8>,
    pub puk_retries: Option<u8>,
    /// Only whether a CHUID is there: never its FASC-N or GUID.
    pub chuid_present: bool,
    pub slots: Vec<PivSlotFacts>,
}

impl PivFacts {
    /// Build the facts from a PIV status read, the slots' key algorithms,
    /// the retired slots in use, the management key algorithm and the PUK
    /// retries. Certificate subjects are never an input.
    pub fn from_status(
        status: &keyroost_transport::PivStatus,
        algorithms: &[(keyroost_piv::Slot, Option<keyroost_piv::KeyAlg>)],
        retired_in_use: &[keyroost_transport::PivSlotStatus],
        mgmt: Option<keyroost_piv::MgmtAlg>,
        puk_remaining: Option<u8>,
    ) -> Self {
        use keyroost_transport::SlotKeyPresence;
        // `applet_name` is empty when the token named nothing itself; fall
        // back to the fingerprint's name, as `piv info` does.
        let name = if status.applet_name.is_empty() {
            status.applet_fingerprint.applet_name().to_string()
        } else {
            status.applet_name.clone()
        };
        let applet = format!("{name} ({})", status.applet_fingerprint);
        // The token's own firmware, appended only when it differs from the
        // applet version (as `piv info` prints it).
        let fw_suffix = status
            .version_firmware
            .as_deref()
            .filter(|fw| Some(*fw) != status.version.as_deref())
            .map(|fw| format!(" (FW v{})", keyroost_piv::format_version_bytes(fw)));
        let version = match (status.version.as_deref(), fw_suffix) {
            (Some(v), suffix) => Some(format!(
                "{}{}",
                keyroost_piv::fingerprint::format_applet_version(status.applet_fingerprint, v),
                suffix.unwrap_or_default()
            )),
            (None, Some(suffix)) => Some(format!("(unavailable){suffix}")),
            (None, None) => None,
        };
        let slots = status
            .slots
            .iter()
            .chain(retired_in_use)
            .map(|s| PivSlotFacts {
                slot: s.slot.label(),
                cert_present: s.cert_present,
                key: match s.key {
                    SlotKeyPresence::Present => "present",
                    SlotKeyPresence::NoKey => "absent",
                    _ => "unknown",
                },
                algorithm: algorithms
                    .iter()
                    .find(|(slot, _)| *slot == s.slot)
                    .and_then(|(_, alg)| *alg)
                    .map(|alg| alg.label().to_string()),
            })
            .collect();
        Self {
            applet,
            version,
            serial: status.serial.map(keyroost_piv::format_serial_short),
            mgmt_key: mgmt.map(|m| m.label().to_string()),
            pin_retries: status.pin_retries,
            puk_retries: puk_remaining,
            chuid_present: status.chuid.is_some(),
            slots,
        }
    }
}

/// The Feitian OTP applet.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct FeitianOtpFacts {
    pub version: Option<(u8, u8, u8)>,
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
    /// Device clock minus this computer's, in seconds.
    pub clock_drift_s: i64,
}

/// A single-profile programmable token.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct ProgFacts {
    pub model: Option<String>,
    /// The full serial; shortened when rendered.
    pub serial: String,
    /// Device clock minus this computer's, in seconds.
    pub clock_drift_s: i64,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slot_holds_a_key_when_its_fingerprint_is_set_or_its_key_reads_back() {
        let zero = [0u8; 20];
        let mut set = [0u8; 20];
        set[19] = 1;
        // The fingerprint in the application data decides.
        assert_eq!(pgp_key_present(&zero, None), Some(false));
        assert_eq!(pgp_key_present(&set, None), Some(true));
        // A key whose public key reads back is there even with no fingerprint
        // (as `openpgp info` says: "(none), but a key is present").
        assert_eq!(pgp_key_present(&zero, Some(true)), Some(true));
        assert_eq!(pgp_key_present(&set, Some(false)), Some(true));
    }
}
