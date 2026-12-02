//! Turning a card's KDF setting on or off: what the card needs, read
//! without a PIN, and the refusals made before any PIN is asked.
//!
//! The switch writes the setting (`F9`) and then sets the PINs back to the
//! ones the user typed, in the new form. A card either resets its PINs to
//! the defaults on that write or keeps them as stored, so keyroost keeps a
//! recovery record ([`KdfJournal`]) from just before the write until the
//! PINs are set: a run that was cut off after the write is finished by the
//! next run of the same change, never reported as "already on".

use super::{decode_kdf_reply, ok_or_apdu, OpenPgpKdf, OpenPgpSession, Tx};
use crate::TransportError;
use keyroost_openpgp as pgp;

/// The fewest admin PIN tries the switch starts with. A correct admin PIN
/// refills the counter, so only a typo spends a try before the write, and a
/// card behaving unexpectedly after it can cost one more, from a full
/// counter: with two left, the switch can never block the admin PIN.
pub const KDF_MIN_ADMIN_TRIES: u8 = 2;

/// The setting a switch asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfTarget {
    /// PINs hashed on the computer before they reach the card.
    On,
    /// PINs sent to the card as typed.
    Off,
}

impl KdfTarget {
    /// `on` or `off`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            KdfTarget::On => "on",
            KdfTarget::Off => "off",
        }
    }

    /// What the change does, shown before the PINs are asked for.
    #[must_use]
    pub fn confirmation(self) -> String {
        format!(
            "Turning KDF {} changes how your PINs are sent to this card. Keys on the card stay. \
             Any reset code is cleared. Your PINs stay the same.",
            self.word()
        )
    }

    /// The target a card's current setting already is; `None` when the
    /// setting is unsupported or unrecognized.
    fn of(kdf: &OpenPgpKdf) -> Option<KdfTarget> {
        match kdf {
            OpenPgpKdf::Off => Some(KdfTarget::Off),
            OpenPgpKdf::On(_) => Some(KdfTarget::On),
            _ => None,
        }
    }
}

/// What a card did to its PINs when the KDF setting was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinBehavior {
    /// Set both PINs to the defaults (user 123456, admin 12345678) in the
    /// new form.
    Reset,
    /// Kept both PINs as stored, in the old form.
    Kept,
}

/// The recovery record of one card's switch: kept from just before the
/// setting is written until the PINs are set back. It holds the card's AID,
/// the old and new settings, and how far the run got; never a PIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KdfJournalRecord {
    /// The card's application identifier (the record's key).
    pub aid: Vec<u8>,
    /// The setting the change asked for.
    pub target: KdfTarget,
    /// The `F9` value before the change (empty when the card had none).
    pub old: Vec<u8>,
    /// The `F9` value written.
    pub new: Vec<u8>,
    /// How the card treated its PINs on the write; `None` until known.
    pub pins: Option<PinBehavior>,
    /// The user PIN is set back.
    pub user_pin_set: bool,
    /// The admin PIN is set back.
    pub admin_pin_set: bool,
}

/// Where recovery records are kept, one per card (by AID). The front end
/// provides it (a file per card); the transport only calls it.
pub trait KdfJournal {
    /// The record for `aid`, if any. A record that can't be read is `None`.
    fn load(&mut self, aid: &[u8]) -> Option<KdfJournalRecord>;
    /// Keep `record`, replacing any earlier one for its AID.
    ///
    /// # Errors
    ///
    /// When the record could not be kept.
    fn save(&mut self, record: &KdfJournalRecord) -> std::io::Result<()>;
    /// Drop the record for `aid`.
    ///
    /// # Errors
    ///
    /// When the record could not be dropped.
    fn clear(&mut self, aid: &[u8]) -> std::io::Result<()>;
}

/// An earlier switch on this card, from its recovery record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfPending {
    /// No record.
    None,
    /// The card holds the record's new setting: the change was written and
    /// its PINs may not be set back yet. Running the same change again
    /// finishes it.
    Finish(KdfJournalRecord),
    /// The card holds another setting, so the change never reached it (or
    /// was undone elsewhere). The switch drops the record and starts fresh.
    Stale,
}

/// Why a switch is refused before any PIN is asked; nothing was sent to
/// the card but public reads.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KdfRefusal {
    /// The card doesn't announce the KDF setting.
    NotSupported,
    /// The card's setting is one keyroost doesn't recognize.
    Unrecognized(pgp::KdfError),
    /// The card is already in the asked-for state.
    AlreadyInState(KdfTarget),
    /// A YubiKey with keys on it, which refuses the write.
    KeysOnYubiKey,
    /// Fewer admin PIN tries left than [`KDF_MIN_ADMIN_TRIES`].
    AdminTriesLow(u8),
    /// The user PIN is blocked, and the change needs it.
    UserPinBlocked,
    /// An earlier change to this target isn't finished; the opposite
    /// change waits until it is.
    OtherChangeUnfinished(KdfTarget),
}

impl std::fmt::Display for KdfRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KdfRefusal::NotSupported => write!(
                f,
                "this card doesn't support the KDF setting; nothing was changed"
            ),
            KdfRefusal::Unrecognized(e) => write!(
                f,
                "this card's KDF setting is one keyroost doesn't recognize ({e}); \
                 nothing was changed"
            ),
            KdfRefusal::AlreadyInState(t) => {
                write!(f, "KDF is already {}; nothing was changed.", t.word())
            }
            KdfRefusal::KeysOnYubiKey => write!(
                f,
                "this YubiKey only allows changing the KDF setting with no keys on it; \
                 nothing was changed"
            ),
            KdfRefusal::AdminTriesLow(n) => write!(
                f,
                "the admin PIN has {n} {} left, and this change needs at least \
                 {KDF_MIN_ADMIN_TRIES}; nothing was changed",
                if *n == 1 { "try" } else { "tries" }
            ),
            KdfRefusal::UserPinBlocked => write!(
                f,
                "the user PIN is blocked, and this change needs it; nothing was changed"
            ),
            KdfRefusal::OtherChangeUnfinished(t) => write!(
                f,
                "an earlier change turning KDF {w} didn't finish; turn KDF {w} again to \
                 finish it; nothing was changed",
                w = t.word()
            ),
        }
    }
}

impl std::error::Error for KdfRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KdfRefusal::Unrecognized(e) => Some(e),
            _ => None,
        }
    }
}

/// What turning KDF on or off needs to know about a card, read without a
/// PIN: Application Related Data (`6E`), the setting (`F9`), and on a
/// YubiKey its firmware (`F1`) and Key Information (`DE`); plus the
/// card's recovery record, if any.
#[non_exhaustive]
#[derive(Debug, Clone)]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "`current`, `max_pw1` and `max_pw3` are read by the switch itself (the next change)"
    )
)]
pub struct KdfSwitchCheck {
    /// The card's application identifier.
    pub aid: Vec<u8>,
    /// The card's setting.
    pub kdf: OpenPgpKdf,
    /// The switch was checked on this card family (see
    /// [`pgp::kdf_switch_tested`]); other families are experimental. False
    /// when the card doesn't support the setting.
    pub tested: bool,
    /// On a YubiKey, whether Key Information lists a key; `None` on other
    /// cards, or when it couldn't be read.
    pub yubikey_keys_present: Option<bool>,
    /// User PIN (PW1) tries left.
    pub tries_pw1: u8,
    /// Admin PIN (PW3) tries left.
    pub tries_pw3: u8,
    /// An earlier switch on this card.
    pub pending: KdfPending,
    /// The `F9` value, without an envelope; empty when the card has none.
    current: Vec<u8>,
    /// The longest user PIN the card takes (`C4` byte 1, format bit cleared).
    max_pw1: u8,
    /// The longest admin PIN the card takes (`C4` byte 3).
    max_pw3: u8,
}

impl KdfSwitchCheck {
    /// The change to offer: the opposite of the card's setting, or the
    /// earlier change when it is unfinished. `None` when the card doesn't
    /// support the setting or it isn't recognized.
    #[must_use]
    pub fn offered(&self) -> Option<KdfTarget> {
        let state = KdfTarget::of(&self.kdf)?;
        if let KdfPending::Finish(rec) = &self.pending {
            return Some(rec.target);
        }
        Some(match state {
            KdfTarget::On => KdfTarget::Off,
            KdfTarget::Off => KdfTarget::On,
        })
    }

    /// Why switching to `target` is refused before any PIN is asked, or
    /// `None` when it may go ahead. Checked in this order: support, a
    /// recognized setting, an unfinished opposite change, already in that
    /// state, keys on a YubiKey, admin tries, a blocked user PIN. Finishing
    /// an earlier change writes no setting, so the state and the keys
    /// don't count for it; it needs the user PIN only while the card's PIN
    /// behavior is still unknown.
    #[must_use]
    pub fn refusal(&self, target: KdfTarget) -> Option<KdfRefusal> {
        let state = match &self.kdf {
            OpenPgpKdf::NotSupported => return Some(KdfRefusal::NotSupported),
            OpenPgpKdf::Unrecognized(e) => return Some(KdfRefusal::Unrecognized(e.clone())),
            kdf => KdfTarget::of(kdf),
        };
        let finishing = match &self.pending {
            KdfPending::Finish(rec) if rec.target != target => {
                return Some(KdfRefusal::OtherChangeUnfinished(rec.target));
            }
            KdfPending::Finish(rec) => Some(rec),
            _ => None,
        };
        if finishing.is_none() {
            if state == Some(target) {
                return Some(KdfRefusal::AlreadyInState(target));
            }
            if self.yubikey_keys_present == Some(true) {
                return Some(KdfRefusal::KeysOnYubiKey);
            }
        }
        if self.tries_pw3 < KDF_MIN_ADMIN_TRIES {
            return Some(KdfRefusal::AdminTriesLow(self.tries_pw3));
        }
        let probe_needed = finishing.is_none_or(|rec| rec.pins.is_none());
        if self.tries_pw1 == 0 && probe_needed {
            return Some(KdfRefusal::UserPinBlocked);
        }
        None
    }

    /// What the change does, shown before the PINs are asked for: for a
    /// run that finishes an earlier change, that the PINs typed now become
    /// the card's (the card may already hold the defaults, so the typed
    /// user PIN can't be checked against the old one); else
    /// [`KdfTarget::confirmation`].
    #[must_use]
    pub fn confirmation(&self, target: KdfTarget) -> String {
        match self.pending {
            KdfPending::Finish(_) => "keyroost will finish the earlier change and set your PINs \
                                      to the ones you type now."
                .to_string(),
            _ => target.confirmation(),
        }
    }
}

impl OpenPgpSession {
    /// Read what turning KDF on or off needs to know about this card,
    /// without a PIN, and look up its recovery record in `journal` (read
    /// only). See [`KdfSwitchCheck::refusal`] for what is refused.
    ///
    /// # Errors
    ///
    /// A failed Application Related Data or KDF setting read.
    pub fn kdf_switch_check(
        &mut self,
        journal: &mut dyn KdfJournal,
    ) -> Result<KdfSwitchCheck, TransportError> {
        read_check(&mut |apdu| self.transmit_full(apdu), journal)
    }
}

/// [`OpenPgpSession::kdf_switch_check`] over any card exchange. Reads, in
/// order: `6E`; `F9` only when `C0` announces the setting; on a Yubico
/// card `F1` and then `DE`, both best effort.
fn read_check(tx: &mut Tx, journal: &mut dyn KdfJournal) -> Result<KdfSwitchCheck, TransportError> {
    let (bytes, sw) = tx(&pgp::get_application_related_data())?;
    ok_or_apdu("get application related data", sw)?;
    let ard = pgp::parse_application_related_data(&bytes).map_err(TransportError::OpenPgpParse)?;
    let mut check = KdfSwitchCheck {
        aid: ard.aid,
        kdf: OpenPgpKdf::NotSupported,
        tested: false,
        yubikey_keys_present: None,
        tries_pw1: ard.pw_status.tries_pw1,
        tries_pw3: ard.pw_status.tries_pw3,
        pending: KdfPending::None,
        current: Vec::new(),
        max_pw1: ard.pw_status.max_pw1 & 0x7F,
        max_pw3: ard.pw_status.max_pw3 & 0x7F,
    };
    if !ard.kdf_supported {
        return Ok(check);
    }

    let (bytes, sw) = tx(&pgp::get_kdf())?;
    check.kdf = OpenPgpKdf::from_read(decode_kdf_reply(&bytes, sw)?);
    if sw == pgp::SW_OK {
        check.current = without_f9_envelope(&bytes).to_vec();
    }

    let mut yubico_firmware = None;
    if pgp::aid_manufacturer_id(&check.aid) == Some(pgp::MANUFACTURER_ID_YUBICO) {
        yubico_firmware = match tx(&pgp::get_yubico_version()) {
            Ok((reply, pgp::SW_OK)) => pgp::parse_yubico_version(&reply),
            _ => None,
        };
        // Unreadable leaves the run going: a write the card refuses for
        // its keys is caught then.
        check.yubikey_keys_present = match tx(&pgp::get_key_information()) {
            Ok((reply, pgp::SW_OK)) => pgp::parse_key_information(&reply)
                .ok()
                .map(|k| k.any_key_present()),
            _ => None,
        };
    }
    check.tested = pgp::kdf_switch_tested(&check.aid, yubico_firmware);

    check.pending = match journal.load(&check.aid) {
        None => KdfPending::None,
        Some(rec) if same_setting(&check.current, &rec.new) => KdfPending::Finish(rec),
        Some(_) => KdfPending::Stale,
    };
    Ok(check)
}

/// A `GET DATA F9` reply's value: the bare value, or the inside of one
/// `F9` envelope (as [`pgp::parse_kdf`] takes it).
fn without_f9_envelope(bytes: &[u8]) -> &[u8] {
    match pgp::parse_tlvs(bytes).as_deref() {
        Ok([one]) if one.tag == pgp::TAG_KDF => one.value,
        _ => bytes,
    }
}

/// Whether two `F9` values are the same setting, compared parsed (so an
/// empty value and `81 01 00` are both off). An unrecognized one matches
/// nothing.
fn same_setting(a: &[u8], b: &[u8]) -> bool {
    matches!((pgp::parse_kdf(a), pgp::parse_kdf(b)), (Ok(x), Ok(y)) if x == y)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    // --- helpers ----------------------------------------------------------

    fn hexbytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// One BER-TLV with a one-byte tag, in the short or long length form.
    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match value.len() {
            n if n < 0x80 => v.push(n as u8),
            n if n < 0x100 => v.extend([0x81, n as u8]),
            n => v.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        v.extend_from_slice(value);
        v
    }

    /// A command APDU: header, `Lc`, body.
    fn apdu(header: [u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = header.to_vec();
        v.push(body.len() as u8);
        v.extend_from_slice(body);
        v
    }

    /// The spec's example KDF setting (§4.3.2: SHA-256, count 100000, salts
    /// "01234567", 10..17, "ABCDEFGH") in the 110-byte form keyroost writes.
    /// The low count keeps debug test runs fast.
    fn spec_do() -> Vec<u8> {
        pgp::kdf_on_value(
            0x0001_86A0,
            b"01234567",
            &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
            b"ABCDEFGH",
        )
        .unwrap()
    }

    /// Another "on" value: the spec's count, other salts.
    fn other_on_value() -> Vec<u8> {
        pgp::kdf_on_value(0x0001_86A0, b"salt-usr", b"salt-rst", b"salt-adm").unwrap()
    }

    /// `spec_do`'s derived defaults: "123456" under the user salt,
    /// "12345678" under the admin salt.
    const SPEC_87: &str = "773784A602B6C81E3F092F4D7D00E17CC822D88F7360FCF2D2EF2D9D901F44B6";
    const SPEC_88: &str = "2675D6164A0D4827D1D00C7EEA620D015C00030A1CAB38B4D0DD600B27DC9630";

    const OK: u16 = pgp::SW_OK;
    const DEFAULT_USER: &[u8] = b"123456";
    const DEFAULT_ADMIN: &[u8] = b"12345678";
    /// The PINs the switch tests type.
    const USER: &[u8] = b"654321";
    const ADMIN: &[u8] = b"87654321";
    /// Every model card's PIN counters start, and refill, at this.
    const MODEL_MAX_TRIES: u8 = 3;

    // --- the model card -----------------------------------------------------

    /// What a model card does to its PINs when the KDF setting is written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Behavior {
        /// Sets both PINs to the defaults in the new form, and drops the
        /// reset code (YubiKey, Token2).
        ResetsPins,
        /// Keeps both PINs as stored (Nitrokey 3).
        KeepsPins,
        /// Sets only the user PIN to its default in the new form and keeps
        /// the admin PIN: a card fitting neither kind.
        ResetsUserOnly,
        /// Keeps both PINs, but answers the first user-PIN VERIFY after the
        /// write with this status word: a card with a strange probe answer.
        ProbeAnswers(u16),
    }

    /// A stateful OpenPGP card. It answers from its state the commands the
    /// KDF check and switch send, records every APDU in `sent`, and panics
    /// on any other command, so a test fails on a command it didn't expect.
    ///
    /// PINs are stored as the bytes the card compares (with KDF on, the
    /// derived value). VERIFY with a body checks a PIN; without one it
    /// reports the state (`9000`, or `63Cx`). CHANGE REFERENCE DATA splits
    /// its body by the stored PIN's length. RESET RETRY COUNTER, PUT F9 and
    /// PUT D3 need the admin PIN verified (`6982`).
    struct ModelCard {
        manufacturer: u16,
        /// OpenPGP card spec version, AID bytes 6..8.
        version: [u8; 2],
        /// The Extended Capabilities (`C0`) KDF bit.
        kdf_bit: bool,
        /// The stored KDF setting, bare. Empty: never written, GET F9
        /// answers `6A88`.
        f9: Vec<u8>,
        /// Answer GET F9 inside an `F9` envelope.
        f9_enveloped: bool,
        pw1: Vec<u8>,
        pw3: Vec<u8>,
        /// The reset code; `None` when unset.
        rc: Option<Vec<u8>>,
        tries_pw1: u8,
        tries_rc: u8,
        tries_pw3: u8,
        /// `C4` bytes 1 and 3.
        max_pw1: u8,
        max_pw3: u8,
        pw1_verified: bool,
        pw3_verified: bool,
        /// Keys in the signature, decryption and authentication slots. A
        /// Yubico model refuses a KDF write (`6985`) with any present.
        keys: [bool; 3],
        /// The Key Information (`DE`) reply; `None` answers `6A88`.
        de: Option<Vec<u8>>,
        /// The Yubico version (`F1`) reply; `None` answers `6D00`.
        fw: Option<[u8; 3]>,
        behavior: Behavior,
        /// The write drops the admin PIN's verified state (Gnuk, from its
        /// source).
        drops_admin_on_write: bool,
        /// Answer PUT F9 with this, changing nothing.
        f9_write_sw: Option<u16>,
        /// After a write was taken, GET F9 answers this instead.
        f9_read_back: Option<Vec<u8>>,
        /// A PUT F9 was taken.
        f9_written: bool,
        /// The answer the next user-PIN VERIFY gets ([`Behavior::ProbeAnswers`]).
        probe_answer: Option<u16>,
        sent: Vec<Vec<u8>>,
        /// Wrong admin / user PINs presented.
        admin_failures: u32,
        user_failures: u32,
    }

    /// The model's Key Information for `keys`, with the attestation key
    /// (`81`) a YubiKey also lists.
    fn key_info(keys: [bool; 3]) -> Vec<u8> {
        let mut v = Vec::new();
        for (i, present) in keys.iter().enumerate() {
            v.extend([i as u8 + 1, u8::from(*present)]);
        }
        v.extend([0x81, 0x02]);
        v
    }

    impl ModelCard {
        /// KDF supported and off (`81 01 00`), PINs [`USER`] and [`ADMIN`]
        /// as typed, no reset code, no keys, spec 3.4.
        fn new(manufacturer: u16, behavior: Behavior) -> Self {
            ModelCard {
                manufacturer,
                version: [3, 4],
                kdf_bit: true,
                f9: pgp::KDF_OFF_VALUE.to_vec(),
                f9_enveloped: false,
                pw1: USER.to_vec(),
                pw3: ADMIN.to_vec(),
                rc: None,
                tries_pw1: MODEL_MAX_TRIES,
                tries_rc: 0,
                tries_pw3: MODEL_MAX_TRIES,
                max_pw1: 0x7F,
                max_pw3: 0x7F,
                pw1_verified: false,
                pw3_verified: false,
                keys: [false; 3],
                de: Some(key_info([false; 3])),
                fw: None,
                behavior,
                drops_admin_on_write: false,
                f9_write_sw: None,
                f9_read_back: None,
                f9_written: false,
                probe_answer: None,
                sent: Vec::new(),
                admin_failures: 0,
                user_failures: 0,
            }
        }

        /// A Nitrokey 3: keeps its PINs.
        fn nitrokey() -> Self {
            Self::new(pgp::MANUFACTURER_ID_NITROKEY, Behavior::KeepsPins)
        }

        /// A Token2 PIN+: resets its PINs.
        fn token2() -> Self {
            Self::new(pgp::MANUFACTURER_ID_TOKEN2, Behavior::ResetsPins)
        }

        /// A YubiKey 5.7.4: resets its PINs, answers `F1`, and lists its
        /// keys in `DE` (`0100020003008102` with none).
        fn yubikey() -> Self {
            ModelCard {
                fw: Some([0x05, 0x07, 0x04]),
                ..Self::new(pgp::MANUFACTURER_ID_YUBICO, Behavior::ResetsPins)
            }
        }

        /// KDF on as `value` says, with `user` and `admin` stored in that
        /// form.
        fn with_kdf(mut self, value: &[u8], user: &[u8], admin: &[u8]) -> Self {
            let kdf = pgp::parse_kdf(value).unwrap();
            self.f9 = value.to_vec();
            self.pw1 = kdf.derive(pgp::PinRole::User, user).to_vec();
            self.pw3 = kdf.derive(pgp::PinRole::Admin, admin).to_vec();
            self
        }

        /// Keys in these slots, listed in `DE` too.
        fn with_keys(mut self, keys: [bool; 3]) -> Self {
            self.keys = keys;
            self.de = Some(key_info(keys));
            self
        }

        fn tx(&mut self) -> impl FnMut(&[u8]) -> Result<(Vec<u8>, u16), TransportError> + '_ {
            move |apdu| Ok(self.answer(apdu))
        }

        fn aid(&self) -> Vec<u8> {
            let mut aid = vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];
            aid.extend(self.version);
            aid.extend(self.manufacturer.to_be_bytes());
            aid.extend([0x12, 0x34, 0x56, 0x78, 0x00, 0x00]);
            aid
        }

        fn pw_status(&self) -> Vec<u8> {
            vec![
                0x01,
                self.max_pw1,
                0x7F,
                self.max_pw3,
                self.tries_pw1,
                self.tries_rc,
                self.tries_pw3,
            ]
        }

        /// The `6E` reply, in its envelope.
        fn ard(&self) -> Vec<u8> {
            let c0 = [
                if self.kdf_bit { 0x7D } else { 0x7C },
                0,
                0x0B,
                0xFE,
                8,
                0,
                0,
                0xFF,
                0,
                0,
            ];
            let attrs = [0x01, 0x08, 0x00, 0x00, 0x11, 0x00];
            let disc = [
                tlv(0xC0, &c0),
                tlv(0xC1, &attrs),
                tlv(0xC2, &attrs),
                tlv(0xC3, &attrs),
                tlv(0xC4, &self.pw_status()),
                tlv(0xC5, &[0u8; 60]),
            ]
            .concat();
            tlv(0x6E, &[tlv(0x4F, &self.aid()), tlv(0x73, &disc)].concat())
        }

        fn answer(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
            self.sent.push(apdu.to_vec());
            let data = apdu.get(5..).unwrap_or_default().to_vec();
            match (apdu[1], u16::from_be_bytes([apdu[2], apdu[3]])) {
                (0xCA, 0x006E) => (self.ard(), OK),
                (0xCA, 0x00F9) => self.get_f9(),
                (0xCA, 0x00DE) => self.de.clone().map_or((vec![], 0x6A88), |d| (d, OK)),
                (0xCA, 0x00C4) => (self.pw_status(), OK),
                (0xF1, 0x0000) => self.fw.map_or((vec![], 0x6D00), |f| (f.to_vec(), OK)),
                (0x20, 0x0081..=0x0083) => (vec![], self.verify(apdu[3], &data)),
                (0x24, 0x0081 | 0x0083) => (vec![], self.change(apdu[3], &data)),
                (0x2C, 0x0281) => (vec![], self.reset_retry_counter(&data)),
                (0xDA, 0x00F9) => (vec![], self.put_f9(&data)),
                (0xDA, 0x00D3) => (vec![], self.put_reset_code(&data)),
                _ => panic!("the model card doesn't know {apdu:02X?}"),
            }
        }

        fn get_f9(&self) -> (Vec<u8>, u16) {
            let value = match &self.f9_read_back {
                Some(v) if self.f9_written => v.clone(),
                _ => self.f9.clone(),
            };
            if value.is_empty() {
                (vec![], 0x6A88)
            } else if self.f9_enveloped {
                (tlv(0xF9, &value), OK)
            } else {
                (value, OK)
            }
        }

        /// Compare a presented PIN, counting a wrong one.
        fn check_pin(stored: &[u8], given: &[u8], tries: &mut u8, failures: &mut u32) -> u16 {
            if *tries == 0 {
                return 0x6983;
            }
            if given == stored {
                *tries = MODEL_MAX_TRIES;
                OK
            } else {
                *tries -= 1;
                *failures += 1;
                0x63C0 | u16::from(*tries)
            }
        }

        fn verify(&mut self, pw_ref: u8, data: &[u8]) -> u16 {
            let admin = pw_ref == pgp::PW3_ADMIN;
            if data.is_empty() {
                let (verified, tries) = if admin {
                    (self.pw3_verified, self.tries_pw3)
                } else {
                    (self.pw1_verified, self.tries_pw1)
                };
                return if verified {
                    OK
                } else {
                    0x63C0 | u16::from(tries)
                };
            }
            if !admin {
                if let Some(sw) = self.probe_answer.take() {
                    return sw;
                }
            }
            let sw = if admin {
                Self::check_pin(
                    &self.pw3,
                    data,
                    &mut self.tries_pw3,
                    &mut self.admin_failures,
                )
            } else {
                Self::check_pin(
                    &self.pw1,
                    data,
                    &mut self.tries_pw1,
                    &mut self.user_failures,
                )
            };
            if admin {
                self.pw3_verified = sw == OK;
            } else {
                self.pw1_verified = sw == OK;
            }
            sw
        }

        fn change(&mut self, pw_ref: u8, data: &[u8]) -> u16 {
            let admin = pw_ref == pgp::PW3_ADMIN;
            let stored = if admin { &self.pw3 } else { &self.pw1 }.clone();
            if data.len() <= stored.len() {
                return 0x6700;
            }
            let (old, new) = data.split_at(stored.len());
            let sw = if admin {
                Self::check_pin(&stored, old, &mut self.tries_pw3, &mut self.admin_failures)
            } else {
                Self::check_pin(&stored, old, &mut self.tries_pw1, &mut self.user_failures)
            };
            if sw == OK {
                if admin {
                    self.pw3 = new.to_vec();
                } else {
                    self.pw1 = new.to_vec();
                }
            }
            sw
        }

        fn reset_retry_counter(&mut self, data: &[u8]) -> u16 {
            if !self.pw3_verified {
                return 0x6982;
            }
            self.pw1 = data.to_vec();
            self.tries_pw1 = MODEL_MAX_TRIES;
            OK
        }

        fn put_f9(&mut self, data: &[u8]) -> u16 {
            if let Some(sw) = self.f9_write_sw {
                return sw;
            }
            if !self.pw3_verified {
                return 0x6982;
            }
            if self.manufacturer == pgp::MANUFACTURER_ID_YUBICO && self.keys.contains(&true) {
                return 0x6985;
            }
            let Ok(kdf) = pgp::parse_kdf(data) else {
                return 0x6A80;
            };
            self.f9 = data.to_vec();
            self.f9_written = true;
            let default_user = kdf.derive(pgp::PinRole::User, DEFAULT_USER).to_vec();
            match self.behavior {
                Behavior::ResetsPins => {
                    self.pw1 = default_user;
                    self.pw3 = kdf.derive(pgp::PinRole::Admin, DEFAULT_ADMIN).to_vec();
                    self.tries_pw1 = MODEL_MAX_TRIES;
                    self.tries_pw3 = MODEL_MAX_TRIES;
                    self.rc = None;
                    self.tries_rc = 0;
                }
                Behavior::ResetsUserOnly => {
                    self.pw1 = default_user;
                    self.tries_pw1 = MODEL_MAX_TRIES;
                }
                Behavior::KeepsPins => {}
                Behavior::ProbeAnswers(sw) => self.probe_answer = Some(sw),
            }
            if self.drops_admin_on_write {
                self.pw3_verified = false;
            }
            OK
        }

        fn put_reset_code(&mut self, data: &[u8]) -> u16 {
            if !self.pw3_verified {
                return 0x6982;
            }
            if data.is_empty() {
                self.rc = None;
                self.tries_rc = 0;
            } else {
                self.rc = Some(data.to_vec());
                self.tries_rc = MODEL_MAX_TRIES;
            }
            OK
        }
    }

    // --- the in-memory journal ----------------------------------------------

    /// A [`KdfJournal`] in memory: one record per AID, every saved record
    /// in `history`, `cleared` counting clears, and `fail_save` making
    /// every save fail.
    #[derive(Default)]
    struct MemJournal {
        records: HashMap<Vec<u8>, KdfJournalRecord>,
        history: Vec<KdfJournalRecord>,
        cleared: usize,
        fail_save: bool,
    }

    impl MemJournal {
        /// A journal already holding `record` (not in `history`).
        fn holding(record: KdfJournalRecord) -> Self {
            let mut j = MemJournal::default();
            j.records.insert(record.aid.clone(), record);
            j
        }
    }

    impl KdfJournal for MemJournal {
        fn load(&mut self, aid: &[u8]) -> Option<KdfJournalRecord> {
            self.records.get(aid).cloned()
        }

        fn save(&mut self, record: &KdfJournalRecord) -> std::io::Result<()> {
            if self.fail_save {
                return Err(std::io::Error::other("the model journal refuses saves"));
            }
            self.history.push(record.clone());
            self.records.insert(record.aid.clone(), record.clone());
            Ok(())
        }

        fn clear(&mut self, aid: &[u8]) -> std::io::Result<()> {
            self.cleared += 1;
            self.records.remove(aid);
            Ok(())
        }
    }

    /// The check against `card`, as the session runs it.
    fn check_on(card: &mut ModelCard, journal: &mut MemJournal) -> KdfSwitchCheck {
        let mut tx = card.tx();
        read_check(&mut tx, journal).unwrap()
    }

    /// The record an interrupted "on" leaves on `card`.
    fn on_record(card: &ModelCard) -> KdfJournalRecord {
        KdfJournalRecord {
            aid: card.aid(),
            target: KdfTarget::On,
            old: hexbytes("810100"),
            new: spec_do(),
            pins: None,
            user_pin_set: false,
            admin_pin_set: false,
        }
    }

    fn is_pin_command(apdu: &[u8]) -> bool {
        matches!(apdu[1], 0x20 | 0x24 | 0x2C)
    }

    // --- the model itself -----------------------------------------------------

    #[test]
    fn the_model_card_checks_pins_and_admin_rights() {
        let mut card = ModelCard::nitrokey();
        let mut tx = card.tx();
        // Writes need the admin PIN verified.
        assert_eq!(tx(&pgp::put_kdf(&spec_do())).unwrap().1, 0x6982);
        assert_eq!(tx(&pgp::reset_retry_counter(USER)).unwrap().1, 0x6982);
        assert_eq!(tx(&pgp::clear_resetting_code()).unwrap().1, 0x6982);
        // A wrong PIN counts; a right one refills the counter.
        assert_eq!(tx(&pgp::verify(0x83, b"00000000")).unwrap().1, 0x63C2);
        assert_eq!(tx(&pgp::verify(0x83, &[])).unwrap().1, 0x63C2);
        assert_eq!(tx(&pgp::verify(0x81, b"000000")).unwrap().1, 0x63C2);
        assert_eq!(tx(&pgp::verify(0x83, ADMIN)).unwrap().1, OK);
        assert_eq!(tx(&pgp::verify(0x83, &[])).unwrap().1, OK);
        // CHANGE REFERENCE DATA splits by the stored length.
        assert_eq!(
            tx(&pgp::change_reference_data(0x83, ADMIN, b"abcdefgh"))
                .unwrap()
                .1,
            OK
        );
        assert_eq!(
            tx(&pgp::change_reference_data(0x83, b"abcdefg", b""))
                .unwrap()
                .1,
            0x6700
        );
        drop(tx);
        assert_eq!(card.pw3, b"abcdefgh");
        assert_eq!(card.tries_pw3, MODEL_MAX_TRIES);
        assert_eq!((card.admin_failures, card.user_failures), (1, 1));
        assert_eq!(card.tries_pw1, 2);
        // A blocked PIN answers 6983 whatever is sent.
        card.tries_pw1 = 0;
        let mut tx = card.tx();
        assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, 0x6983);
        assert_eq!(tx(&pgp::reset_retry_counter(USER)).unwrap().1, OK);
        assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, OK);
        drop(tx);
        assert_eq!(card.tries_pw1, MODEL_MAX_TRIES);
        assert_eq!(card.sent.len(), 13);
    }

    #[test]
    fn the_model_card_writes_the_setting_as_its_kind_does() {
        let on = pgp::parse_kdf(&spec_do()).unwrap();
        let derived = |role, pin: &[u8]| on.derive(role, pin).to_vec();
        let write = |mut card: ModelCard| {
            let mut tx = card.tx();
            assert_eq!(tx(&pgp::verify(0x83, ADMIN)).unwrap().1, OK);
            let sw = tx(&pgp::put_kdf(&spec_do())).unwrap().1;
            drop(tx);
            (card, sw)
        };

        let mut reset = ModelCard::token2();
        reset.rc = Some(b"resetcode".to_vec());
        let (reset, sw) = write(reset);
        assert_eq!(sw, OK);
        assert_eq!(reset.pw1, hexbytes(SPEC_87));
        assert_eq!(reset.pw3, hexbytes(SPEC_88));
        assert_eq!(reset.rc, None);
        assert!(reset.pw3_verified);

        let (mut kept, _) = write(ModelCard::nitrokey());
        assert_eq!((kept.pw1.as_slice(), kept.pw3.as_slice()), (USER, ADMIN));
        let mut tx = kept.tx();
        assert_eq!(tx(&pgp::get_kdf()).unwrap(), (spec_do(), OK));
        assert_eq!(
            tx(&apdu([0x00, 0xDA, 0x00, 0xD3], b"resetcode")).unwrap().1,
            OK
        );
        drop(tx);
        assert_eq!(kept.rc.as_deref(), Some(&b"resetcode"[..]));
        assert_eq!(kept.tx()(&pgp::clear_resetting_code()).unwrap().1, OK);
        assert_eq!(kept.rc, None);

        let (user_only, _) = write(ModelCard {
            behavior: Behavior::ResetsUserOnly,
            ..ModelCard::nitrokey()
        });
        assert_eq!(user_only.pw1, derived(pgp::PinRole::User, DEFAULT_USER));
        assert_eq!(user_only.pw3, ADMIN);

        let (mut odd, _) = write(ModelCard {
            behavior: Behavior::ProbeAnswers(0x6A80),
            ..ModelCard::nitrokey()
        });
        let mut tx = odd.tx();
        assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, 0x6A80);
        assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, OK);
        drop(tx);

        let (mut gnuk, _) = write(ModelCard {
            drops_admin_on_write: true,
            ..ModelCard::token2()
        });
        assert_eq!(
            gnuk.tx()(&pgp::reset_retry_counter(USER)).unwrap().1,
            0x6982
        );

        // A YubiKey with a key refuses the write and changes nothing.
        let (with_keys, sw) = write(ModelCard::yubikey().with_keys([false, true, false]));
        assert_eq!(sw, 0x6985);
        assert_eq!(with_keys.f9, pgp::KDF_OFF_VALUE);
        assert_eq!(
            with_keys.de.as_deref(),
            Some(&hexbytes("0100020103008102")[..])
        );

        // The overrides: a write status, then a different read-back.
        let (refused, sw) = write(ModelCard {
            f9_write_sw: Some(0x6A80),
            ..ModelCard::nitrokey()
        });
        assert_eq!(
            (sw, refused.f9.as_slice()),
            (0x6A80, &pgp::KDF_OFF_VALUE[..])
        );
        let mut differs = ModelCard {
            f9_read_back: Some(other_on_value()),
            ..ModelCard::nitrokey()
        };
        assert_eq!(differs.tx()(&pgp::get_kdf()).unwrap().0, pgp::KDF_OFF_VALUE);
        let (mut differs, _) = write(differs);
        assert_eq!(differs.tx()(&pgp::get_kdf()).unwrap().0, other_on_value());
        assert_eq!(differs.f9, spec_do());
    }

    #[test]
    fn the_memory_journal_keeps_one_record_per_card() {
        let card = ModelCard::nitrokey();
        let rec = on_record(&card);
        let mut j = MemJournal::default();
        assert_eq!(j.load(&rec.aid), None);
        j.save(&rec).unwrap();
        let later = KdfJournalRecord {
            pins: Some(PinBehavior::Kept),
            ..rec.clone()
        };
        j.save(&later).unwrap();
        assert_eq!(j.load(&rec.aid), Some(later.clone()));
        assert_eq!(j.history, [rec.clone(), later]);
        j.clear(&rec.aid).unwrap();
        assert_eq!((j.load(&rec.aid), j.cleared), (None, 1));
        j.fail_save = true;
        assert!(j.save(&rec).is_err());
        assert_eq!(j.load(&rec.aid), None);
        assert_eq!(MemJournal::holding(rec.clone()).load(&rec.aid), Some(rec));
    }

    // --- the check ----------------------------------------------------------

    #[test]
    fn check_reads_only_public_data() {
        let mut card = ModelCard::nitrokey();
        let mut journal = MemJournal::default();
        let check = check_on(&mut card, &mut journal);
        assert_eq!(card.sent, [hexbytes("00CA006E00"), hexbytes("00CA00F900")]);
        assert!(!card.sent.iter().any(|a| is_pin_command(a)));
        assert_eq!(check.aid, card.aid());
        assert_eq!(check.kdf, OpenPgpKdf::Off);
        assert!(check.tested);
        assert_eq!(check.yubikey_keys_present, None);
        assert_eq!((check.tries_pw1, check.tries_pw3), (3, 3));
        assert_eq!(check.pending, KdfPending::None);
        assert_eq!(check.offered(), Some(KdfTarget::On));
        assert_eq!(check.refusal(KdfTarget::On), None);
        assert_eq!(
            check.refusal(KdfTarget::Off).unwrap().to_string(),
            "KDF is already off; nothing was changed."
        );
        assert_eq!(check.current, pgp::KDF_OFF_VALUE);
        assert_eq!((check.max_pw1, check.max_pw3), (0x7F, 0x7F));
        // Nothing written to the journal.
        assert!(journal.history.is_empty());
        assert_eq!(journal.cleared, 0);
    }

    #[test]
    fn check_takes_the_setting_bare_enveloped_or_missing() {
        let mut card = ModelCard {
            f9_enveloped: true,
            ..ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN)
        };
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(check.current, spec_do());
        assert_eq!(check.kdf, OpenPgpKdf::On(pgp::KdfHash::Sha256));
        assert_eq!(check.offered(), Some(KdfTarget::Off));

        // A card that never stored a setting answers 6A88: off.
        let mut card = ModelCard {
            f9: Vec::new(),
            ..ModelCard::nitrokey()
        };
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(check.current, b"");
        assert_eq!(check.kdf, OpenPgpKdf::Off);

        // C4's top bit is a format flag, not part of the length.
        let mut card = ModelCard {
            max_pw1: 0xA0,
            max_pw3: 0x40,
            ..ModelCard::nitrokey()
        };
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!((check.max_pw1, check.max_pw3), (0x20, 0x40));
    }

    #[test]
    fn check_stops_on_a_failed_read() {
        let mut card = ModelCard::nitrokey();
        let mut tx = |apdu: &[u8]| {
            let reply = card.answer(apdu);
            Ok(if apdu == pgp::get_kdf() {
                (vec![], 0x6F00)
            } else {
                reply
            })
        };
        let err = read_check(&mut tx, &mut MemJournal::default()).unwrap_err();
        assert!(matches!(
            err,
            TransportError::Apdu {
                label: "openpgp get kdf setting",
                sw1: 0x6F,
                sw2: 0x00
            }
        ));

        let mut tx = |_: &[u8]| Ok((vec![], 0x6A82));
        let err = read_check(&mut tx, &mut MemJournal::default()).unwrap_err();
        assert!(matches!(err, TransportError::Apdu { sw1: 0x6A, .. }));
    }

    #[test]
    fn check_reads_the_yubikey_firmware_and_key_information() {
        let mut card = ModelCard::yubikey();
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(
            card.sent,
            [
                hexbytes("00CA006E00"),
                hexbytes("00CA00F900"),
                hexbytes("00F1000000"),
                hexbytes("00CA00DE00"),
            ]
        );
        assert!(check.tested);
        assert_eq!(check.yubikey_keys_present, Some(false));
        assert_eq!(check.refusal(KdfTarget::On), None);

        let mut card = ModelCard {
            de: Some(hexbytes("0101020003008102")),
            ..ModelCard::yubikey()
        };
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(check.yubikey_keys_present, Some(true));
        let refusal = check.refusal(KdfTarget::On);
        assert_eq!(refusal, Some(KdfRefusal::KeysOnYubiKey));
        assert_eq!(
            refusal.unwrap().to_string(),
            "this YubiKey only allows changing the KDF setting with no keys on it; \
             nothing was changed"
        );

        let mut card = ModelCard {
            fw: Some([0x05, 0x02, 0x02]),
            ..ModelCard::yubikey()
        };
        assert!(!check_on(&mut card, &mut MemJournal::default()).tested);

        let mut card = ModelCard {
            fw: None,
            ..ModelCard::yubikey()
        };
        assert!(!check_on(&mut card, &mut MemJournal::default()).tested);
        assert_eq!(card.sent.len(), 4);

        let mut card = ModelCard {
            de: None,
            ..ModelCard::yubikey()
        };
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(check.yubikey_keys_present, None);
        assert_eq!(check.refusal(KdfTarget::On), None);
    }

    #[test]
    fn check_refusals_in_order() {
        let check = |card: &mut ModelCard| check_on(card, &mut MemJournal::default());

        // No KDF bit: nothing read past 6E, nothing offered.
        let mut card = ModelCard {
            kdf_bit: false,
            tries_pw3: 0,
            ..ModelCard::yubikey()
        };
        let c = check(&mut card);
        assert_eq!(card.sent, [hexbytes("00CA006E00")]);
        assert_eq!(c.kdf, OpenPgpKdf::NotSupported);
        assert_eq!(c.refusal(KdfTarget::On), Some(KdfRefusal::NotSupported));
        assert_eq!(c.refusal(KdfTarget::Off), Some(KdfRefusal::NotSupported));
        assert_eq!(c.offered(), None);
        assert_eq!(
            KdfRefusal::NotSupported.to_string(),
            "this card doesn't support the KDF setting; nothing was changed"
        );

        // A setting keyroost doesn't recognize.
        let mut card = ModelCard {
            f9: hexbytes("810105"),
            tries_pw3: 0,
            ..ModelCard::nitrokey()
        };
        let c = check(&mut card);
        let unknown = KdfRefusal::Unrecognized(pgp::KdfError::UnknownAlgorithm(5));
        assert_eq!(c.refusal(KdfTarget::On), Some(unknown.clone()));
        assert_eq!(c.refusal(KdfTarget::Off), Some(unknown.clone()));
        assert_eq!(c.offered(), None);
        assert_eq!(
            unknown.to_string(),
            "this card's KDF setting is one keyroost doesn't recognize (algorithm 0x05); \
             nothing was changed"
        );

        // Already in the asked-for state comes before keys and tries.
        let mut card = ModelCard {
            tries_pw3: 0,
            tries_pw1: 0,
            ..ModelCard::yubikey().with_keys([true, false, false])
        };
        let c = check(&mut card);
        assert_eq!(
            c.refusal(KdfTarget::Off),
            Some(KdfRefusal::AlreadyInState(KdfTarget::Off))
        );
        // Keys on a YubiKey come before the tries.
        assert_eq!(c.refusal(KdfTarget::On), Some(KdfRefusal::KeysOnYubiKey));

        // Admin tries below 2, before a blocked user PIN.
        let mut card = ModelCard {
            tries_pw3: 1,
            tries_pw1: 0,
            ..ModelCard::nitrokey()
        };
        let c = check(&mut card);
        let low = c.refusal(KdfTarget::On);
        assert_eq!(low, Some(KdfRefusal::AdminTriesLow(1)));
        assert_eq!(
            low.unwrap().to_string(),
            "the admin PIN has 1 try left, and this change needs at least 2; \
             nothing was changed"
        );
        assert_eq!(
            KdfRefusal::AdminTriesLow(0).to_string(),
            "the admin PIN has 0 tries left, and this change needs at least 2; \
             nothing was changed"
        );
        let mut card = ModelCard {
            tries_pw3: KDF_MIN_ADMIN_TRIES,
            ..ModelCard::nitrokey()
        };
        assert_eq!(check(&mut card).refusal(KdfTarget::On), None);

        // A blocked user PIN.
        let mut card = ModelCard {
            tries_pw1: 0,
            ..ModelCard::nitrokey()
        };
        let blocked = check(&mut card).refusal(KdfTarget::On);
        assert_eq!(blocked, Some(KdfRefusal::UserPinBlocked));
        assert_eq!(
            blocked.unwrap().to_string(),
            "the user PIN is blocked, and this change needs it; nothing was changed"
        );

        // Already on.
        let mut card = ModelCard::token2().with_kdf(&spec_do(), USER, ADMIN);
        let c = check(&mut card);
        assert_eq!(c.offered(), Some(KdfTarget::Off));
        assert_eq!(
            c.refusal(KdfTarget::On).unwrap().to_string(),
            "KDF is already on; nothing was changed."
        );
        assert_eq!(c.refusal(KdfTarget::Off), None);
        assert!(card.sent.iter().all(|a| !is_pin_command(a)));
    }

    #[test]
    fn check_sorts_out_an_earlier_unfinished_change() {
        // The write went through: the card holds the record's new value.
        let mut card = ModelCard::token2().with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN);
        let record = on_record(&card);
        let mut journal = MemJournal::holding(record.clone());
        let check = check_on(&mut card, &mut journal);
        assert_eq!(check.pending, KdfPending::Finish(record.clone()));
        assert_eq!(check.offered(), Some(KdfTarget::On));
        assert_eq!(check.refusal(KdfTarget::On), None);
        let unfinished = check.refusal(KdfTarget::Off);
        assert_eq!(
            unfinished,
            Some(KdfRefusal::OtherChangeUnfinished(KdfTarget::On))
        );
        assert_eq!(
            unfinished.unwrap().to_string(),
            "an earlier change turning KDF on didn't finish; turn KDF on again to \
             finish it; nothing was changed"
        );
        // The check only reads the journal.
        assert_eq!(journal.load(&record.aid), Some(record.clone()));
        assert!(journal.history.is_empty());
        assert_eq!(journal.cleared, 0);

        // The finish still probes (no PIN kind recorded), so a blocked user
        // PIN is refused; once the kind is recorded, no probe is needed.
        card.tries_pw1 = 0;
        let check = check_on(&mut card, &mut journal);
        assert_eq!(
            check.refusal(KdfTarget::On),
            Some(KdfRefusal::UserPinBlocked)
        );
        let kept = KdfJournalRecord {
            pins: Some(PinBehavior::Kept),
            user_pin_set: true,
            ..record.clone()
        };
        let check = check_on(&mut card, &mut MemJournal::holding(kept));
        assert_eq!(check.refusal(KdfTarget::On), None);
        // Admin tries still count on a finish.
        card.tries_pw3 = 1;
        let check = check_on(&mut card, &mut journal);
        assert_eq!(
            check.refusal(KdfTarget::On),
            Some(KdfRefusal::AdminTriesLow(1))
        );

        // A YubiKey that got keys after the write can still be finished:
        // the finish writes no setting.
        let mut yk = ModelCard::yubikey()
            .with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN)
            .with_keys([true, true, true]);
        let mut journal = MemJournal::holding(on_record(&yk));
        let check = check_on(&mut yk, &mut journal);
        assert_eq!(check.refusal(KdfTarget::On), None);

        // The card still holds the old value: the write never happened.
        let mut card = ModelCard::token2();
        let mut journal = MemJournal::holding(on_record(&card));
        let check = check_on(&mut card, &mut journal);
        assert_eq!(check.pending, KdfPending::Stale);
        assert_eq!(check.offered(), Some(KdfTarget::On));
        assert_eq!(check.refusal(KdfTarget::On), None);
        assert_eq!(journal.cleared, 0);

        // The card holds some other "on" value: stale too.
        let mut card = ModelCard::token2().with_kdf(&other_on_value(), USER, ADMIN);
        let mut journal = MemJournal::holding(on_record(&card));
        let check = check_on(&mut card, &mut journal);
        assert_eq!(check.pending, KdfPending::Stale);
        assert_eq!(check.offered(), Some(KdfTarget::Off));
        assert_eq!(
            check.refusal(KdfTarget::On),
            Some(KdfRefusal::AlreadyInState(KdfTarget::On))
        );

        // Another card's record doesn't count.
        let mut card = ModelCard::token2().with_kdf(&spec_do(), USER, ADMIN);
        let other = KdfJournalRecord {
            aid: ModelCard::nitrokey().aid(),
            ..on_record(&card)
        };
        let check = check_on(&mut card, &mut MemJournal::holding(other));
        assert_eq!(check.pending, KdfPending::None);
    }

    #[test]
    fn finish_run_confirmation() {
        let mut card = ModelCard::token2().with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN);
        let record = on_record(&card);
        let check = check_on(&mut card, &mut MemJournal::holding(record.clone()));
        assert_eq!(check.pending, KdfPending::Finish(record));
        assert_eq!(
            check.confirmation(KdfTarget::On),
            "keyroost will finish the earlier change and set your PINs to the ones you \
             type now."
        );
        let check = check_on(&mut card, &mut MemJournal::default());
        assert_eq!(check.pending, KdfPending::None);
        assert_eq!(
            check.confirmation(KdfTarget::On),
            KdfTarget::On.confirmation()
        );
        assert_eq!(
            check.confirmation(KdfTarget::Off),
            KdfTarget::Off.confirmation()
        );
    }

    #[test]
    fn confirmation_words() {
        assert_eq!(KdfTarget::On.word(), "on");
        assert_eq!(KdfTarget::Off.word(), "off");
        assert_eq!(
            KdfTarget::On.confirmation(),
            "Turning KDF on changes how your PINs are sent to this card. Keys on the card \
             stay. Any reset code is cleared. Your PINs stay the same."
        );
        assert_eq!(
            KdfTarget::Off.confirmation(),
            "Turning KDF off changes how your PINs are sent to this card. Keys on the card \
             stay. Any reset code is cleared. Your PINs stay the same."
        );
    }
}
