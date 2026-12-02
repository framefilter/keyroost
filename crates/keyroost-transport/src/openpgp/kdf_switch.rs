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
    /// run that finishes an earlier change to `target`, that the PINs typed now become
    /// the card's (the card may already hold the defaults, so the typed
    /// user PIN can't be checked against the old one); else
    /// [`KdfTarget::confirmation`].
    #[must_use]
    pub fn confirmation(&self, target: KdfTarget) -> String {
        match &self.pending {
            KdfPending::Finish(rec) if rec.target == target => {
                "keyroost will finish the earlier change and set your PINs \
                                      to the ones you type now."
                    .to_string()
            }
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
/// card `F1` and then `DE`, both best effort on the card's answer. A
/// recovery record is trusted only for this card's AID, and only when its
/// new value is the setting its target names (else stale).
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
        // A card that can't answer either leaves the run going (a write
        // the card refuses for its keys is caught then); a host that
        // can't reach the card is an error.
        yubico_firmware = match tx(&pgp::get_yubico_version())? {
            (reply, pgp::SW_OK) => pgp::parse_yubico_version(&reply),
            _ => None,
        };
        check.yubikey_keys_present = match tx(&pgp::get_key_information())? {
            (reply, pgp::SW_OK) => pgp::parse_key_information(&reply)
                .ok()
                .map(|k| k.any_key_present()),
            _ => None,
        };
    }
    check.tested = pgp::kdf_switch_tested(&check.aid, yubico_firmware);

    check.pending = match journal.load(&check.aid) {
        Some(rec) if rec.aid == check.aid => {
            if record_consistent(&rec) && same_setting(&check.current, &rec.new) {
                KdfPending::Finish(rec)
            } else {
                KdfPending::Stale
            }
        }
        // None, or another card's record filed under this one's AID.
        _ => KdfPending::None,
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

/// Whether a record's new value is the setting its target names: on for
/// [`KdfTarget::On`], off for [`KdfTarget::Off`].
fn record_consistent(rec: &KdfJournalRecord) -> bool {
    pgp::parse_kdf(&rec.new).is_ok_and(|kdf| kdf.is_on() == (rec.target == KdfTarget::On))
}

/// Whether two `F9` values are the same setting, compared parsed (so an
/// empty value and `81 01 00` are both off). An unrecognized one matches
/// nothing.
fn same_setting(a: &[u8], b: &[u8]) -> bool {
    matches!((pgp::parse_kdf(a), pgp::parse_kdf(b)), (Ok(x), Ok(y)) if x == y)
}

#[cfg(test)]
mod tests;
