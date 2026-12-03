//! Turning a card's KDF setting on or off: what the card needs, read
//! without a PIN, and the refusals made before any PIN is asked.
//!
//! The switch writes the setting (`F9`) and then sets the PINs back to the
//! ones the user typed, in the new form. A card either resets its PINs to
//! the defaults on that write or keeps them as stored, so keyroost keeps a
//! recovery record ([`KdfJournal`]) from just before the write until the
//! PINs are set: a run that was cut off after the write is finished by the
//! next run of the same change, never reported as "already on". A run that
//! stops says where it left the card ([`KdfCardState`]).

use super::{
    apdu_error, check_pin_len, decode_kdf_reply, ok_or_apdu, pin_answer_error, verify_with,
    OpenPgpKdf, OpenPgpSession, Tx, SW_CONDITIONS_NOT_SATISFIED, SW_SECURITY_NOT_SATISFIED,
};
use crate::TransportError;
use keyroost_openpgp as pgp;
use zeroize::Zeroizing;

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

    /// What the change does, shown before the PINs are asked for; on a
    /// card with a reset code (`has_reset_code`), followed by
    /// [`KDF_RESET_CODE_NOTE`].
    #[must_use]
    pub fn confirmation(self, has_reset_code: bool) -> String {
        with_reset_code_note(
            format!(
                "Turning KDF {} changes how your PINs are sent to this card. Your PINs stay \
                 the same, and the keys on the card stay.",
                self.word()
            ),
            has_reset_code,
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

/// Said before a change on a card with a reset code: after any change of
/// the KDF setting, the old reset code no longer works (a card that keeps
/// it still counts its tries), while one set afterward does. Each front
/// end appends where to set a new one.
pub const KDF_RESET_CODE_NOTE: &str = "Your reset code will stop working.";

/// Said after a change on a card that had a reset code; each front end
/// can say where to set a new one ([`KdfSwitchDone::message`]).
pub const KDF_RESET_CODE_GONE: &str = "Your reset code no longer works.";

/// `text`, followed by [`KDF_RESET_CODE_NOTE`] when `has_reset_code`.
fn with_reset_code_note(mut text: String, has_reset_code: bool) -> String {
    if has_reset_code {
        text.push(' ');
        text.push_str(KDF_RESET_CODE_NOTE);
    }
    text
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
#[non_exhaustive]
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
    /// Fewer admin PIN tries left than [`KDF_MIN_ADMIN_TRIES`]; 0 means the
    /// admin PIN is blocked.
    AdminTriesLow(u8),
    /// The user PIN is blocked, and the change needs it.
    UserPinBlocked,
    /// An earlier change to this target isn't finished; the opposite
    /// change waits until it is.
    OtherChangeUnfinished(KdfTarget),
    /// An earlier change to `target` isn't finished, and fewer admin PIN
    /// tries are left than [`KDF_MIN_ADMIN_TRIES`] (0: blocked). The card
    /// is where the recovery record left it (`state`): the admin PIN may
    /// be in the old form or the default, so a PIN command that hashes it
    /// per the card's new setting could spend the last tries.
    FinishAdminTriesLow {
        /// The unfinished change.
        target: KdfTarget,
        /// Where the earlier run left the card.
        state: KdfCardState,
        /// Admin PIN tries left.
        tries: u8,
    },
    /// An earlier change to `target` isn't finished, the user PIN is
    /// blocked, and finishing needs it (the card's PIN behavior isn't
    /// known yet). The card is at `state`.
    FinishUserPinBlocked {
        /// The unfinished change.
        target: KdfTarget,
        /// Where the earlier run left the card.
        state: KdfCardState,
    },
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
            KdfRefusal::AdminTriesLow(0) => write!(
                f,
                "the admin PIN is blocked, and this change needs it; nothing was changed"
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
            KdfRefusal::FinishAdminTriesLow {
                target,
                state,
                tries: 0,
            } => write!(
                f,
                "an earlier change turning KDF {} didn't finish, and the admin PIN is blocked, \
                 so keyroost can't finish it. {}",
                target.word(),
                state.sentence(*target)
            ),
            KdfRefusal::FinishAdminTriesLow {
                target,
                state,
                tries,
            } => write!(
                f,
                "an earlier change turning KDF {} didn't finish, and the admin PIN has {tries} \
                 {} left; finishing it needs at least {KDF_MIN_ADMIN_TRIES}. {}",
                target.word(),
                if *tries == 1 { "try" } else { "tries" },
                state.sentence(*target)
            ),
            KdfRefusal::FinishUserPinBlocked { target, state } => write!(
                f,
                "an earlier change turning KDF {} didn't finish, and the user PIN is blocked, so \
                 keyroost can't finish it. {}",
                target.word(),
                state.sentence(*target)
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
    /// The card has a reset code: its tries (`C4`) are above 0. A change
    /// makes it stop working.
    pub has_reset_code: bool,
    /// An earlier switch on this card.
    pub pending: KdfPending,
    /// The `F9` value, without an envelope; empty when the card has none.
    current: Vec<u8>,
    /// The longest user PIN the card takes (`C4` byte 1, format bit cleared).
    max_pw1: u8,
    /// The longest admin PIN the card takes (`C4` byte 3, format bit
    /// cleared).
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

    /// Where an earlier, unfinished change left the card, from its
    /// recovery record: `None` when there is none to finish.
    #[must_use]
    pub fn finish_state(&self) -> Option<KdfCardState> {
        match &self.pending {
            KdfPending::Finish(rec) => Some(recorded_state(rec)),
            _ => None,
        }
    }

    /// Why switching to `target` is refused before any PIN is asked, or
    /// `None` when it may go ahead. Checked in this order: support, a
    /// recognized setting, an unfinished opposite change, already in that
    /// state, keys on a YubiKey, admin tries, a blocked user PIN. Finishing
    /// an earlier change writes no setting, so the state and the keys
    /// don't count for it; it needs the user PIN only while the card's PIN
    /// behavior is still unknown. Its refusals for the tries say where the
    /// card is ([`KdfRefusal::FinishAdminTriesLow`],
    /// [`KdfRefusal::FinishUserPinBlocked`]), never "nothing was changed".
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
        let admin_low = self.tries_pw3 < KDF_MIN_ADMIN_TRIES;
        let probe_needed = finishing.is_none_or(|rec| rec.pins.is_none());
        let user_blocked = self.tries_pw1 == 0 && probe_needed;
        match finishing {
            Some(rec) if admin_low => Some(KdfRefusal::FinishAdminTriesLow {
                target,
                state: recorded_state(rec),
                tries: self.tries_pw3,
            }),
            Some(rec) if user_blocked => Some(KdfRefusal::FinishUserPinBlocked {
                target,
                state: recorded_state(rec),
            }),
            _ if admin_low => Some(KdfRefusal::AdminTriesLow(self.tries_pw3)),
            _ if user_blocked => Some(KdfRefusal::UserPinBlocked),
            _ => None,
        }
    }

    /// What the change does, shown before the PINs are asked for: for a
    /// run that finishes an earlier change to `target`, that the PINs
    /// typed now become the card's (neither is checked against the card's
    /// old one before it is set); else [`KdfTarget::confirmation`]. On a
    /// card with a reset code, followed by [`KDF_RESET_CODE_NOTE`].
    #[must_use]
    pub fn confirmation(&self, target: KdfTarget) -> String {
        match &self.pending {
            KdfPending::Finish(rec) if rec.target == target => with_reset_code_note(
                "keyroost will finish the earlier change and set your PINs to the ones you type \
                 now."
                    .to_string(),
                self.has_reset_code,
            ),
            _ => target.confirmation(self.has_reset_code),
        }
    }
}

/// A switch that went through: the setting is the one asked for, and both
/// PINs are the ones typed, in the new form. A reset code the card had no
/// longer works.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfSwitchDone {
    /// The setting the card now has.
    pub target: KdfTarget,
    /// What the card did to its PINs on the write.
    pub pins: PinBehavior,
    /// The run finished a change an earlier run left unfinished: the
    /// PINs are the ones typed this run, which weren't checked against
    /// the card's old ones before they were set.
    pub finished_earlier_change: bool,
    /// The switch was checked on this card family (see
    /// [`KdfSwitchCheck::tested`]).
    pub tested: bool,
    /// The card had a reset code (see
    /// [`KdfSwitchCheck::has_reset_code`]), which no longer works.
    pub has_reset_code: bool,
}

impl KdfSwitchDone {
    /// The result in words. On a card that had a reset code, `set_new`
    /// (where the front end sets a new one: a command or a button) turns
    /// the last sentence into "Your reset code no longer works; set a new
    /// one with `set_new`." With `None`, or on a card without a reset
    /// code, the same as the [`Display`](std::fmt::Display) text.
    #[must_use]
    pub fn message(&self, set_new: Option<&str>) -> String {
        let t = self.target.word();
        let mut text = if self.finished_earlier_change {
            format!(
                "KDF is now {t}. keyroost finished the earlier change; your PINs are the ones \
                 you just typed."
            )
        } else {
            format!("KDF is now {t}. Your PINs are the same.")
        };
        if self.has_reset_code {
            text.push(' ');
            match set_new {
                Some(how) => {
                    text.push_str(KDF_RESET_CODE_GONE.trim_end_matches('.'));
                    text.push_str("; set a new one with ");
                    text.push_str(how);
                    text.push('.');
                }
                None => text.push_str(KDF_RESET_CODE_GONE),
            }
        }
        text
    }
}

impl std::fmt::Display for KdfSwitchDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message(None))
    }
}

/// The step of a switch that stopped.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfStep {
    /// The user PIN, checked on the host and then by the card in the old
    /// form.
    CheckUserPin,
    /// The admin PIN, likewise; on a run finishing a change that set
    /// both PINs, checked by the card in the new form.
    CheckAdminPin,
    /// Saving the recovery record, just before the write.
    SaveRecord,
    /// Writing the setting (`PUT DATA F9`). A write without a `9000` is
    /// followed by one read of the setting, to tell whether anything
    /// changed.
    WriteSetting,
    /// The default user PIN in the new form: tells a card that reset its
    /// PINs from one that kept them.
    Probe,
    /// Setting the user PIN (RESET RETRY COUNTER), including the admin
    /// PIN sent again in the form the probe implies, on a card that
    /// dropped the admin PIN's verified state on the write, or first on a
    /// run finishing an earlier change.
    SetUserPin,
    /// Setting the admin PIN (CHANGE REFERENCE DATA), including the admin
    /// PIN sent first in the form the record says the card holds it in,
    /// and then as typed in the new form, on a run finishing a change that
    /// set the user PIN.
    SetAdminPin,
    /// Removing the reset code, on a card that kept its PINs.
    ClearResetCode,
    /// Reading the setting back.
    ReadBack,
}

impl std::fmt::Display for KdfStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            KdfStep::CheckUserPin => "checking the user PIN",
            KdfStep::CheckAdminPin => "checking the admin PIN",
            KdfStep::SaveRecord => "saving the recovery file",
            KdfStep::WriteSetting => "writing the KDF setting",
            KdfStep::Probe => "checking how the card set its PINs",
            KdfStep::SetUserPin => "setting the user PIN",
            KdfStep::SetAdminPin => "setting the admin PIN",
            KdfStep::ClearResetCode => "removing the reset code",
            KdfStep::ReadBack => "reading the setting back",
        })
    }
}

/// Where a stopped switch left the card: by the last step the card took
/// (`9000`), unless it answered in a way neither known kind of card does.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfCardState {
    /// Nothing was changed: the run stopped before the write, or the card
    /// refused the write and still holds its old setting.
    Unchanged,
    /// The setting is written; the PINs aren't set back yet.
    NotSetBack,
    /// The setting is written and the card set its PINs to the defaults.
    PinsDefault,
    /// The setting is written and the card still holds the PINs in the
    /// old form.
    PinsOldForm,
    /// The user PIN is set; the admin PIN is still the default
    /// (`admin_default`) or in the old form. Only for a CHANGE REFERENCE
    /// DATA the card refused after this run knew the admin PIN's form (it
    /// verified, or this run set the user PIN); a recovery record alone
    /// is [`AdminFormUnknown`](Self::AdminFormUnknown).
    UserPinSet {
        /// The admin PIN is the default, else in the old form.
        admin_default: bool,
    },
    /// Both PINs are set; removing the old reset code failed (it no longer
    /// works).
    ResetCodeLeft,
    /// The setting is written, and a command setting a PIN got no answer:
    /// the card may or may not have run it.
    NoAnswer,
    /// The write was refused or got no answer, and the setting read
    /// afterwards was neither the old one nor the new one, or couldn't be
    /// read.
    SettingUnknown,
    /// The card answered in a way neither known kind does, so which PINs
    /// it holds is unknown.
    Unexpected,
    /// The setting read back is another one than the one written.
    NotConfirmed,
    /// Both PINs are set (and on a card that kept its PINs, the reset
    /// code cleared), but the setting couldn't be read back.
    NotReadBack,
    /// The user PIN is set and the admin PIN's form is unknown: an
    /// earlier run's CHANGE REFERENCE DATA may have run without the
    /// recovery record saying so. What a record with the user PIN set and
    /// the admin PIN not says on its own, and where a run stops when the
    /// card refused the admin PIN in the form the record implies and in
    /// the new form (or had too few tries left to try the second). The
    /// record is kept, but running again may not finish it.
    AdminFormUnknown,
}

impl KdfCardState {
    /// The state in a sentence, for a switch to `target`.
    #[must_use]
    pub fn sentence(self, target: KdfTarget) -> String {
        let t = target.word();
        match self {
            KdfCardState::Unchanged => "Nothing was changed.".to_string(),
            KdfCardState::NotSetBack => {
                format!("KDF is now {t}, but keyroost hasn't set your PINs back yet.")
            }
            KdfCardState::PinsDefault => format!(
                "KDF is now {t}, and the card set its PINs to the defaults \
                 (user 123456, admin 12345678)."
            ),
            KdfCardState::PinsOldForm => {
                format!("KDF is now {t}, but the card still holds your PINs in the old form.")
            }
            KdfCardState::UserPinSet { admin_default } => format!(
                "KDF is now {t} and your user PIN is set; the admin PIN is still {}.",
                if admin_default {
                    "the default 12345678"
                } else {
                    "in the old form"
                }
            ),
            KdfCardState::ResetCodeLeft => format!(
                "KDF is now {t} and both PINs are yours. Your old reset code no longer works, but \
                 keyroost couldn't remove it from the card."
            ),
            KdfCardState::NoAnswer => format!(
                "KDF is now {t}, but the card stopped answering partway, so keyroost can't tell \
                 which PINs it holds now."
            ),
            KdfCardState::SettingUnknown => {
                "keyroost couldn't tell whether the card took the new KDF setting.".to_string()
            }
            KdfCardState::Unexpected => format!(
                "KDF is now {t}, but the card answered unexpectedly, so keyroost doesn't know \
                 which PINs it holds."
            ),
            KdfCardState::NotConfirmed => {
                "The card reports a different KDF setting than the one keyroost wrote.".to_string()
            }
            KdfCardState::NotReadBack => format!(
                "Your PINs are set, but keyroost couldn't read the KDF setting back to confirm \
                 it is now {t}."
            ),
            KdfCardState::AdminFormUnknown => format!(
                "KDF is now {t} and your user PIN is set; keyroost couldn't tell which form the \
                 admin PIN is in."
            ),
        }
    }

    /// Whether running the same change again finishes it: the recovery
    /// record is kept for that run, which reads the card and goes on from
    /// where it is. False when nothing changed, when the card answered in
    /// a way neither known kind does ([`Unexpected`](Self::Unexpected)) or
    /// reports another setting ([`NotConfirmed`](Self::NotConfirmed)), and
    /// when the admin PIN's form is unknown
    /// ([`AdminFormUnknown`](Self::AdminFormUnknown): the record is kept,
    /// but a run may spend the admin PIN's tries without finishing).
    #[must_use]
    pub fn can_finish(self) -> bool {
        !matches!(
            self,
            KdfCardState::Unchanged
                | KdfCardState::Unexpected
                | KdfCardState::NotConfirmed
                | KdfCardState::AdminFormUnknown
        )
    }

    /// Whether the card may have changed: anything but
    /// [`Unchanged`](Self::Unchanged).
    #[must_use]
    pub fn changed(self) -> bool {
        self != KdfCardState::Unchanged
    }
}

/// Why a switch didn't go through.
#[derive(Debug)]
#[non_exhaustive]
pub enum KdfSwitchError {
    /// Refused before any PIN was sent; or, for
    /// [`KdfRefusal::KeysOnYubiKey`], by the card at the write, after which
    /// it still held its old setting.
    Refused(KdfRefusal),
    /// The card's state, or the host's random salts, couldn't be read;
    /// no PIN was sent.
    Read(TransportError),
    /// A step failed; nothing was sent after it, but for one read of the
    /// setting after a failed write ([`KdfStep::WriteSetting`]).
    Stopped {
        /// The setting the switch asked for.
        target: KdfTarget,
        /// The step that failed.
        step: KdfStep,
        /// Where that left the card.
        state: KdfCardState,
        /// What failed.
        cause: Box<TransportError>,
    },
}

impl std::fmt::Display for KdfSwitchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KdfSwitchError::Refused(r) => write!(f, "{r}"),
            KdfSwitchError::Read(e) => write!(f, "{e}"),
            KdfSwitchError::Stopped {
                target,
                step,
                state,
                cause,
            } => write!(f, "{step} failed: {cause}. {}", state.sentence(*target)),
        }
    }
}

impl std::error::Error for KdfSwitchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KdfSwitchError::Refused(r) => Some(r),
            KdfSwitchError::Read(e) => Some(e),
            KdfSwitchError::Stopped { cause, .. } => Some(cause.as_ref()),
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

    /// Turn the card's KDF setting on or off and set its PINs back to
    /// `user_pin` and `admin_pin`, the ones it holds now, in the new form.
    /// Reads the card first, as [`kdf_switch_check`](Self::kdf_switch_check)
    /// does, and refuses what that refuses. Turning on writes fresh random
    /// salts at [`pgp::KDF_WRITE_COUNT`].
    ///
    /// Both PINs are checked by the card before anything is written, and
    /// a recovery record is saved in `journal` just before the write, so a
    /// run cut off after it is finished by the next run of the same
    /// change: that run writes nothing, and sets the PINs from where the
    /// record says the earlier one stopped
    /// ([`KdfSwitchDone::finished_earlier_change`]). On that run neither
    /// typed PIN is checked against the card's old one before it is set,
    /// so the caller must make sure they are the ones the user meant (see
    /// [`KdfSwitchCheck::confirmation`]). The card either resets
    /// its PINs to the defaults on the write or keeps them as stored; a
    /// VERIFY of the default user PIN tells which. The PINs come from the
    /// caller and are never stored or logged.
    ///
    /// # Errors
    ///
    /// [`KdfSwitchError::Refused`] before any PIN is sent, or when a
    /// YubiKey refuses the write for its keys and keeps its setting;
    /// [`KdfSwitchError::Read`] when the card or the host's random source
    /// can't be read (no PIN sent); [`KdfSwitchError::Stopped`] at the first
    /// step that fails, with nothing sent after it but a read of the
    /// setting after a failed write, and [`KdfCardState`] saying where that
    /// left the card.
    pub fn switch_kdf(
        &mut self,
        target: KdfTarget,
        admin_pin: &[u8],
        user_pin: &[u8],
        journal: &mut dyn KdfJournal,
    ) -> Result<KdfSwitchDone, KdfSwitchError> {
        let mut cache = self.kdf.take();
        let result = switch_with(
            &mut |apdu| self.transmit_full(apdu),
            &mut cache,
            journal,
            target,
            admin_pin,
            user_pin,
            &mut |buf| getrandom::fill(buf).map_err(|_| TransportError::HostRngFailed),
        );
        self.kdf = cache;
        result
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
        has_reset_code: ard.pw_status.tries_rc > 0,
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

/// [`OpenPgpSession::switch_kdf`] over any card exchange, with salts from
/// `fill`: the check, its refusal, a stale record dropped, the new value
/// (fresh, or on a finish run the record's, which the card already
/// holds), then [`run_switch`].
fn switch_with(
    tx: &mut Tx,
    cache: &mut Option<pgp::Kdf>,
    journal: &mut dyn KdfJournal,
    target: KdfTarget,
    admin_pin: &[u8],
    user_pin: &[u8],
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), TransportError>,
) -> Result<KdfSwitchDone, KdfSwitchError> {
    let check = read_check(tx, journal).map_err(KdfSwitchError::Read)?;
    if let Some(refusal) = check.refusal(target) {
        return Err(KdfSwitchError::Refused(refusal));
    }
    let new_value = match &check.pending {
        KdfPending::Finish(rec) => rec.new.clone(),
        pending => {
            if *pending == KdfPending::Stale {
                // Best effort: the fresh run saves over it anyway.
                let _ = journal.clear(&check.aid);
            }
            fresh_value(target, fill).map_err(KdfSwitchError::Read)?
        }
    };
    run_switch(
        tx, cache, journal, &check, target, &new_value, admin_pin, user_pin,
    )
}

/// The value a fresh switch to `target` writes: [`pgp::KDF_OFF_VALUE`],
/// or an "on" value at [`pgp::KDF_WRITE_COUNT`] with user, reset and admin
/// salts from one 24-byte `fill`.
fn fresh_value(
    target: KdfTarget,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), TransportError>,
) -> Result<Vec<u8>, TransportError> {
    match target {
        KdfTarget::Off => Ok(pgp::KDF_OFF_VALUE.to_vec()),
        KdfTarget::On => {
            let mut salts = [[0u8; pgp::KDF_SALT_LEN]; 3];
            fill(salts.as_flattened_mut())?;
            pgp::kdf_on_value(pgp::KDF_WRITE_COUNT, &salts[0], &salts[1], &salts[2])
                .map_err(TransportError::OpenPgpKdfUnrecognized)
        }
    }
}

/// The PINs the spec sets on a reset, which a card resetting its PINs on
/// the write holds afterwards.
const DEFAULT_USER_PIN: &[u8] = b"123456";
const DEFAULT_ADMIN_PIN: &[u8] = b"12345678";

/// The switch itself, after the check (see
/// [`OpenPgpSession::switch_kdf`]). In order:
///
/// 1. The PINs on the host: the minimum lengths under the old and new
///    setting, and turning off, the card's maximum.
/// 2. `VERIFY 81` and `VERIFY 83` in the old form: RESET RETRY COUNTER
///    never checks the old user PIN, so without the first a typo would
///    become the card's PIN.
/// 3. The recovery record saved (`pins: None`); nothing is written when
///    it can't be.
/// 4. `PUT DATA F9`; the session's cached setting is dropped once it is
///    sent. Without a `9000`, the setting is read once to tell where the
///    card is (see [`write_failed`]).
/// 5. The probe: `VERIFY 81` with the default user PIN in the new form.
///    `9000`: the card reset its PINs. `63Cx`: it kept them. Anything else
///    stops.
/// 6. RESET RETRY COUNTER to the user PIN in the new form. A card that
///    answers `6982` dropped the admin PIN's verified state on the write: it
///    gets `VERIFY 83` in the form the probe implies, and one retry. A
///    wrong-PIN answer to that VERIFY is [`KdfCardState::Unexpected`].
///    A RESET RETRY COUNTER without an answer is [`KdfCardState::NoAnswer`].
/// 7. CHANGE REFERENCE DATA 83 from the admin PIN as the card holds it
///    (the default in the new form, or the user's in the old form) to the
///    user's in the new form.
/// 8. On a card that kept its PINs, the reset code cleared (`D3`): a card
///    that resets its PINs drops it itself.
/// 9. The setting read back and compared parsed, then the record dropped.
///    Another setting is [`KdfCardState::NotConfirmed`]; a read that
///    fails, [`KdfCardState::NotReadBack`] (the record stays, so the next
///    run can confirm it).
///
/// A run that finishes an earlier change ([`KdfPending::Finish`]) takes
/// the old setting from the record (the card already holds the new one),
/// skips steps 2 to 4, and goes on from the record's progress: the probe
/// while the card's PIN behavior is unknown, then the first PIN the
/// record doesn't mark as set. Its admin rights aren't given yet, so
/// `VERIFY 83` comes first, in the form the card holds the admin PIN in
/// (with both PINs set, the new form), and a `6982` on step 6 isn't
/// retried. Neither typed PIN is checked against the card's old one
/// before it is set: the card may hold the defaults, and with the user
/// PIN still unknown a check could spend the try a typo needs, so the
/// caller must make sure the user meant them (R10). That `VERIFY 83` is
/// the first check of the typed admin PIN (unless it sends the default),
/// so a refusal leaving tries (or a `6982` with no count) is a typo: the
/// run stops where the record left the card, with the PIN-rejected
/// cause. A blocked admin PIN, or none left, is
/// [`KdfCardState::Unexpected`]: the check needed two. On a record with
/// the user PIN set and the admin PIN not, an earlier CHANGE REFERENCE
/// DATA may have run unrecorded, so a typo answer there gets one more
/// `VERIFY 83` in the new form, and step 7 is skipped when it verifies
/// (see `check_admin_either_form`); else the run stops at
/// [`KdfCardState::AdminFormUnknown`].
///
/// The record's progress is saved after each step the card takes (best
/// effort). A run stops at the first failure and sends nothing after it
/// but step 4's read; the state it reports is where the last `9000` left
/// the card (on a finish run that stops before its first one, where the
/// record left it), or [`KdfCardState::Unexpected`] when a known kind of
/// card wouldn't have answered so (a probe answer other than
/// `9000`/`63Cx`, or a refused admin PIN after the write, but for a typo
/// at a finish run's first check of the typed one), or
/// [`KdfCardState::NoAnswer`] when a command setting a PIN got no answer
/// (steps 6 and 7).
#[expect(
    clippy::too_many_arguments,
    reason = "the card, the session cache, the journal, the check, the change and both PINs"
)]
fn run_switch(
    tx: &mut Tx,
    cache: &mut Option<pgp::Kdf>,
    journal: &mut dyn KdfJournal,
    check: &KdfSwitchCheck,
    target: KdfTarget,
    new_value: &[u8],
    admin_pin: &[u8],
    user_pin: &[u8],
) -> Result<KdfSwitchDone, KdfSwitchError> {
    let stop = |step, state, cause| stopped(target, step, state, cause);
    // A PIN command that failed: a refused PIN is unexpected, anything
    // else leaves the card in `state`.
    let refused_or = |step, state, cause| {
        let state = unless_pin_refused(&cause, state);
        stopped(target, step, state, cause)
    };
    // A finish run's first VERIFY 83 with a PIN the user typed is that
    // PIN's first check: a typo (see `check_admin`) leaves the card in
    // `state`.
    let first_check = |typed: bool, step, state, (cause, typo): (TransportError, bool)| {
        if typed && typo {
            stopped(target, step, state, cause)
        } else {
            refused_or(step, state, cause)
        }
    };
    let unrecognized = |e| KdfSwitchError::Refused(KdfRefusal::Unrecognized(e));
    let earlier = match &check.pending {
        KdfPending::Finish(rec) => Some(rec),
        _ => None,
    };
    let old_value = earlier.map_or(check.current.as_slice(), |rec| rec.old.as_slice());
    let old = pgp::parse_kdf(old_value).map_err(unrecognized)?;
    let new = pgp::parse_kdf(new_value).map_err(unrecognized)?;
    let user = pgp::PinRole::User;
    let admin = pgp::PinRole::Admin;

    // 1. Nothing is sent yet: the card is unchanged, or where the record
    // left it.
    let before = earlier.map_or(KdfCardState::Unchanged, recorded_state);
    host_pin_check(&old, &new, user, user_pin, check.max_pw1)
        .map_err(|e| stop(KdfStep::CheckUserPin, before, e))?;
    host_pin_check(&old, &new, admin, admin_pin, check.max_pw3)
        .map_err(|e| stop(KdfStep::CheckAdminPin, before, e))?;

    // 2-4, on a fresh run only; they give it admin rights.
    let fresh = earlier.is_none();
    let mut rec = match earlier {
        Some(rec) => rec.clone(),
        None => write_setting(
            tx, cache, journal, check, target, &old, &new, new_value, admin_pin, user_pin,
        )?,
    };
    let mut admin_verified = fresh;

    // 5. Also on a finish run whose record has no PIN behavior. Saves
    // are best effort (R5): if the save after this probe is lost on a
    // card that reset its PINs, and the run then stops after RESET RETRY
    // COUNTER took (its answer or its save lost too), the next run's
    // probe finds the user PIN set and takes the card for one that kept
    // its PINs. That run sends the admin PIN in the old form and stops on
    // its refusal, one admin try per run; R4's threshold refuses a run
    // before the admin PIN could block.
    let pins = match rec.pins {
        Some(pins) => pins,
        None => {
            let probe = Zeroizing::new(pgp::verify(
                pgp::PW1_SIGN,
                &new.derive(user, DEFAULT_USER_PIN),
            ));
            let (_, sw) =
                tx(&probe).map_err(|e| stop(KdfStep::Probe, KdfCardState::NotSetBack, e))?;
            let pins = if sw == pgp::SW_OK {
                PinBehavior::Reset
            } else if crate::sw_tries_remaining(sw).is_some() {
                PinBehavior::Kept
            } else {
                return Err(stop(
                    KdfStep::Probe,
                    KdfCardState::Unexpected,
                    apdu_error("openpgp verify", sw),
                ));
            };
            rec.pins = Some(pins);
            save_progress(journal, &rec);
            pins
        }
    };
    // The admin PIN as the card holds it until step 7.
    let admin_held = match pins {
        PinBehavior::Reset => new.derive(admin, DEFAULT_ADMIN_PIN),
        PinBehavior::Kept => old.derive(admin, admin_pin),
    };

    // 6.
    if !rec.user_pin_set {
        let pins_state = recorded_state(&rec);
        // A refusal changes nothing; a lost answer may hide a run command
        // (a VERIFY changes no PIN, so its lost answer leaves `pins_state`).
        let user_failed = |e| stop(KdfStep::SetUserPin, pins_state, e);
        let user_lost = |e| stop(KdfStep::SetUserPin, KdfCardState::NoAnswer, e);
        if !admin_verified {
            check_admin(tx, &admin_held).map_err(|e| {
                first_check(
                    pins == PinBehavior::Kept,
                    KdfStep::SetUserPin,
                    pins_state,
                    e,
                )
            })?;
            admin_verified = true;
        }
        let rrc = Zeroizing::new(pgp::reset_retry_counter(&new.derive(user, user_pin)));
        let (_, mut sw) = tx(&rrc).map_err(user_lost)?;
        // Only a run whose admin rights came before the write retries: a
        // finish run just gave them.
        if sw == SW_SECURITY_NOT_SATISFIED && fresh {
            verify_admin(tx, &admin_held)
                .map_err(|e| refused_or(KdfStep::SetUserPin, pins_state, e))?;
            sw = tx(&rrc).map_err(user_lost)?.1;
        }
        ok_or_apdu("openpgp reset retry counter", sw).map_err(user_failed)?;
        rec.user_pin_set = true;
        save_progress(journal, &rec);
    }

    // 7. A finish run that already set the user PIN has no admin rights
    // yet, and the admin PIN's form is unknown (see
    // `check_admin_either_form`); with both PINs set, it checks the admin
    // PIN in the new form (step 8 needs the rights, and the PINs are the
    // ones typed).
    if !rec.admin_pin_set {
        // Once the admin PIN's form is known (it verified, or this run set
        // the user PIN), a refused CHANGE REFERENCE DATA leaves it so.
        let user_set = KdfCardState::UserPinSet {
            admin_default: pins == PinBehavior::Reset,
        };
        let typed_new = new.derive(admin, admin_pin);
        let already_set = !admin_verified
            && check_admin_either_form(tx, check.tries_pw3, &admin_held, &typed_new)
                .map_err(|(state, cause)| stop(KdfStep::SetAdminPin, state, cause))?;
        if !already_set {
            let crd = Zeroizing::new(pgp::change_reference_data(
                pgp::PW3_ADMIN,
                &admin_held,
                &typed_new,
            ));
            let (_, sw) =
                tx(&crd).map_err(|e| stop(KdfStep::SetAdminPin, KdfCardState::NoAnswer, e))?;
            if sw != pgp::SW_OK {
                let cause = pin_answer_error("openpgp change pin", sw);
                return Err(refused_or(KdfStep::SetAdminPin, user_set, cause));
            }
        }
        rec.admin_pin_set = true;
        save_progress(journal, &rec);
    } else if !admin_verified {
        check_admin(tx, &new.derive(admin, admin_pin))
            .map_err(|e| first_check(true, KdfStep::CheckAdminPin, recorded_state(&rec), e))?;
    }

    // 8.
    if pins == PinBehavior::Kept {
        let left = |e| stop(KdfStep::ClearResetCode, KdfCardState::ResetCodeLeft, e);
        let (_, sw) = tx(&pgp::clear_resetting_code()).map_err(left)?;
        ok_or_apdu("openpgp remove reset code", sw).map_err(left)?;
    }

    // 9. A read that fails says nothing about the setting; one that
    // answers with a setting keyroost can't parse reports another one.
    let not_read = |e| stop(KdfStep::ReadBack, KdfCardState::NotReadBack, e);
    let unconfirmed = |e| stop(KdfStep::ReadBack, KdfCardState::NotConfirmed, e);
    let (bytes, sw) = tx(&pgp::get_kdf()).map_err(not_read)?;
    let read = decode_kdf_reply(&bytes, sw)
        .map_err(not_read)?
        .map_err(|e| unconfirmed(TransportError::OpenPgpKdfUnrecognized(e)))?;
    if read != new {
        return Err(unconfirmed(TransportError::OpenPgpKdfReadBackDiffers));
    }
    // Best effort: a record left behind reads as a finished change.
    let _ = journal.clear(&check.aid);
    Ok(KdfSwitchDone {
        target,
        pins,
        finished_earlier_change: earlier.is_some(),
        tested: check.tested,
        has_reset_code: check.has_reset_code,
    })
}

/// Steps 2 to 4 of [`run_switch`], on a fresh run: both PINs checked in
/// the old form, the recovery record saved, and the setting written. The
/// record, once the card took the write.
#[expect(
    clippy::too_many_arguments,
    reason = "the card, the session cache, the journal, the check, the change and both PINs"
)]
fn write_setting(
    tx: &mut Tx,
    cache: &mut Option<pgp::Kdf>,
    journal: &mut dyn KdfJournal,
    check: &KdfSwitchCheck,
    target: KdfTarget,
    old: &pgp::Kdf,
    new: &pgp::Kdf,
    new_value: &[u8],
    admin_pin: &[u8],
    user_pin: &[u8],
) -> Result<KdfJournalRecord, KdfSwitchError> {
    let unchanged = |step, cause| stopped(target, step, KdfCardState::Unchanged, cause);
    // 2.
    verify_with(tx, old, pgp::PW1_SIGN, user_pin)
        .map_err(|e| unchanged(KdfStep::CheckUserPin, e))?;
    verify_with(tx, old, pgp::PW3_ADMIN, admin_pin)
        .map_err(|e| unchanged(KdfStep::CheckAdminPin, e))?;

    // 3.
    let rec = KdfJournalRecord {
        aid: check.aid.clone(),
        target,
        old: check.current.clone(),
        new: new_value.to_vec(),
        pins: None,
        user_pin_set: false,
        admin_pin_set: false,
    };
    journal.save(&rec).map_err(|e| {
        unchanged(
            KdfStep::SaveRecord,
            TransportError::OpenPgpKdfRecordNotSaved(e),
        )
    })?;

    // 4. Whatever the card answers, the setting the session cached may
    // be gone.
    let written = tx(&pgp::put_kdf(new_value));
    *cache = None;
    let answer = written.map(|(_, sw)| sw);
    if answer.as_ref().ok() != Some(&pgp::SW_OK) {
        return Err(write_failed(tx, journal, check, target, old, new, answer));
    }
    Ok(rec)
}

/// A stopped switch.
fn stopped(
    target: KdfTarget,
    step: KdfStep,
    state: KdfCardState,
    cause: TransportError,
) -> KdfSwitchError {
    KdfSwitchError::Stopped {
        target,
        step,
        state,
        cause: Box::new(cause),
    }
}

/// `VERIFY 83` with `pin` (as the card compares it); a status other than
/// `9000` maps from the status word alone, with no `C4` read after it.
fn verify_admin(tx: &mut Tx, pin: &[u8]) -> Result<(), TransportError> {
    check_admin(tx, pin).map_err(|(cause, _)| cause)
}

/// [`verify_admin`], with whether a refusal could be a typo: one that
/// leaves tries (`63Cx` with x > 0), or `6982` with no count. A blocked
/// PIN (`6983`) or none left (`63C0`) isn't: the check refuses a switch
/// with fewer than [`KDF_MIN_ADMIN_TRIES`].
fn check_admin(tx: &mut Tx, pin: &[u8]) -> Result<(), (TransportError, bool)> {
    let apdu = Zeroizing::new(pgp::verify(pgp::PW3_ADMIN, pin));
    let (_, sw) = tx(&apdu).map_err(|e| (e, false))?;
    if sw == pgp::SW_OK {
        return Ok(());
    }
    let typo =
        sw == SW_SECURITY_NOT_SATISFIED || crate::sw_tries_remaining(sw).is_some_and(|n| n > 0);
    Err((pin_answer_error("openpgp verify", sw), typo))
}

/// Step 7's admin PIN check on a finish run whose record has the user PIN
/// set and the admin PIN not. CHANGE REFERENCE DATA may have run anyway
/// (its answer, or the save after it, lost), so the card holds the admin
/// PIN either as the record says (`held`) or as typed in the new form
/// (`typed_new`). `held` goes first. A typo answer to it (see
/// [`check_admin`]) that leaves at least [`KDF_MIN_ADMIN_TRIES`] tries
/// gets one `VERIFY 83` with `typed_new`, unless the two are the same
/// bytes (the default typed on a card that reset its PINs); a `6982` with
/// no count is taken to have spent one of `tries_pw3`, the count the
/// check read. `Ok(false)`: the card holds `held`. `Ok(true)`: it holds
/// `typed_new`, so the admin PIN is set already. Else the stop's state and
/// cause: a refused PIN that isn't a typo is [`KdfCardState::Unexpected`];
/// anything else is [`KdfCardState::AdminFormUnknown`], as no answer here
/// says which form the card holds.
fn check_admin_either_form(
    tx: &mut Tx,
    tries_pw3: u8,
    held: &[u8],
    typed_new: &[u8],
) -> Result<bool, (KdfCardState, TransportError)> {
    let unknown = KdfCardState::AdminFormUnknown;
    let cause = match check_admin(tx, held) {
        Ok(()) => return Ok(false),
        Err((cause, true)) => cause,
        Err((cause, false)) => return Err((unless_pin_refused(&cause, unknown), cause)),
    };
    let left = match cause {
        TransportError::OpenPgpPinRejected {
            tries_remaining: Some(n),
        } => n,
        _ => tries_pw3.saturating_sub(1),
    };
    if left < KDF_MIN_ADMIN_TRIES || held == typed_new {
        return Err((unknown, cause));
    }
    match check_admin(tx, typed_new) {
        Ok(()) => Ok(true),
        Err((cause, true)) => Err((unknown, cause)),
        Err((cause, false)) => Err((unless_pin_refused(&cause, unknown), cause)),
    }
}

/// Where the card is, by the last step a recovery record marks as done:
/// the setting written ([`KdfCardState::NotSetBack`]), the card's PIN
/// behavior known, the user PIN set, or both PINs set. With the user PIN
/// set, the admin PIN's form is unknown (a CHANGE REFERENCE DATA may have
/// run unrecorded). With both set, a card that kept its PINs may still
/// hold its old reset code; one that reset them has only the read-back
/// left.
fn recorded_state(rec: &KdfJournalRecord) -> KdfCardState {
    match (rec.pins, rec.user_pin_set, rec.admin_pin_set) {
        (None, _, _) => KdfCardState::NotSetBack,
        (Some(PinBehavior::Reset), false, _) => KdfCardState::PinsDefault,
        (Some(PinBehavior::Kept), false, _) => KdfCardState::PinsOldForm,
        (Some(_), true, false) => KdfCardState::AdminFormUnknown,
        (Some(PinBehavior::Kept), true, true) => KdfCardState::ResetCodeLeft,
        (Some(PinBehavior::Reset), true, true) => KdfCardState::NotReadBack,
    }
}

/// The host's checks of one PIN before anything is sent: the minimum
/// length under the old and the new setting (a card with KDF on sees
/// only a hash and can't check it), and when the new setting sends PINs
/// as typed, the card's maximum `max`.
fn host_pin_check(
    old: &pgp::Kdf,
    new: &pgp::Kdf,
    role: pgp::PinRole,
    pin: &[u8],
    max: u8,
) -> Result<(), TransportError> {
    check_pin_len(old, role, pin)?;
    check_pin_len(new, role, pin)?;
    if !new.is_on() && pin.len() > usize::from(max) {
        return Err(TransportError::OpenPgpPinTooLong {
            pin: role.label(),
            max: usize::from(max),
        });
    }
    Ok(())
}

/// Keep the record's progress; best effort (a lost flag repeats one step
/// on the next run).
fn save_progress(journal: &mut dyn KdfJournal, rec: &KdfJournalRecord) {
    let _ = journal.save(rec);
}

/// Where a PIN command the card should have taken left it, when it
/// failed with `cause`: a refused PIN means the card holds PINs neither
/// known kind of card would, so [`KdfCardState::Unexpected`]; anything else
/// changed nothing, so `state`, where the last step left it.
fn unless_pin_refused(cause: &TransportError, state: KdfCardState) -> KdfCardState {
    if matches!(cause, TransportError::OpenPgpPinRejected { .. }) {
        KdfCardState::Unexpected
    } else {
        state
    }
}

/// A write of the setting that got no `9000`: `answer` is the card's
/// status word, or the error when no answer came back. The one command
/// sent past it is `GET DATA F9`, a read that spends no PIN try, and the
/// setting it finds (compared parsed) says where the card is:
///
/// - the old one: nothing changed, and the record is dropped. A YubiKey's
///   `6985` is then its refusal to write with keys on it (unless Key
///   Information listed none).
/// - the new one: after a refusal, [`KdfCardState::Unexpected`]; after no
///   answer, the card took the write, so [`KdfCardState::NotSetBack`].
/// - another one, or none read: [`KdfCardState::SettingUnknown`].
///
/// The record stays in all but the first case, for the next run.
fn write_failed(
    tx: &mut Tx,
    journal: &mut dyn KdfJournal,
    check: &KdfSwitchCheck,
    target: KdfTarget,
    old: &pgp::Kdf,
    new: &pgp::Kdf,
    answer: Result<u16, TransportError>,
) -> KdfSwitchError {
    let found = match tx(&pgp::get_kdf()) {
        Ok((bytes, sw)) => decode_kdf_reply(&bytes, sw).ok().and_then(Result::ok),
        Err(_) => None,
    };
    let (refused, cause) = match answer {
        Ok(sw) => (Some(sw), apdu_error("openpgp put kdf setting", sw)),
        Err(e) => (None, e),
    };
    let state = match found {
        Some(kdf) if kdf == *old => {
            // Best effort: a record left behind reads as stale next time.
            let _ = journal.clear(&check.aid);
            let yubikey = pgp::aid_manufacturer_id(&check.aid) == Some(pgp::MANUFACTURER_ID_YUBICO);
            if refused == Some(SW_CONDITIONS_NOT_SATISFIED)
                && yubikey
                && check.yubikey_keys_present != Some(false)
            {
                return KdfSwitchError::Refused(KdfRefusal::KeysOnYubiKey);
            }
            KdfCardState::Unchanged
        }
        Some(kdf) if kdf == *new => {
            if refused.is_some() {
                KdfCardState::Unexpected
            } else {
                KdfCardState::NotSetBack
            }
        }
        _ => KdfCardState::SettingUnknown,
    };
    KdfSwitchError::Stopped {
        target,
        step: KdfStep::WriteSetting,
        state,
        cause: Box::new(cause),
    }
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
