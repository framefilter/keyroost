//! PC/SC transport and applet sessions for hardware security keys.
//!
//! This crate is the bridge between the pure byte-layer crates
//! (`keyroost-proto`, `keyroost-oath`, `keyroost-openpgp`, `keyroost-piv`)
//! and the real device. It handles reader discovery, APDU exchange, and the
//! per-applet sessions — the Molto2 challenge-response auth handshake below,
//! plus the OATH, OpenPGP and PIV sessions in their own modules.
//!
//! ```no_run
//! use keyroost_transport::{Session, TransportError};
//! use keyroost_proto::commands::DEFAULT_CUSTOMER_KEY;
//!
//! # fn main() -> Result<(), TransportError> {
//! let mut session = Session::open()?;
//! let info = session.read_info()?;
//! session.authenticate(DEFAULT_CUSTOMER_KEY)?;
//! session.set_title(0, "Example")?;
//! # Ok(()) }
//! ```

use std::fmt;

use keyroost_hid::UsbDeviceKey;
use keyroost_proto::commands::{
    self, derive_sm4_key, sw_auth_failed, sw_completed, sw_ok, Command, ProfileConfig,
    ProfilePublicData, PublicDataError,
};
use keyroost_proto::trace::{abbreviate, format_line, Dir};
use pcsc::{
    Attribute, Card, Context, Error as PcscError, Protocols, ReaderState, Scope, ShareMode, State,
    PNP_NOTIFICATION,
};

/// The one place a PC/SC context is established. Under the test-only
/// `KEYROOST_DEVICE_TEST=none` switch there is no PC/SC service to talk to, so
/// no key can be reached.
pub(crate) fn establish_context() -> Result<Context, PcscError> {
    if keyroost_proto::devices_hidden() {
        return Err(PcscError::NoService);
    }
    Context::establish(Scope::User)
}

/// Connect to `reader`, shared, on any protocol: what every session and
/// probe here does first.
///
/// On Windows the card of a Feitian ePass FIDO NFC Plus (USB `096E:0853`,
/// reader "FS CCID 0") can stay unresponsive after plug-in: the reader's cold
/// reset fails, and `SCardConnect` answers `SCARD_W_UNRESPONSIVE_CARD`, or
/// `SCARD_E_PROTO_MISMATCH` some ten seconds after an earlier warm reset.
/// Nothing on the key is reachable then: OpenPGP, PIV and Feitian OTP all go
/// undetected. A warm reset on a direct connection brings the card up. So
/// on Windows, for a Feitian reader, either of those two errors gets one
/// warm reset and one more try; every other reader, error and outcome is
/// returned as it came.
///
/// Measured on one PC (Windows 11, the inbox CCID driver), where the same
/// key went from no applet detected to all three with this retry; reported
/// on other PCs. A Feitian BioPass FIDO Pro (USB `096E:086A`) connected
/// without it there. Why the cold reset fails is not established.
///
/// The reset changes the card's state, so it is traced: a `connect` line
/// when it is tried and one with its outcome, under `--debug` /
/// `KEYROOST_PROBE_DEBUG` and in the app's activity log.
pub(crate) fn connect_shared(
    context: &Context,
    reader: &std::ffi::CStr,
) -> Result<Card, PcscError> {
    let connect = || context.connect(reader, ShareMode::Shared, Protocols::ANY);
    #[cfg(windows)]
    {
        retry_after_warm_reset(
            &reader.to_string_lossy(),
            connect(),
            || warm_reset(context, reader),
            connect,
        )
    }
    #[cfg(not(windows))]
    {
        connect()
    }
}

/// [`connect_shared`]'s retry, apart from PC/SC so it is tested on every
/// system: `first` is the connect's outcome, `reset` warm-resets the card
/// (`false` when it couldn't), and `again` connects once more. Only a
/// Feitian reader's `UnresponsiveCard` or `ProtoMismatch` gets the reset;
/// everything else is returned as it came, untraced. When the reset can't
/// be done, the first error stands.
#[cfg(any(windows, test))]
fn retry_after_warm_reset<T>(
    reader: &str,
    first: Result<T, PcscError>,
    reset: impl FnOnce() -> bool,
    again: impl FnOnce() -> Result<T, PcscError>,
) -> Result<T, PcscError> {
    let error = match first {
        Err(e @ (PcscError::UnresponsiveCard | PcscError::ProtoMismatch))
            if is_feitian_reader(reader) =>
        {
            e
        }
        other => return other,
    };
    let shown = keyroost_proto::trace::reader_name(reader);
    connect_note(&format!(
        "{shown}: {error:?}; warm reset of the card, then connect again"
    ));
    if !reset() {
        connect_note(&format!("{shown}: warm reset not done; {error:?} stands"));
        return Err(error);
    }
    let result = again();
    match &result {
        Ok(_) => connect_note(&format!("{shown}: connected after the warm reset")),
        Err(e) => connect_note(&format!("{shown}: {e:?} after the warm reset")),
    }
    result
}

/// One connect trace line in the shared grammar: on stderr under `--debug`
/// or `KEYROOST_PROBE_DEBUG` (the probe trace switch, which `--debug` turns
/// on), and into the activity log's capture when one is open.
#[cfg(any(windows, test))]
fn connect_note(body: &str) {
    keyroost_proto::trace::emit(probe_trace_on(), || format_line(Dir::Note, "connect", body));
}

/// The reader of the key the warm reset was measured on: Windows names it
/// "FS CCID 0". The other Feitian reader name seen ("FT CCID 0", a BioPass
/// FIDO Pro) connects normally and never needed the reset, so it isn't
/// matched.
#[cfg(any(windows, test))]
fn is_feitian_reader(name: &str) -> bool {
    name.starts_with("FS CCID")
}

/// Warm-reset the card in `reader` over a direct connection, which needs no
/// card protocol, and release it without a further reset. `false` when the
/// reader can't be opened that way or refuses the reset.
#[cfg(windows)]
fn warm_reset(context: &Context, reader: &std::ffi::CStr) -> bool {
    let Ok(card) = context.connect(reader, ShareMode::Direct, Protocols::UNDEFINED) else {
        return false;
    };
    // IOCTL_SMARTCARD_POWER is control function 1; its argument 2 is
    // SCARD_WARM_RESET.
    let mut answer = [0u8; 64];
    let ok = card
        .control(pcsc::ctl_code(1), &2u32.to_le_bytes(), &mut answer)
        .is_ok();
    // pcsc's `Drop` would reset the card again.
    let _ = card.disconnect(pcsc::Disposition::LeaveCard);
    ok
}

/// Constant-time slice equality (fold-XOR; no early exit on the bytes): how
/// one secret is compared with another anywhere in this crate (a PIV
/// management-key witness, a vault's largeBlobKey).
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

mod oath;
pub use oath::OathSession;

mod feitianotp;
pub use feitianotp::{FeitianOtpListing, FeitianOtpSession};

mod trustkey;
pub use trustkey::{
    CalculateSkip, ProbeOutcome, ProbeReport, ProbeStep, TrustKeyError, TrustKeyListing,
    TrustKeySession,
};

mod canokey;
pub use canokey::{AdminPinState, CanoKeyAdminSession};

mod ctap_pcsc;
pub use ctap_pcsc::{CtapPcscDevice, CANOKEY_READER_RESET, WINDOWS_NEEDS_ADMIN};

mod token2prog;
pub use token2prog::Token2ProgSession;

mod openpgp;
pub use openpgp::{
    ImportKey, KdfCardState, KdfJournal, KdfJournalRecord, KdfPending, KdfRefusal, KdfStep,
    KdfSwitchCheck, KdfSwitchDone, KdfSwitchError, KdfTarget, KeyImport, OpenPgpKdf,
    OpenPgpSession, OpenPgpStatus, PinBehavior, KDF_MIN_ADMIN_TRIES, KDF_RESET_CODE_GONE,
    KDF_RESET_CODE_NOTE,
};

mod gzip;

mod recover;

mod piv;
pub mod piv_import;
pub use piv::{
    random_chuid_guid, random_management_key, self_test_wanted_pin, CertCompression, CertImport,
    CertUnreadable, CurrentMgmtAuth, FactoryResetOutcome, FactoryResetPlan, PinProtectMaintenance,
    PivAppletIdentity, PivResetPreview, PivRetiredSlots, PivSession, PivSessionState,
    PivSignedObject, PivSlotDetail, PivSlotStatus, PivStatus, PivStatusDetailed, SlotKeyPresence,
};

/// Fuzzing-only entry points for the compressed-certificate reader. Not
/// public API: `#[doc(hidden)]`, no stability promise, and no production
/// caller — the same `pub` + `#[doc(hidden)]` pattern
/// `keyroost_winwebauthn::parse_detail_path` uses so the out-of-tree
/// `fuzz/` workspace (target `piv_cert_gzip`) can reach crate-private
/// decoders of card-supplied bytes.
#[doc(hidden)]
pub mod fuzzing {
    /// Fuzzing only: the crate-private inflate cap (64 KiB).
    pub const MAX_CERT_DECOMPRESSED: usize = crate::gzip::MAX_CERT_DECOMPRESSED;

    /// Fuzzing only: the crate-private gzip reader behind compressed PIV
    /// certificate objects.
    pub fn gunzip_capped(data: &[u8]) -> Result<Vec<u8>, crate::CertUnreadable> {
        crate::gzip::gunzip_capped(data)
    }

    /// Fuzzing only: the crate-private GET DATA certificate-object decoder
    /// (`53 { 70 <cert> 71 <CertInfo> }`, inflating when CertInfo says gzip).
    pub fn cert_object_der(body: &[u8]) -> Result<Option<Vec<u8>>, crate::CertUnreadable> {
        crate::piv::cert_object_der(body)
    }
}

mod token2otp;
pub use token2otp::{
    otp_type_str, ButtonPrompt, HidOtpTransport, OtpTransportError, PcScOtpTransport,
    Token2OtpSession, UnlockMethod,
};

/// Opt-in per-thread APDU trace capture, for front ends that want the wire
/// exchange behind one operation rather than only a stderr stream. See the
/// module doc for why this is thread-local instead of a passed-in sink.
pub mod trace;

/// Bulk-import adapters: store a planned import on OATH, Token2 OTP and Molto2
/// keys one code at a time (see `keyroost_import::run`).
pub mod import;

pub mod vault;

/// Read-only identity reads (#51) used to match a key's FIDO-HID node to its
/// smart-card reader.
pub mod identity;

/// Re-exported so front-ends can name a key slot without depending on
/// `keyroost-openpgp` directly (which would duplicate the crate in their graph).
pub use keyroost_openpgp::{
    describe_algorithm_attributes, parse_algorithm_attributes, AlgorithmAttributes,
    AlgorithmInformation, Curve, EccKind, EccPrivateKeyParts, KeyAlg as OpenPgpKeyAlg, KeyCrt,
    PublicKey as OpenPgpPublicKey, RsaPrivateKeyParts, SlotMismatch,
};

/// Things that can go wrong talking to a Molto2.
#[non_exhaustive]
#[derive(Debug)]
pub enum TransportError {
    /// PC/SC service unavailable (the smart-card service is not running).
    PcscUnavailable(pcsc::Error),
    /// No connected reader matches the Molto2 name hint.
    NoMolto2Reader,
    /// A read that connects to a reader of its own was asked for a Molto2
    /// reader, which is read only through its own [`Session`].
    Molto2ReaderRefused,
    /// Underlying PC/SC error during transmit / connect.
    Pcsc(pcsc::Error),
    /// Device returned a non-success status word.
    Apdu {
        label: &'static str,
        sw1: u8,
        sw2: u8,
    },
    /// Authentication failed; device reports tries remaining.
    AuthFailed { tries_remaining: Option<u8> },
    /// Response payload was shorter than expected.
    ShortResponse {
        label: &'static str,
        got: usize,
        expected_min: usize,
    },
    /// Response payload had unexpected structure.
    MalformedResponse(&'static str),
    /// The per-profile public block failed strict envelope validation.
    PublicData(PublicDataError),
    /// An OATH applet response could not be parsed.
    OathParse(keyroost_oath::ParseError),
    /// The OATH applet rejected the supplied password.
    OathPasswordRejected,
    /// An OpenPGP applet response could not be parsed.
    OpenPgpParse(keyroost_openpgp::ParseError),
    /// No OpenPGP applet is present on the selected card (`SW 6A82`).
    NoOpenPgpApplet,
    /// The OpenPGP applet rejected the supplied PIN. `tries_remaining` is the
    /// count the card reported (`63 Cx`), or `None` when blocked / unknown.
    OpenPgpPinRejected { tries_remaining: Option<u8> },
    /// A deliberately-wrong guess in the factory-reset blocking loop was
    /// *accepted*: it happened to be the card's live PW1/PW3. The counter never
    /// decrements for a correct PIN, so that password can't be blocked this way.
    OpenPgpPinGuessAccepted,
    /// The card's KDF setting (`F9`) is one keyroost doesn't recognize, so
    /// it can't tell how the card wants PINs hashed. No PIN was sent.
    OpenPgpKdfUnrecognized(keyroost_openpgp::KdfError),
    /// A PIN shorter than the spec allows. Checked on the host when the
    /// card's KDF setting is on (the card can't check a hashed one), and
    /// always for a reset code and for the new user PIN set with one. `pin`
    /// is "user PIN", "admin PIN" or "reset code". Nothing was sent.
    OpenPgpPinTooShort { pin: &'static str, min: usize },
    /// The card refused the reset code when unblocking the user PIN with
    /// it. `tries_remaining` is the reset code's count, from the card's
    /// answer (`63Cx`) or a re-read of the PW status (`C4`); `None` when
    /// neither gave one.
    OpenPgpResetCodeRejected { tries_remaining: Option<u8> },
    /// The card's reset-code counter is 0: it has no reset code, or the
    /// code is blocked after too many wrong tries. The two read the same
    /// on the card.
    OpenPgpNoResetCode,
    /// The admin PIN verified, but the card refused to remove its reset
    /// code (empty `PUT DATA D3`) with status word `sw`.
    OpenPgpResetCodeClearRefused { sw: u16 },
    /// The card answered the reset-code unblock with status word `sw`
    /// (`6A80` or `6985`) without counting a try: it refuses this code
    /// outright (a YubiKey invalidates its reset code when KDF is turned on
    /// or off; a Token2 PIN+ answers `6985` once its code was removed).
    OpenPgpResetCodeRefused { sw: u16 },
    /// A PIN longer than the card takes as typed (`C4`'s maximum, PW1's
    /// format bit cleared). `pin` is "user PIN", "admin PIN" or "reset
    /// code". No PIN was sent.
    OpenPgpPinTooLong { pin: &'static str, max: usize },
    /// The recovery record of a KDF change couldn't be saved, so the
    /// setting wasn't written.
    OpenPgpKdfRecordNotSaved(std::io::Error),
    /// The KDF setting read back after a change isn't the one written.
    OpenPgpKdfReadBackDiffers,
    /// A PIV applet response could not be parsed.
    PivParse(keyroost_piv::ParseError),
    /// No PIV applet is present on the selected card (`SW 6A82` on SELECT).
    NoPivApplet,
    /// PIV management-key authentication failed (the card's challenge response
    /// did not verify, i.e. the supplied management key is wrong).
    PivManagementAuthFailed,
    /// [`PivSession::authenticate_management_via_pin`]'s PIN VERIFY
    /// succeeded, but — on every fingerprint except HID Crescendo, which
    /// this error can't occur for — its PIN-protected-data read came back
    /// with no management key: either the read itself failed, or it
    /// succeeded with no tag `0x88` / subtag `0x89` inside. Either way,
    /// PIN-based management auth simply hasn't been set up on this card yet.
    PivPinProtectedKeyNotSet,
    /// [`PivSession::delete_management_key_hid_crescendo`] was called on a
    /// device that isn't a HID Crescendo unit with no real `0x9B` slot
    /// object — deleting the management key outright has no equivalent on
    /// any other applet (a standard PIV management key is mandatory and can
    /// only be replaced). A caller that only offers this option when
    /// `PivSession::fingerprint` already says so should never actually see
    /// this.
    PivManagementKeyDeleteUnsupported,
    /// [`PivSession::set_management_key`] was asked for a key that needs a
    /// touch on a card whose own management-key command has no such form (a
    /// Feitian card). Nothing was sent.
    PivManagementKeyTouchUnsupported,
    /// A PIV PIN/PUK verification failed; `tries_remaining` is the count the
    /// card reported (`63 Cx`), or `None` when blocked / unknown.
    PivPinRejected { tries_remaining: Option<u8> },
    /// A PIV operation needed an authorization (management key or PIN) that
    /// hadn't been satisfied, or a touch the key didn't get in time
    /// (`SW 6982`; a YubiKey answers a touch timeout this way).
    PivSecurityNotSatisfied,
    /// A supplied PIV management key was the wrong length for its algorithm.
    PivBadKeyLength,
    /// A supplied PIV PIN/PUK was outside the 6–8 byte range the card stores.
    /// Caught before transmit — the card would silently truncate or pad.
    PivBadPinLength,
    /// PIV reset refused by the card: the PIN and PUK must both be blocked
    /// before the applet allows a factory reset. Different fingerprints have
    /// been observed answering this identical precondition with `SW 6982`,
    /// `6983`, or `6985` — [`PivSession::reset`] maps all three onto this one
    /// variant.
    PivResetNotAllowed,
    /// `PivSession::factory_reset` was refused before it started: this
    /// fingerprint's [`keyroost_piv::compat::PivExtension::Reset`] gate
    /// resolves [`keyroost_piv::compat::FeatureGate::Unsupported`], so
    /// blocking its PIN and PUK (which the burn-dance path does
    /// deliberately) would have no way back.
    PivResetUnsupported,
    /// `PivSession::factory_reset` was refused before it started: this
    /// fingerprint carries [`keyroost_piv::compat::PivQuirk::ResetNeedsManagementAuth`]
    /// and no credential was supplied — RESET needs an authenticated
    /// management-key session here, not the PIN/PUK-blocked precondition the
    /// burn-dance path automates. Burning the PIN and PUK anyway would only
    /// leave the card locked with no working RESET behind it.
    PivResetNeedsManagementAuth,
    /// `PivSession::reset` was refused before it started: this fingerprint
    /// carries [`keyroost_piv::compat::PivQuirk::ResetFailsIfManagementKeyIsAes`]
    /// and the card's management key currently reports an AES algorithm
    /// (`.0`) rather than 3DES. Every known version of this applet's own
    /// RESET handler unconditionally casts the `0x9B` key object to `DESKey`
    /// and throws when it's actually an AES key — sending RESET here would
    /// only get that exception reported back as a non-success status word.
    /// Change the management key back to 3DES first, then retry.
    PivResetManagementKeyMustBe3Des(keyroost_piv::MgmtAlg),
    /// `PivSession::factory_reset`'s RESET attempt failed on a card whose
    /// [`keyroost_piv::compat::PivExtension::Reset`] support resolves
    /// [`keyroost_piv::compat::FeatureGate::Unverified`] — it deliberately
    /// skipped its usual PIN/PUK pre-blocking here (blocking both counters
    /// on a device that might not actually implement RESET risks leaving it
    /// permanently locked), so this is what the bare attempt got back from
    /// the card.
    PivResetUnverifiedFailed(Box<TransportError>),
    /// A PIV RESET sent with `--force` on a card whose
    /// [`keyroost_piv::compat::PivExtension::Reset`] support resolves
    /// [`keyroost_piv::compat::FeatureGate::Unsupported`] was refused. Only the
    /// bare RESET is sent on that path (the PIN and PUK are never blocked on
    /// the support list's behalf), so this is what the card answered to it.
    PivResetForcedFailed(Box<TransportError>),
    /// `PivSession::factory_reset`'s device-wide mechanism
    /// ([`keyroost_piv::compat::PivExtension::ResetGlobal`] — HID
    /// Crescendo's ACA RESET CARD today) failed: the SELECT, the
    /// authentication, or RESET CARD itself. No PIN or PUK was ever touched
    /// on this path — unlike a burn-dance failure
    /// ([`Self::PivResetIncomplete`]), a caller must not append the "PIV
    /// may now be locked" caveat that one gets.
    PivResetGlobalFailed(Box<TransportError>),
    /// `PivSession::factory_reset` authenticated a management-key session
    /// (because this fingerprint carries
    /// [`keyroost_piv::compat::PivQuirk::ResetNeedsManagementAuth`] and a
    /// credential was supplied — see [`Self::PivResetNeedsManagementAuth`]
    /// for the no-credential refusal instead) but the authentication itself,
    /// or the RESET attempt right after it, failed. No PIN or PUK was ever
    /// touched on this path either.
    PivResetManagementAuthFailed(Box<TransportError>),
    /// `PivSession::factory_reset`'s burn-dance path stopped part-way: a
    /// blocking loop hit its attempt cap without the card reporting the
    /// credential blocked, so RESET was never sent. Carries the state the
    /// card is actually in.
    PivResetIncomplete(&'static str),
    /// A deliberately-wrong PUK guess in `PivSession::factory_reset`'s
    /// burn-dance path was *accepted*: RESET RETRY COUNTER really ran, so
    /// the card's PIN was rewritten to a known value and unblocked.
    PivPukGuessAccepted,
    /// A PIV MOVE KEY refused because the destination slot already holds a key
    /// (GET METADATA pre-check, ahead of the card's own refusal).
    PivDestinationOccupied(keyroost_piv::Slot),
    /// The slot holds a certificate, flagged compressed, that cannot be read
    /// (see [`CertUnreadable`]). Distinct from "no certificate": the slot is
    /// occupied, and writing a new certificate replaces it.
    PivCertUnreadable {
        slot: keyroost_piv::Slot,
        reason: CertUnreadable,
    },
    /// A certificate import the card refused as too long (`SW 6700` to the
    /// PUT DATA of the slot's certificate object). `len` is the DER length;
    /// `compressed_len` is the gzip-compressed length when the compressed
    /// form was tried and refused too, `None` when it was not tried.
    PivCertTooLarge {
        slot: keyroost_piv::Slot,
        len: usize,
        compressed_len: Option<usize>,
    },
    /// A certificate was stored compressed, but reading the slot back did
    /// not return the certificate that was written.
    PivCertReadbackMismatch { slot: keyroost_piv::Slot },
    /// A certificate import the card refused for lack of memory (`SW 6A84`).
    PivCardFull { slot: keyroost_piv::Slot },
    /// `PivSession::delete_key` on a HID Crescendo fingerprint needs the
    /// slot's current algorithm to build HID's own INJECT PKI KEY delete
    /// sequence (see [`keyroost_piv::fingerprint::hid_crescendo_c2300_delete_key`]/
    /// [`hid_crescendo_c4000_delete_key`](keyroost_piv::fingerprint::hid_crescendo_c4000_delete_key)),
    /// but this session's GET PIV PROPERTIES read never named an algorithm
    /// for `.0` — either the slot holds no key at all, or the read itself
    /// failed.
    PivDeleteKeyAlgorithmUnknown(keyroost_piv::Slot),
    /// `PivSession::delete_key` on [`keyroost_piv::fingerprint::HidCrescendoVariant::Generic`]
    /// tried both the C4000 and the C2300 INJECT PKI KEY delete sequence (in
    /// that order — see [`PivSession::delete_key`]'s doc) and both were
    /// refused. Carries the C2300 attempt's error, the last one tried — the
    /// C4000 attempt's is dropped, same as `PivSession::factory_reset`'s
    /// "wrong guess, not necessarily a real failure" unverified-gate
    /// fallbacks elsewhere do.
    PivDeleteKeyHidCrescendoGenericFailed(Box<TransportError>),
    /// The host operating system's random-number source failed; a security
    /// handshake that needs an unpredictable challenge was aborted.
    HostRngFailed,
    /// Building a certificate/CSR structure failed (bad subject, expiry before
    /// start, or an algorithm that cannot sign).
    X509(keyroost_piv::x509::X509Error),
    /// An OATH credential's name and/or secret would overflow the 255-byte
    /// short-APDU body. Mapped from the byte layer's fallible builders;
    /// reachable from an imported otpauth:// URI or QR code, and from a
    /// hostile card whose LIST response names are too long to use in
    /// follow-up CALCULATE/DELETE commands.
    OathCredentialTooLong,
    /// An OATH PUT, DELETE or RESET answered `6982` on an applet without a
    /// password. Nitrokey's secrets app asks for a touch to reset, and to save
    /// or delete a touch-required account, and answers `6982` when none comes
    /// in time. `action` is what was asked ("save the account", ...).
    OathNoTouch { action: &'static str },
    /// A CanoKey's OATH applet already holds an account of this name: it
    /// refuses a PUT of one with `6985` rather than overwrite it.
    OathNameExists,
    /// A CanoKey's OATH applet stores names and secrets of at most `max`
    /// bytes (canokey-core `include/oath.h`: `MAX_NAME_LEN`, and
    /// `MAX_KEY_LEN` less its two type and digits bytes); `what` names which.
    OathTooLongForCanoKey { what: &'static str, max: usize },
    /// A CanoKey's OATH applet has no RESET of its own: it is reset through
    /// the key's Admin applet, with the Admin PIN
    /// ([`CanoKeyAdminSession::reset_applet`]).
    OathResetIsCanoKeyAdmin,
    /// The CanoKey Admin PIN was wrong; it has `tries_remaining` tries left.
    CanoKeyAdminPinRejected { tries_remaining: u8 },
    /// The CanoKey Admin PIN is blocked: only a factory reset unblocks it.
    CanoKeyAdminPinBlocked,
    /// A CanoKey Admin PIN is 6 to 64 characters.
    CanoKeyAdminPinLength,
    /// The command needs the CanoKey Admin PIN verified first.
    CanoKeyAdminPinNeeded,
    /// The Admin PIN still reported tries left after every wrong guess a
    /// factory reset sends to block it.
    CanoKeyAdminPinWouldNotBlock,
    /// A CanoKey factory reset got no touch each time the key blinked.
    CanoKeyResetNoTouch,
    /// A CanoKey factory reset was refused: the Admin PIN isn't blocked, or
    /// the key is held to an NFC reader (it resets over USB only).
    CanoKeyResetNotAllowed,
    /// A Feitian OTP applet response could not be parsed.
    FeitianOtpParse(keyroost_feitianotp::ParseError),
    /// A Feitian OTP command could not be built: the name or secret does not
    /// fit, or the applet does not take the digits or period asked for.
    FeitianOtpBuild(keyroost_feitianotp::BuildError),
    /// A Feitian OTP CALCULATE, PUT or DELETE answered `6984` on every try:
    /// the key acts once it is touched and gives up after a few seconds
    /// without one. `action` is what was asked ("save the account", ...).
    FeitianOtpNoTouch { action: &'static str },
    /// A Feitian OTP command answered `6982` for `slot`. Feitian's software
    /// uses that answer for a slot that has an access code; keyroost has no
    /// way to enter one.
    FeitianOtpAccessCode { slot: &'static str },
    /// A Feitian OTP TOTP code came back for a time window that had ended
    /// while the key waited for its touch. The code was wiped, not returned.
    FeitianOtpWindowEnded,
    /// A Feitian OTP RESET was accepted, but listing the slots afterwards
    /// did not show all three empty. `left` says, per slot, how many
    /// entries it still holds or why it couldn't be checked.
    FeitianOtpResetUnconfirmed { left: Vec<String> },
    /// The key's FIDO HID interface, which can carry the Feitian OTP
    /// applet's commands in place of a smart-card reader, could not be
    /// opened or did not complete an exchange.
    FeitianOtpHid(String),
    /// A key with both interfaces: its reader could not be opened for the
    /// Feitian OTP applet (`reader`), and its FIDO HID interface, tried
    /// next, failed too (`hid`).
    FeitianOtpBothFailed {
        reader: Box<TransportError>,
        hid: Box<TransportError>,
    },
    /// The RSA key's public exponent is wider than the OpenPGP card's declared
    /// exponent field (`e_bits`). Caught before building the import (the pure
    /// builder would otherwise panic); guards against a malformed card
    /// attribute as well as a genuine key/card mismatch.
    OpenPgpExponentTooWide,
    /// The requested OpenPGP key algorithm cannot live in the requested slot
    /// (Ed25519 only signs; X25519 only agrees keys).
    OpenPgpSlotMismatch(keyroost_openpgp::SlotMismatch),
    /// `PivSession::import_certificate` refused: this session already knows
    /// `.0`'s current public key (GET METADATA, or this session's
    /// generate/`remember_pubkey` cache — see `PivSession::slot_key`), and
    /// the certificate about to be imported carries a different one. Only
    /// raised when both sides are actually knowable — see
    /// `PivSession::import_certificate`'s doc for why an unknowable slot key
    /// or an unparsable certificate key each fall through to "allow" instead.
    PivImportCertificateKeyMismatch(keyroost_piv::Slot),
    /// `PivSession::import_certificate`'s weaker, secondary refusal: the full
    /// key comparison above couldn't run at all (no GET METADATA/session
    /// cache for the slot), but `PivExtension::GetSlotKeyStatus` resolves
    /// `Supported` for this fingerprint, so its own live, device-reported
    /// channel could still name `slot`'s algorithm (`slot_algorithm`) — and
    /// it disagrees with the certificate's (`certificate_algorithm`), e.g. an
    /// RSA slot receiving an ECC certificate. The exact key bytes were never
    /// compared, only the algorithm.
    PivImportCertificateAlgorithmMismatch {
        slot: keyroost_piv::Slot,
        slot_algorithm: keyroost_piv::KeyAlg,
        certificate_algorithm: keyroost_piv::KeyAlg,
    },
    /// `PivSession::self_signed_certificate` or `PivSession::generate_csr`
    /// refused: what the card returned for `signed` is not a signature of
    /// the data it was sent, under the public key this session has for
    /// `slot` (GET METADATA, a Feitian card's attestation of the slot, or
    /// this session's generate/`remember_pubkey` cache — see
    /// `PivSession::slot_key`). `malformed` tells the two ways apart: `None`
    /// for a well-formed signature that does not verify, `Some(why)` for a
    /// reply that is not a signature of the form the key type has (an RSA
    /// reply not as long as the modulus or not below it, ECDSA that is not
    /// DER, Ed25519 that is not 64 bytes), `why` being
    /// `keyroost_pivtest::verify_signature`'s words for it.
    ///
    /// Raised before the certificate is stored or the request returned. Not
    /// raised when the host could not run the check at all: an unknowable
    /// result lets the operation through, as in
    /// `PivSession::import_certificate`.
    ///
    /// The variant may gain fields: match it with `..`.
    #[non_exhaustive]
    PivSignatureNotVerified {
        slot: keyroost_piv::Slot,
        signed: PivSignedObject,
        malformed: Option<&'static str>,
    },
    /// A PIV write failed after an earlier attempt at it failed at the reader
    /// (PC/SC layer) and was retried: that attempt may have been applied, so
    /// the card may hold what was being written. Carries the retry's error.
    PivWriteUnconfirmed(Box<TransportError>),
    /// An RSA-only operation (RSA key import) found the slot already holds an
    /// ECC key instead. `slot` is the CLI's `--slot` value (`sign` / `decrypt`
    /// / `auth`); `label` is the ECC algorithm's display label.
    OpenPgpSlotNotRsa { slot: &'static str, label: String },
    /// The card refused to set `slot` to the `label` algorithm (or, right
    /// after setting it, refused the key's data): it doesn't hold that key
    /// type there. `slot` is the slot's prose name (`signature` /
    /// `decryption` / `authentication`).
    OpenPgpAlgorithmRefused {
        slot: &'static str,
        label: &'static str,
    },
    /// After an import, the card's public key in `slot` is not the one the
    /// file has, so the slot was not registered.
    OpenPgpFingerprintMismatch { slot: &'static str },
    /// A key import failed after the card was already changed: `done` are
    /// the slots of the same set that now hold their new keys (empty for a
    /// single key, or when the first key of a set failed), `failed` is the
    /// slot whose import went wrong and `cause` why. `slot_changed`: a
    /// write for `failed` had already been sent (an attribute change, which
    /// wipes the slot, or the key itself), so its old key may be gone;
    /// otherwise that slot is as it was. Never built with `done` empty and
    /// `slot_changed` false — that failure changed nothing and is returned
    /// as its plain cause. Slots are prose names.
    OpenPgpKeySetPartial {
        done: Vec<&'static str>,
        failed: &'static str,
        slot_changed: bool,
        cause: Box<TransportError>,
    },
    /// The private key handed to an import is not a `label` key (an RSA key
    /// for an ECC slot, a scalar wider than the curve's field, or an RSA
    /// size no card holds).
    OpenPgpKeyNotForAlgorithm {
        slot: &'static str,
        label: &'static str,
    },
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::PcscUnavailable(e) => {
                write!(
                    f,
                    "PC/SC service is unavailable ({}). Make sure the smart-card service is running (pcscd on Linux; built in on macOS; the Smart Card service on Windows).",
                    e
                )
            }
            TransportError::NoMolto2Reader => {
                write!(
                    f,
                    "no Token2 Molto2 reader found. Is the device plugged in?"
                )
            }
            TransportError::Molto2ReaderRefused => write!(
                f,
                "a Molto2 is read only through its own session, so this read leaves its reader alone"
            ),
            TransportError::Pcsc(e) => write!(f, "PC/SC error: {}", e),
            TransportError::Apdu { label, sw1, sw2 } => {
                write!(f, "device rejected {}: SW={:02X}{:02X}", label, sw1, sw2)?;
                if let Some(desc) = iso_sw_description(*sw1, *sw2) {
                    write!(f, " ({desc})")?;
                }
                Ok(())
            }
            TransportError::AuthFailed { tries_remaining } => match tries_remaining {
                Some(n) => write!(
                    f,
                    "authentication failed (wrong customer key); {} attempt(s) remaining",
                    n
                ),
                None => write!(
                    f,
                    "authentication failed (wrong customer key); attempts remaining unknown"
                ),
            },
            TransportError::ShortResponse {
                label,
                got,
                expected_min,
            } => {
                write!(
                    f,
                    "{}: response too short ({} bytes, expected at least {})",
                    label, got, expected_min
                )
            }
            TransportError::MalformedResponse(s) => write!(f, "malformed response: {}", s),
            TransportError::PublicData(e) => {
                write!(f, "malformed per-profile public block: {}", e)
            }
            TransportError::OathParse(e) => write!(f, "OATH response parse error: {}", e),
            TransportError::OathPasswordRejected => {
                write!(f, "OATH applet rejected the password (wrong password)")
            }
            TransportError::OpenPgpParse(e) => write!(f, "OpenPGP response parse error: {}", e),
            TransportError::NoOpenPgpApplet => {
                write!(f, "no OpenPGP applet on this card")
            }
            TransportError::OpenPgpPinRejected {
                tries_remaining: Some(n),
            } => {
                write!(f, "OpenPGP PIN rejected; {} attempt(s) remaining", n)
            }
            TransportError::OpenPgpPinRejected {
                tries_remaining: None,
            } => {
                write!(f, "OpenPGP PIN rejected (PIN may be blocked)")
            }
            TransportError::OpenPgpPinGuessAccepted => write!(
                f,
                "the factory reset's throwaway guess turned out to be this card's \
                 real OpenPGP password, so the retry counter never moved and the \
                 password cannot be blocked this way. Change the card's PW1/PW3 \
                 and run the factory reset again."
            ),
            TransportError::OpenPgpKdfUnrecognized(e) => write!(
                f,
                "this card's OpenPGP KDF setting is one keyroost doesn't recognize ({e}); \
                 no PIN was sent to it"
            ),
            TransportError::OpenPgpPinTooShort { pin, min } => {
                write!(f, "OpenPGP {pin} must be at least {min} characters")
            }
            TransportError::OpenPgpResetCodeRejected {
                tries_remaining: Some(1),
            } => write!(f, "wrong reset code (1 try left)"),
            TransportError::OpenPgpResetCodeRejected {
                tries_remaining: Some(n),
            } => write!(f, "wrong reset code ({n} tries left)"),
            TransportError::OpenPgpResetCodeRejected {
                tries_remaining: None,
            } => write!(f, "wrong reset code"),
            TransportError::OpenPgpNoResetCode => write!(
                f,
                "this card has no reset code, or it's blocked after too many wrong tries"
            ),
            TransportError::OpenPgpResetCodeClearRefused { .. } => {
                write!(f, "this card doesn't allow removing its reset code")
            }
            TransportError::OpenPgpResetCodeRefused { .. } => {
                write!(f, "the card refused this reset code without counting a try")
            }
            TransportError::OpenPgpPinTooLong { pin, max } => {
                write!(f, "OpenPGP {pin} must be at most {max} characters")
            }
            TransportError::OpenPgpKdfRecordNotSaved(e) => {
                write!(f, "couldn't save the KDF recovery file ({e})")
            }
            TransportError::OpenPgpKdfReadBackDiffers => {
                write!(f, "the KDF setting read back isn't the one written")
            }
            TransportError::PivParse(e) => write!(f, "PIV response parse error: {}", e),
            TransportError::NoPivApplet => write!(f, "no PIV applet on this card"),
            TransportError::PivManagementAuthFailed => {
                write!(f, "PIV management-key authentication failed (wrong key)")
            }
            TransportError::PivPinProtectedKeyNotSet => write!(
                f,
                "PIN-based management unlock has not been set up on this card \
                 (no PIN-protected management key found)"
            ),
            TransportError::PivManagementKeyDeleteUnsupported => write!(
                f,
                "deleting the management key outright is only supported on HID Crescendo \
                 devices without a standard PIV management key"
            ),
            TransportError::PivManagementKeyTouchUnsupported => write!(
                f,
                "this key's management key cannot be set to need a touch; nothing was changed"
            ),
            TransportError::PivPinRejected {
                tries_remaining: Some(n),
            } => write!(f, "PIV PIN/PUK rejected ({} tries remaining)", n),
            TransportError::PivPinRejected {
                tries_remaining: None,
            } => write!(f, "PIV PIN/PUK rejected (may be blocked)"),
            TransportError::PivSecurityNotSatisfied => write!(
                f,
                "PIV operation needs a management-key auth, PIN or touch that wasn't given"
            ),
            TransportError::PivBadKeyLength => {
                write!(
                    f,
                    "PIV management key length does not match any algorithm this card accepts"
                )
            }
            TransportError::PivBadPinLength => {
                write!(f, "PIV PIN/PUK must be 6-8 characters")
            }
            TransportError::PivResetNotAllowed => {
                write!(
                    f,
                    "PIV reset refused: the PIN and PUK must both be blocked first"
                )
            }
            TransportError::PivResetUnsupported => write!(
                f,
                "this card does not implement the RESET instruction a factory \
                 reset depends on (it is a vendor extension, not part of \
                 the PIV standard). Getting there means deliberately blocking the \
                 PIN and the PUK, and on this card nothing could unblock them \
                 afterwards, so keyroost will not do it. A card like this has to \
                 be reset by whoever issued it."
            ),
            TransportError::PivResetNeedsManagementAuth => write!(
                f,
                "this card's RESET needs an authenticated management-key session, \
                 not the PIN/PUK-blocked precondition a factory reset otherwise \
                 automates \u{2014} and no such credential was supplied. \
                 Deliberately blocking the PIN and PUK anyway would only leave the \
                 card locked with no working RESET behind it, so keyroost refuses \
                 without a credential in hand."
            ),
            TransportError::PivResetManagementKeyMustBe3Des(alg) => write!(
                f,
                "this card's RESET is known to fail while the management key is {} — \
                 change it back to 3DES first, then retry the reset",
                alg.label()
            ),
            TransportError::PivResetUnverifiedFailed(inner) => {
                write!(
                    f,
                    "keyroost's list has no RESET entry for this card, so the \
                     factory reset sent it without first blocking the PIN and PUK \
                     \u{2014} and the card refused: {inner}."
                )?;
                // `PivResetNotAllowed`'s own message already states the exact
                // precondition the card reported (SW_AUTH_BLOCKED /
                // SW_CONDITIONS_NOT_SATISFIED); repeating a hedge to "consult
                // the documentation, commonly PIN+PUK blocked" would just say
                // the same thing a third time. Any other inner failure means
                // the card refused for some other reason this crate doesn't
                // recognize, so the generic pointer at the device's own docs
                // still earns its place there.
                if matches!(inner.as_ref(), TransportError::PivResetNotAllowed) {
                    write!(f, " Block both manually, then retry the factory reset.")
                } else {
                    write!(
                        f,
                        " Consult this device's own PIV documentation for RESET's \
                         precondition (commonly: the PIN and PUK both blocked, or \
                         an authenticated session) and perform it manually, then \
                         retry the factory reset."
                    )
                }
            }
            TransportError::PivResetForcedFailed(inner) => {
                write!(
                    f,
                    "the card refused the PIV RESET sent with --force: {inner}. \
                     The PIN and PUK were left as they were."
                )?;
                if matches!(inner.as_ref(), TransportError::PivResetNotAllowed) {
                    write!(
                        f,
                        " If this card resets only once both are blocked, block \
                         them deliberately, then run the reset again."
                    )
                } else {
                    Ok(())
                }
            }
            TransportError::PivResetGlobalFailed(inner) => write!(
                f,
                "this device's device-wide reset mechanism failed: {inner}. No PIN \
                 or PUK was touched \u{2014} PIV, and whatever else that mechanism \
                 covers, is untouched too."
            ),
            TransportError::PivResetManagementAuthFailed(inner) => write!(
                f,
                "the management-key session for this device's PIV RESET failed: \
                 {inner}. No PIN or PUK was touched."
            ),
            TransportError::PivResetIncomplete(state) => write!(f, "{}", state),
            TransportError::PivPukGuessAccepted => write!(
                f,
                "the factory reset's throwaway PUK guess turned out to be this \
                 card's real PUK, so the card unblocked the PIN and set it to \
                 123456 instead of counting a failed attempt. Change that PIN \
                 (`keyroostctl piv pin change`) before running the factory reset \
                 again."
            ),
            TransportError::PivDestinationOccupied(slot) => write!(
                f,
                "slot {} already holds a key — delete it first or pick an empty slot",
                slot.label()
            ),
            TransportError::PivCertUnreadable { slot, reason } => write!(
                f,
                "{} holds a certificate that cannot be read: {} (importing a new \
                 certificate replaces it; deleting the certificate clears it)",
                slot.label(),
                reason
            ),
            TransportError::PivCertTooLarge {
                slot,
                len,
                compressed_len: None,
            } => write!(
                f,
                "the certificate ({} bytes) is too large for {}: the card refused its \
                 length; storing it compressed may make it fit",
                len,
                slot.label()
            ),
            TransportError::PivCertTooLarge {
                slot,
                len,
                compressed_len: Some(compressed),
            } => write!(
                f,
                "the certificate ({} bytes, {} bytes compressed) is too large for {}: \
                 the card refused its length even compressed",
                len,
                compressed,
                slot.label()
            ),
            TransportError::PivCertReadbackMismatch { slot } => write!(
                f,
                "{}: the card did not return the certificate that was written \
                 (checked by reading it back after storing it compressed)",
                slot.label()
            ),
            TransportError::PivCardFull { slot } => write!(
                f,
                "the card has no room left to store a certificate in {}",
                slot.label()
            ),
            TransportError::PivDeleteKeyAlgorithmUnknown(slot) => write!(
                f,
                "cannot delete slot {}'s key: this device's GET PIV PROPERTIES read \
                 never named an algorithm for it (nothing loaded, or the read failed), \
                 and that's needed to build the delete command",
                slot.label()
            ),
            TransportError::PivDeleteKeyHidCrescendoGenericFailed(inner) => write!(
                f,
                "delete key failed: tried both HID Crescendo delete sequences \
                 (C4000, then C2300) and neither worked ({inner})"
            ),
            TransportError::HostRngFailed => {
                write!(f, "the host OS random-number source failed")
            }
            TransportError::X509(e) => write!(f, "{}", e),
            TransportError::OathCredentialTooLong => write!(
                f,
                "OATH credential name/secret is too long for the card \
                 (name + secret must fit a 255-byte command)"
            ),
            TransportError::OathNoTouch { action } => write!(
                f,
                "the key would not {action} (SW=6982); it may want a touch: \
                 try again and touch the key when it blinks"
            ),
            TransportError::OathNameExists => write!(
                f,
                "an account with this name is already on the key (SW=6985)"
            ),
            TransportError::OathTooLongForCanoKey { what, max } => {
                write!(f, "a CanoKey stores an OATH {what} of at most {max} bytes")
            }
            TransportError::OathResetIsCanoKeyAdmin => write!(
                f,
                "a CanoKey's OATH applet is reset through its Admin applet, \
                 with the CanoKey Admin PIN"
            ),
            TransportError::CanoKeyAdminPinRejected { tries_remaining } => write!(
                f,
                "wrong CanoKey Admin PIN ({tries_remaining} tries left before it blocks)"
            ),
            TransportError::CanoKeyAdminPinBlocked => write!(
                f,
                "the CanoKey Admin PIN is blocked. That erases nothing: passkeys, \
                 keys and codes keep working with their own PINs, but what needs \
                 the Admin PIN (an OATH reset, say) can't run. Only resetting the \
                 whole key with `keyroostctl factory-reset` unblocks it, and that \
                 erases everything on the key"
            ),
            TransportError::CanoKeyAdminPinLength => {
                write!(f, "a CanoKey Admin PIN is 6 to 64 characters")
            }
            TransportError::CanoKeyAdminPinNeeded => {
                write!(f, "the key asked for its CanoKey Admin PIN first (SW=6982)")
            }
            TransportError::CanoKeyAdminPinWouldNotBlock => write!(
                f,
                "the CanoKey Admin PIN did not block after the wrong PINs sent \
                 to block it, so the key was NOT reset"
            ),
            TransportError::CanoKeyResetNoTouch => write!(
                f,
                "the key didn't count a touch within two seconds of one of its \
                 five blinks, so it was NOT reset (SW=6982), and its Admin PIN \
                 stays blocked until a reset goes through. Run the reset again: \
                 each time it blinks, give it a quick tap and let go (holding it \
                 down doesn't count); the light stops when a tap counts"
            ),
            TransportError::CanoKeyResetNotAllowed => write!(
                f,
                "the key refused the factory reset (SW=6985): it resets only \
                 over USB, not held to an NFC reader, and only with its Admin \
                 PIN blocked"
            ),
            TransportError::FeitianOtpParse(e) => {
                write!(f, "Feitian OTP response parse error: {}", e)
            }
            TransportError::FeitianOtpBuild(e) => write!(f, "{}", e),
            TransportError::FeitianOtpNoTouch { action } => write!(
                f,
                "the key did not {action} (SW=6984): it waits for a touch and none \
                 came. Try again and touch the key when it blinks"
            ),
            TransportError::FeitianOtpAccessCode { slot } => write!(
                f,
                "the key refused (SW=6982) for slot {slot}. Feitian's software answers \
                 this way for a slot protected by an access code, which keyroost \
                 cannot enter"
            ),
            TransportError::FeitianOtpWindowEnded => {
                f.write_str(keyroost_proto::code_window::WINDOW_ENDED_DURING_TOUCH)
            }
            TransportError::FeitianOtpResetUnconfirmed { left } => write!(
                f,
                "the key accepted the Feitian OTP reset, but not every slot reads empty: {}",
                left.join("; ")
            ),
            TransportError::FeitianOtpHid(e) => {
                write!(f, "Feitian OTP over the key's FIDO HID interface: {e}")
            }
            TransportError::FeitianOtpBothFailed { reader, hid } => write!(
                f,
                "{reader}; the key's FIDO HID interface also failed ({hid})"
            ),
            TransportError::OpenPgpExponentTooWide => write!(
                f,
                "the key's RSA public exponent is wider than this OpenPGP card's \
                 declared exponent field"
            ),
            TransportError::OpenPgpSlotMismatch(e) => write!(f, "{e}"),
            TransportError::OpenPgpSlotNotRsa { slot, label } => write!(
                f,
                "the {slot} slot holds an ECC key ({label}); RSA import needs an RSA \
                 slot — run `openpgp key generate --slot {slot} --algorithm rsa2048` first"
            ),
            TransportError::OpenPgpAlgorithmRefused { slot, label } => write!(
                f,
                "this card doesn't accept {label} keys in the {slot} slot"
            ),
            TransportError::OpenPgpFingerprintMismatch { slot } => write!(
                f,
                "the card holds a different {slot} key than the file has; it was not registered"
            ),
            TransportError::OpenPgpKeySetPartial {
                done,
                failed,
                slot_changed,
                cause,
            } => {
                let state = if *slot_changed {
                    "that slot's old key may be gone"
                } else {
                    "that slot was not changed"
                };
                let list = match done.split_last() {
                    None => {
                        return write!(
                            f,
                            "the {failed} key failed after the card began replacing it \
                             ({state}): {cause}"
                        )
                    }
                    Some((one, [])) => format!("the {one} key"),
                    Some((last, rest)) => format!("the {} and {last} keys", rest.join(", ")),
                };
                write!(
                    f,
                    "loaded {list}; the {failed} key failed ({state}): {cause}"
                )
            }
            TransportError::OpenPgpKeyNotForAlgorithm { slot, label } => {
                write!(f, "the {slot} key can't be imported as {label}")
            }
            TransportError::PivImportCertificateKeyMismatch(slot) => write!(
                f,
                "certificate not imported: its public key does not match the key \
                 already in slot {} — either import the matching certificate, or \
                 start over by generating a fresh CSR or self-signed certificate for \
                 the slot's current key.",
                slot.label()
            ),
            TransportError::PivImportCertificateAlgorithmMismatch {
                slot,
                slot_algorithm,
                certificate_algorithm,
            } => write!(
                f,
                "certificate not imported: slot {} currently holds a {} key, but the \
                 certificate's key is {} — either import the matching certificate, or \
                 start over by generating a fresh CSR or self-signed certificate for \
                 the slot's current key.",
                slot.label(),
                slot_algorithm.label(),
                certificate_algorithm.label()
            ),
            TransportError::PivSignatureNotVerified {
                slot,
                signed,
                malformed,
            } => {
                // True in every flow, also when the slot's key was replaced
                // just before (`--generate-key`): only the certificate or
                // the request is spoken of.
                let (what, outcome) = match signed {
                    PivSignedObject::Certificate => ("certificate", "no certificate was stored"),
                    PivSignedObject::CertificateRequest => {
                        ("certificate request", "no request was produced")
                    }
                };
                let slot = slot.label();
                match malformed {
                    Some(why) => write!(
                        f,
                        "{what} not created: the card's reply for slot {slot} is not a \
                         well-formed signature ({why}); {outcome}."
                    ),
                    None => write!(
                        f,
                        "{what} not created: the signature the card returned does not \
                         verify against the public key of slot {slot}; {outcome}. Either \
                         that public key does not belong to the key in the slot, or the \
                         card did not sign the data it was sent."
                    ),
                }
            }
            TransportError::PivWriteUnconfirmed(retry) => write!(
                f,
                "the write may or may not have gone through: the first attempt failed \
                 at the reader, and the retry failed ({retry})"
            ),
        }
    }
}

impl std::error::Error for TransportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            TransportError::PcscUnavailable(e) | TransportError::Pcsc(e) => Some(e),
            TransportError::PublicData(e) => Some(e),
            TransportError::OathParse(e) => Some(e),
            TransportError::OpenPgpParse(e) => Some(e),
            TransportError::OpenPgpSlotMismatch(e) => Some(e),
            TransportError::OpenPgpKdfUnrecognized(e) => Some(e),
            TransportError::OpenPgpKdfRecordNotSaved(e) => Some(e),
            TransportError::OpenPgpKeySetPartial { cause, .. } => Some(cause.as_ref()),
            TransportError::PivParse(e) => Some(e),
            TransportError::PivResetUnverifiedFailed(e)
            | TransportError::PivResetForcedFailed(e)
            | TransportError::PivResetGlobalFailed(e)
            | TransportError::PivResetManagementAuthFailed(e)
            | TransportError::PivDeleteKeyHidCrescendoGenericFailed(e)
            | TransportError::PivWriteUnconfirmed(e) => Some(e.as_ref()),
            TransportError::X509(e) => Some(e),
            _ => None,
        }
    }
}

impl From<pcsc::Error> for TransportError {
    fn from(e: pcsc::Error) -> Self {
        TransportError::Pcsc(e)
    }
}

/// Outcome of a per-profile seed delete (idempotent: both are success).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeedDeleteOutcome {
    /// The slot had a seed and it is now gone (`90 00`).
    Deleted,
    /// The slot had no seed to begin with (`6A 83`).
    AlreadyEmpty,
}

/// Information returned by the `get_info` APDU.
#[derive(Debug, Clone)]
pub struct DeviceInfo {
    /// Vendor-assigned serial number string (ASCII).
    pub serial: String,
    /// On-device UTC time (unix epoch seconds).
    pub utc_time: u32,
}

/// An authenticated (or pre-auth) session against a Molto2 reader.
pub struct Session {
    card: Card,
    /// SM4 key derived from the customer key once auth succeeds. `None` before auth.
    /// It is customer-key-equivalent (it MACs every write and decrypts seed
    /// ciphertext), so it is scrubbed when the session ends, however it ends.
    sm4_key: Option<zeroize::Zeroizing<[u8; 16]>>,
    /// When true, every APDU and response is printed to stderr with its label.
    debug: bool,
}

impl Session {
    /// End the session without resetting the card, so another connection
    /// to the same token (this program's or another's) keeps its state.
    /// Dropping a session instead resets the card (the `pcsc` crate's
    /// default). The SM4 key is scrubbed either way.
    pub fn close_leaving_card(self) {
        let Self { card, sm4_key, .. } = self;
        drop(sm4_key);
        crate::recover::release(card);
    }

    /// Enable per-APDU stderr tracing. Useful for hardware bring-up.
    pub fn set_debug(&mut self, on: bool) {
        self.debug = on;
    }

    /// Find the first Molto2 reader and open a card connection.
    pub fn open() -> Result<Self, TransportError> {
        let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
        let mut readers_buf = [0u8; 2048];
        let mut readers = ctx
            .list_readers(&mut readers_buf)
            .map_err(TransportError::PcscUnavailable)?;
        let name = readers
            .find(|r| keyroost_proto::is_molto2_reader(&r.to_string_lossy()))
            .ok_or(TransportError::NoMolto2Reader)?;
        let card = crate::connect_shared(&ctx, name)?;
        Ok(Self {
            card,
            sm4_key: None,
            debug: false,
        })
    }

    /// Open a session against a specific reader name (useful when the user has
    /// multiple Token2 devices plugged in).
    pub fn open_named(reader_name: &str) -> Result<Self, TransportError> {
        let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
        let cstring = std::ffi::CString::new(reader_name)
            .map_err(|_| TransportError::MalformedResponse("reader name contained NUL"))?;
        let card = crate::connect_shared(&ctx, &cstring)?;
        Ok(Self {
            card,
            sm4_key: None,
            debug: false,
        })
    }

    /// The card's ATR, from this session's open connection. Sends nothing;
    /// `None` when the status can't be read.
    pub fn atr(&self) -> Option<Vec<u8>> {
        self.card.status2_owned().ok().map(|s| s.atr().to_vec())
    }

    /// List the names of all connected PC/SC readers, Molto2 or not. Useful for diagnostics.
    pub fn list_readers() -> Result<Vec<String>, TransportError> {
        let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
        let mut buf = [0u8; 4096];
        Ok(ctx
            .list_readers(&mut buf)
            .map_err(TransportError::PcscUnavailable)?
            .map(|r| r.to_string_lossy().into_owned())
            .collect())
    }

    /// Send a pre-built Command and return the response payload (without the SW1/SW2 trailer).
    /// Returns an error if the device responds with anything other than `9000`.
    fn transmit(&mut self, cmd: &Command) -> Result<Vec<u8>, TransportError> {
        trace::line(self.debug, || {
            format_line(
                Dir::Sent,
                cmd.label,
                &dump_cmd(&cmd.apdu, molto2_cmd_sensitive(&cmd.apdu)),
            )
        });
        let mut buf = [0u8; 2048];
        let response = self
            .card
            .transmit(&cmd.apdu, &mut buf)
            .inspect_err(|e| trace_pcsc_error(self.debug, cmd.label, e))?;
        trace::line(self.debug, || {
            format_line(Dir::Received, cmd.label, &hex_dump(response))
        });
        if response.len() < 2 {
            return Err(TransportError::ShortResponse {
                label: cmd.label,
                got: response.len(),
                expected_min: 2,
            });
        }
        let (data, sw) = response.split_at(response.len() - 2);
        let (sw1, sw2) = (sw[0], sw[1]);
        if sw_auth_failed(sw1) {
            return Err(TransportError::AuthFailed {
                tries_remaining: auth_tries_remaining(sw2),
            });
        }
        if !sw_ok(sw1, sw2) {
            return Err(TransportError::Apdu {
                label: cmd.label,
                sw1,
                sw2,
            });
        }
        Ok(data.to_vec())
    }

    /// Send a Command but allow non-9000 status words. Returns `(data, sw1, sw2)`.
    /// Used for the probing subcommand.
    pub fn transmit_raw(&mut self, cmd: &Command) -> Result<(Vec<u8>, u8, u8), TransportError> {
        trace::line(self.debug, || {
            format_line(
                Dir::Sent,
                cmd.label,
                &dump_cmd(&cmd.apdu, molto2_cmd_sensitive(&cmd.apdu)),
            )
        });
        let mut buf = [0u8; 2048];
        let response = self
            .card
            .transmit(&cmd.apdu, &mut buf)
            .inspect_err(|e| trace_pcsc_error(self.debug, cmd.label, e))?;
        trace::line(self.debug, || {
            format_line(Dir::Received, cmd.label, &hex_dump(response))
        });
        if response.len() < 2 {
            return Err(TransportError::ShortResponse {
                label: cmd.label,
                got: response.len(),
                expected_min: 2,
            });
        }
        let (data, sw) = response.split_at(response.len() - 2);
        Ok((data.to_vec(), sw[0], sw[1]))
    }

    /// Read serial + system time. No auth required.
    pub fn read_info(&mut self) -> Result<DeviceInfo, TransportError> {
        let cmd = commands::get_info();
        let data = self.transmit(&cmd)?;
        // The response byte layout (3-byte header, serial-length, serial,
        // 2-byte separator, 4-byte BE time) is parsed by the pure, fuzzed
        // `parse_info` in keyroost-proto so it's testable without hardware.
        let (serial, utc_time) = commands::parse_info(&data).map_err(|e| match e {
            commands::InfoError::TooShort { got, need } => TransportError::ShortResponse {
                label: "get info",
                got,
                expected_min: need,
            },
            _ => TransportError::MalformedResponse("get info: unrecognized error"),
        })?;
        Ok(DeviceInfo {
            serial: clean_molto2_serial(&serial),
            utc_time,
        })
    }

    /// Read a profile's public block (title, occupancy, TOTP config).
    /// No auth required — the device answers any card holder.
    pub fn read_public_data(&mut self, profile: u8) -> Result<ProfilePublicData, TransportError> {
        let cmd = commands::read_public_data(profile);
        let data = self.transmit(&cmd)?;
        commands::parse_public_data(&data).map_err(TransportError::PublicData)
    }

    /// Delete one profile's seed. No authentication required
    /// (hardware-verified); the destructive-action gate is the caller's
    /// confirmation, not a device auth step. The stored title survives.
    pub fn delete_seed(&mut self, profile: u8) -> Result<SeedDeleteOutcome, TransportError> {
        let cmd = commands::delete_seed(profile);
        // transmit() treats any non-9000 SW as an error, but 6A 83 here just
        // means the slot had no seed — benign for a delete. Go through
        // transmit_raw and map the status words ourselves.
        let (_, sw1, sw2) = self.transmit_raw(&cmd)?;
        if sw_completed(sw1, sw2) {
            return Ok(SeedDeleteOutcome::Deleted);
        }
        if sw1 == 0x6A && sw2 == 0x83 {
            return Ok(SeedDeleteOutcome::AlreadyEmpty);
        }
        Err(TransportError::Apdu {
            label: cmd.label,
            sw1,
            sw2,
        })
    }

    /// Run the challenge-response handshake with the given customer key.
    /// On success, the session caches the derived SM4 key and subsequent
    /// methods can issue secured commands.
    pub fn authenticate(&mut self, customer_key: &[u8]) -> Result<(), TransportError> {
        let challenge_cmd = commands::get_challenge();
        let challenge = self.transmit(&challenge_cmd)?;
        if challenge.len() < 8 {
            return Err(TransportError::ShortResponse {
                label: "get challenge",
                got: challenge.len(),
                expected_min: 8,
            });
        }
        let mut chal = [0u8; 8];
        chal.copy_from_slice(&challenge[..8]);
        let sm4_key = derive_sm4_key(customer_key);
        let answer = commands::answer_challenge(&sm4_key, &chal);
        self.transmit(&answer)?;
        self.sm4_key = Some(zeroize::Zeroizing::new(sm4_key));
        Ok(())
    }

    /// `true` once `authenticate` has succeeded.
    pub fn is_authenticated(&self) -> bool {
        self.sm4_key.is_some()
    }

    fn key(&self) -> Result<&[u8; 16], TransportError> {
        self.sm4_key.as_deref().ok_or(TransportError::Apdu {
            label: "secure command",
            sw1: 0x69,
            sw2: 0x82,
        })
    }

    pub fn set_seed(&mut self, profile: u8, seed: &[u8]) -> Result<(), TransportError> {
        let key = *self.key()?;
        let cmd = commands::set_seed(&key, profile, seed);
        self.transmit(&cmd)?;
        Ok(())
    }

    pub fn set_title(&mut self, profile: u8, title: &str) -> Result<(), TransportError> {
        let key = *self.key()?;
        let cmd = commands::set_title(&key, profile, title);
        self.transmit(&cmd)?;
        Ok(())
    }

    pub fn set_config(&mut self, profile: u8, cfg: &ProfileConfig) -> Result<(), TransportError> {
        let key = *self.key()?;
        let cmd = commands::set_config(&key, profile, cfg);
        self.transmit(&cmd)?;
        Ok(())
    }

    pub fn sync_time(&mut self, profile: u8, utc_time: u32) -> Result<(), TransportError> {
        let key = *self.key()?;
        let cmd = commands::sync_time(&key, profile, utc_time);
        self.transmit(&cmd)?;
        Ok(())
    }

    pub fn set_customer_key(&mut self, new_key: &[u8]) -> Result<(), TransportError> {
        let key = *self.key()?;
        let cmd = commands::set_customer_key(&key, new_key);
        self.transmit(&cmd)?;
        Ok(())
    }

    pub fn factory_reset(&mut self) -> Result<(), TransportError> {
        let cmd = commands::factory_reset();
        self.transmit(&cmd)?;
        Ok(())
    }
}

// === YubiKey serial over CCID =============================================
//
// YubiKeys expose no USB `iSerialNumber`, but they carry a unique management
// serial reachable over their CCID interface (a visible PC/SC reader). Reading
// it lets the friendly-name resolver target a specific YubiKey by name even
// when same-model keys share VID:PID and AAGUID. The read is read-only — no PIN,
// no touch — and uses the OTP applet's "device serial" API request, which is
// stable across firmware generations.

/// Case-insensitive reader-name fragment identifying a YubiKey CCID interface.
const YUBIKEY_READER_HINT: &str = "yubikey";
/// YubiKey OTP applet AID (`A0 00 00 05 27 20 01 01`).
pub(crate) const YUBIKEY_OTP_AID: [u8; 8] = [0xA0, 0x00, 0x00, 0x05, 0x27, 0x20, 0x01, 0x01];
/// OTP applet "API request" instruction byte.
const YK_INS_API_REQ: u8 = 0x01;
/// OTP applet slot/command selecting the 4-byte device serial.
const YK_SLOT_DEVICE_SERIAL: u8 = 0x10;
/// APDU sent to [`YUBIKEY_OTP_AID`] to read the 4-byte big-endian device serial.
pub(crate) const YUBIKEY_OTP_GET_SERIAL: [u8; 5] =
    [0x00, YK_INS_API_REQ, YK_SLOT_DEVICE_SERIAL, 0x00, 0x00];

/// A connected YubiKey CCID interface: its reader, which physical USB device it
/// belongs to, and its management serial if it could be read.
///
/// `usb_device` lets a caller match this reader to the same physical key's FIDO
/// HID node, which is how two connected YubiKeys are told apart: on Linux it is
/// the bus/address decoded from the reader's PC/SC `CHANNEL_ID` (the HID node's
/// sysfs `busnum`/`devnum` carry the same numbers), on Windows the reader's USB
/// device devnode from the device tree (see [`keyroost_hid::devtree`]).
#[derive(Debug, Clone)]
pub struct YubiKeyCcid {
    pub reader_name: String,
    pub usb_device: Option<UsbDeviceKey>,
    pub serial: Option<String>,
}

/// Enumerate connected YubiKey CCID readers and read each one's management
/// serial. Readers that can't be opened or read are still returned (with
/// `serial: None`) so callers can see them. An empty PC/SC reader list yields an
/// empty vec; only PC/SC-service failures error.
pub fn yubikey_ccid_serials() -> Result<Vec<YubiKeyCcid>, TransportError> {
    let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
    let mut buf = [0u8; 4096];
    let names: Vec<std::ffi::CString> = ctx
        .list_readers(&mut buf)
        .map_err(TransportError::PcscUnavailable)?
        .filter(|r| {
            r.to_string_lossy()
                .to_ascii_lowercase()
                .contains(YUBIKEY_READER_HINT)
        })
        .map(|r| r.to_owned())
        .collect();

    let tree = reader_devtree_keys(&names);
    let mut out = Vec::with_capacity(names.len());
    for (name, (tree_key, _)) in names.into_iter().zip(tree) {
        let reader_name = name.to_string_lossy().into_owned();
        let (mut usb_device, mut serial) = (tree_key, None);
        if let Ok(card) = crate::connect_shared(&ctx, name.as_c_str()) {
            // Windows reports no bus/address here; its evidence is the device
            // tree read above, without a connection.
            if !cfg!(windows) {
                usb_device = read_channel_id(&card);
            }
            serial = read_yubikey_serial(&card).ok();
            // Release without resetting — pcsc's `Drop` hard-codes ResetCard,
            // which would yank the rug from under any session another process
            // (or this one) holds on the same card.
            let _ = card.disconnect(pcsc::Disposition::LeaveCard);
        }
        out.push(YubiKeyCcid {
            reader_name,
            usb_device,
            serial,
        });
    }
    Ok(out)
}

/// Which physical USB device each listed PC/SC reader belongs to, one entry per
/// reader, `None` where it can't be told. Sends no APDU: on Linux and macOS
/// each reader is connected shared, its `CHANNEL_ID` read, and the connection
/// released with `LeaveCard`; on Windows the device tree answers without a
/// connection. A Molto2 reader isn't connected here, so its entry is `None`,
/// as is a reader that can't be connected.
///
/// For a caller that doesn't probe the readers anyway (`doctor`); a scan that
/// runs [`probe_readers`] already has these in [`ReaderProbe::usb_device`].
/// Only PC/SC-service failures error.
pub fn reader_usb_devices() -> Result<Vec<Option<UsbDeviceKey>>, TransportError> {
    let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
    let mut buf = [0u8; 4096];
    let names: Vec<std::ffi::CString> = ctx
        .list_readers(&mut buf)
        .map_err(TransportError::PcscUnavailable)?
        .map(|r| r.to_owned())
        .collect();
    let tree = reader_devtree_keys(&names);
    Ok(names
        .into_iter()
        .zip(tree)
        .map(|(name, (tree_key, _))| {
            if cfg!(windows) || keyroost_proto::is_molto2_reader(&name.to_string_lossy()) {
                return tree_key;
            }
            reader_channel_key(&ctx, &name)
        })
        .collect())
}

/// [`reader_usb_devices`] for the one reader named `reader`. Sends no APDU.
/// `None` for a Molto2 reader (never connected for this), and for a reader
/// that can't be told or connected.
pub fn reader_usb_device(reader: &str) -> Option<UsbDeviceKey> {
    if keyroost_proto::is_molto2_reader(reader) {
        return None;
    }
    let ctx = crate::establish_context().ok()?;
    let name = std::ffi::CString::new(reader).ok()?;
    if cfg!(windows) {
        return reader_devtree_keys(std::slice::from_ref(&name))
            .pop()
            .and_then(|(key, _)| key);
    }
    reader_channel_key(&ctx, &name)
}

/// Connect `name` shared, read its `CHANNEL_ID` and release it with
/// `LeaveCard` (pcsc's `Drop` would reset the card). Sends no APDU.
fn reader_channel_key(ctx: &Context, name: &std::ffi::CStr) -> Option<UsbDeviceKey> {
    let card = crate::connect_shared(ctx, name).ok()?;
    let key = read_channel_id(&card);
    let _ = card.disconnect(pcsc::Disposition::LeaveCard);
    key
}

/// The ATR of the card in `reader`. Sends no APDU: the reader is connected
/// shared, its status read, and the connection released with `LeaveCard`.
/// A Molto2 reader is refused ([`TransportError::Molto2ReaderRefused`]): a
/// Molto2 is read only through its own [`Session`] ([`Session::atr`]), so it
/// is never connected twice.
pub fn reader_atr(reader: &str) -> Result<Vec<u8>, TransportError> {
    if keyroost_proto::is_molto2_reader(reader) {
        return Err(TransportError::Molto2ReaderRefused);
    }
    let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
    let name = std::ffi::CString::new(reader)
        .map_err(|_| TransportError::MalformedResponse("reader name contained NUL"))?;
    let card = crate::connect_shared(&ctx, &name)?;
    let atr = card.status2_owned().map(|s| s.atr().to_vec());
    // Release without resetting (pcsc's `Drop` would reset the card).
    let _ = card.disconnect(pcsc::Disposition::LeaveCard);
    Ok(atr?)
}

/// One PC/SC reader, probed in a single connection: which applets it answers,
/// plus YubiKey serial/topology when it is a YubiKey. Molto2 readers are
/// flagged and asked only for their printed serial, once per plug-in.
#[derive(Debug, Clone)]
pub struct ReaderProbe {
    pub reader_name: String,
    /// True when the reader name matches the Token2 Molto2 hint. Such readers
    /// are sent nothing but the keyless `get info`, once per plug-in (see
    /// [`probe_readers`]).
    pub is_molto2: bool,
    /// A Molto2's printed serial, read once per plug-in with its keyless
    /// `get info` (see [`probe_readers`]); `None` when it couldn't be read,
    /// and for other readers, which carry a serial in
    /// [`ReaderProbe::yubikey_serial`] or [`ReaderProbe::prog_serial`].
    pub serial: Option<String>,
    /// The serial an earlier keyroost knew this card by, when `serial` now
    /// differs: a Token2 PIN+ R3.4's OpenPGP-AID serial, once its full serial
    /// is read from the OTP applet. Names saved under it still apply.
    pub former_serial: Option<String>,
    /// OpenPGP card manufacturer ID (bytes 8..10 of the AID), when an OpenPGP
    /// applet was read. Maps to a vendor name via
    /// `keyroost_openpgp::manufacturer_name` — the card-content vendor signal
    /// that replaces the reader-name guess (#83).
    pub openpgp_manufacturer: Option<u16>,
    pub has_oath: bool,
    pub has_openpgp: bool,
    pub has_piv: bool,
    /// True when the card answers a SELECT of the FIDO applet
    /// (`A0000006472F0001`) — i.e. a FIDO2/U2F security key reached over this
    /// reader (NFC or contact). Lets the GUI offer the FIDO2 tab for reader-
    /// attached keys, served by [`CtapPcscDevice`].
    pub has_fido: bool,
    /// The FIDO applet's SELECT answer named CTAP2 (`FIDO_2_0`). `U2F_V2`
    /// doesn't settle it: keys that speak both protocols answer it too
    /// (CTAP 2.1, 11.3.3).
    pub fido_ctap2_confirmed: bool,
    /// True when the card answers a SELECT of the Token2 on-device OTP applet
    /// (`F00000014F747001`). Detected by actually selecting the applet rather
    /// than guessing from the reader name, so the OTP tab is offered only for
    /// keys that really have it.
    pub has_otp: bool,
    /// True when the card answers a SELECT of the Feitian OTP applet
    /// (`D15600013283260101`), detected the same way.
    pub has_feitian_otp: bool,
    /// True when the card answers the single-profile programmable token's
    /// `get_info` with a serial whose prefix matches a known model. Set during
    /// the same probe connection. The matched serial is carried in
    /// [`ReaderProbe::prog_serial`].
    pub is_prog: bool,
    /// The programmable token's serial, when `is_prog` is true.
    pub prog_serial: Option<String>,
    /// YubiKey management serial, read on the same connection when the reader is
    /// a YubiKey.
    pub yubikey_serial: Option<String>,
    /// Which physical USB device this reader belongs to, if known: the
    /// bus/address from the reader's PC/SC `CHANNEL_ID` on Linux (read on the
    /// probe connection, so never for a Molto2), or the reader's USB device
    /// devnode from the Windows device tree (read without connecting, so for a
    /// Molto2 too). Compare with [`keyroost_hid::same_usb_device`].
    pub usb_device: Option<UsbDeviceKey>,
    /// The USB product string of the reader's device, when it is known
    /// without connecting: from the Windows device tree, for naming a key
    /// whose Windows reader name has no model in it (a Solo 2's is
    /// `SoloKeys CCID/ICCD Interface 0`). `None` elsewhere, where the reader
    /// name already carries the product.
    pub usb_product: Option<String>,
}

/// Each reader's USB device evidence that needs no card connection, parallel
/// to `names`: on Windows the reader's USB device devnode and that device's
/// USB product string, read from the device tree on one short-lived PC/SC
/// context (traced under `--debug`); `None` everywhere else, where the
/// evidence comes from `CHANNEL_ID` instead.
fn reader_devtree_keys(names: &[std::ffi::CString]) -> Vec<(Option<UsbDeviceKey>, Option<String>)> {
    #[cfg(windows)]
    {
        let refs: Vec<&std::ffi::CStr> = names.iter().map(|n| n.as_c_str()).collect();
        let trace = keyroost_hid::devtree::devtree_trace_enabled();
        names
            .iter()
            .zip(keyroost_windevtree::reader_chains(&refs))
            .map(|(name, chain)| {
                let key = keyroost_hid::devtree::win_node_from_chain(
                    &format!("reader '{}'", name.to_string_lossy()),
                    chain.as_deref(),
                    trace,
                );
                let product = chain
                    .as_deref()
                    .and_then(keyroost_hid::devtree::usb_device_node)
                    .and_then(|node| keyroost_windevtree::usb_product_name(&node));
                (key, product)
            })
            .collect()
    }
    #[cfg(not(windows))]
    {
        vec![(None, None); names.len()]
    }
}

static PROBE_TRACE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turn the `--debug` trace of [`probe_readers`] on or off for this process:
/// each reader seen and the status word of every applet SELECT, on stderr.
/// Setting `KEYROOST_PROBE_DEBUG` in the environment also turns it on.
pub fn set_probe_trace(on: bool) {
    PROBE_TRACE.store(on, std::sync::atomic::Ordering::Relaxed);
}

/// Whether a FIDO applet SELECT answer names CTAP2: success status and data
/// starting `FIDO_2_0` (cards may add trailing bytes, as with the `U2F_V2`
/// prefix rule in `get_info_unless_u2f_only`).
fn select_names_fido2(data: &[u8], s1: u8, s2: u8) -> bool {
    sw_ok(s1, s2) && data.starts_with(b"FIDO_2_0")
}

/// Whether the FIDO applet just selected on `card` lists a CTAP2 version
/// (`FIDO_2_*`) in its authenticatorGetInfo, sent as `NFCCTAP_MSG` (CTAP
/// 11.2.3) the way [`CtapPcscDevice`] sends it. Any failure is "not
/// confirmed": the row then keeps its `FIDO2?`.
fn get_info_names_fido2(card: &Card) -> bool {
    const GET_INFO: [u8; 7] = [0x80, 0x10, 0x00, 0x00, 0x01, 0x04, 0x00];
    let Ok((mut data, mut s1, mut s2)) = transmit_apdu(card, &GET_INFO) else {
        return false;
    };
    // A reply longer than one frame comes in `61 xx` pieces; a getInfo is a
    // few hundred bytes, so a handful of pieces at most.
    for _ in 0..16 {
        if s1 != 0x61 {
            break;
        }
        let Ok((more, n1, n2)) = transmit_apdu(card, &[0x00, 0xC0, 0x00, 0x00, s2]) else {
            return false;
        };
        data.extend_from_slice(&more);
        (s1, s2) = (n1, n2);
    }
    sw_ok(s1, s2) && get_info_reply_names_fido2(&data)
}

/// [`get_info_names_fido2`]'s decision on the reply: CTAP status `00`, then a
/// getInfo map whose versions include a `FIDO_2_*` entry.
fn get_info_reply_names_fido2(reply: &[u8]) -> bool {
    let Some((&0x00, body)) = reply.split_first() else {
        return false;
    };
    keyroost_ctap::cbor::decode(body)
        .ok()
        .and_then(|(value, _)| keyroost_ctap::cmd::parse_authenticator_info(&value).ok())
        .is_some_and(|info| info.versions.iter().any(|v| v.starts_with("FIDO_2_")))
}

fn probe_trace_on() -> bool {
    PROBE_TRACE.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var_os("KEYROOST_PROBE_DEBUG").is_some()
}

/// One reader-probe trace line in the shared trace grammar: on stderr under
/// the probe trace switch, and into the activity log's capture when one is
/// open.
fn probe_note(body: &str) {
    keyroost_proto::trace::emit(probe_trace_on(), || format_line(Dir::Note, "probe", body));
}

/// [`probe_note`] when `trace` is on, else nothing.
fn probe_note_if(trace: bool) -> impl Fn(&str) {
    move |body| {
        if trace {
            probe_note(body);
        }
    }
}

/// Whether the card on `card` is a CanoKey on its own USB reader, by its
/// ATR ([`is_canokey_ccid_atr`]). Nothing is sent to the card for it.
pub(crate) fn card_is_canokey_ccid(card: &Card) -> bool {
    let mut names = [0u8; 256];
    let mut atr = [0u8; pcsc::MAX_ATR_SIZE];
    card.status2(&mut names, &mut atr)
        .is_ok_and(|status| is_canokey_ccid_atr(status.atr()))
}

/// Whether the card on `card` is an Identiv/Hirsch uTrust key by its ATR
/// ([`keyroost_piv::fingerprint::atr_names_utrust`]). Nothing is sent to
/// the card for it, and the reader's name plays no part: the keys are sold
/// under both company names.
pub(crate) fn card_is_utrust(card: &Card) -> bool {
    let mut names = [0u8; 256];
    let mut atr = [0u8; pcsc::MAX_ATR_SIZE];
    card.status2(&mut names, &mut atr)
        .is_ok_and(|status| keyroost_piv::fingerprint::atr_names_utrust(status.atr()))
}

/// The serial number of the uTrust FIDO2 key on `card`, read from the key
/// itself: the card manager's CPLC data
/// ([`keyroost_piv::fingerprint::parse_utrust_serial`]). The card manager
/// is selected and asked, both GlobalPlatform's own commands, as
/// Identiv/Hirsch's uTrust FIDO2 Technical Manual describes; it stays
/// selected.
///
/// The reader's own serial number (PC/SC's `VENDOR_IFD_SERIAL_NO`) is never
/// taken for it: on a separate reader (a contactless one, say) that is the
/// reader's serial, and every uTrust key placed on it would get the same.
///
/// `None` when the read gives no serial.
fn read_utrust_serial(card: &Card, trace: bool) -> Option<String> {
    use keyroost_piv::fingerprint;
    let note = probe_note_if(trace);
    let select = keyroost_piv::select_by_aid(&fingerprint::GLOBAL_PLATFORM_ISD_AID);
    match transmit_apdu(card, &select) {
        Ok((_, s1, s2)) if sw_ok(s1, s2) => {}
        Ok((_, s1, s2)) => {
            note(&format!(
                "utrust card manager select -> {s1:02X}{s2:02X}: serial not asked"
            ));
            return None;
        }
        Err(e) => {
            note(&format!("utrust card manager select -> error: {e}"));
            return None;
        }
    }
    let answer = exchange_apdu(card, &fingerprint::GLOBAL_PLATFORM_GET_CPLC, 0x61, || {
        vec![0x00, 0xC0, 0x00, 0x00, 0x00]
    });
    let (data, sw) = match answer {
        Ok(answer) => answer,
        Err(e) => {
            note(&format!("utrust serial (cplc) -> error: {e}"));
            return None;
        }
    };
    let serial = (sw == 0x9000)
        .then(|| fingerprint::parse_utrust_serial(&data))
        .flatten();
    note(&match &serial {
        Some(sn) => format!("utrust serial (cplc) -> {:?}", abbreviate(sn)),
        None => format!(
            "utrust serial (cplc) -> {sw:04X}, {} byte(s): not used",
            data.len()
        ),
    });
    serial
}

/// A transmit that failed below the card (PC/SC itself: Windows' "access is
/// denied" on a FIDO applet, a removed card) gets an answer line in the
/// trace, so a request is never left without one.
fn trace_pcsc_error(debug: bool, label: &str, e: &pcsc::Error) {
    trace::line(debug, || {
        format_line(Dir::Received, label, &format!("PC/SC error: {e}"))
    });
}

/// A PIN+ R3.4's printed serial from its last successful read through the OTP
/// applet, by reader and the 8-digit OpenPGP-AID serial the key also reports:
/// a scan whose read fails (the key busy, say) keeps the printed serial, so
/// its row, its id and its name don't flip to the AID number for that scan.
/// An entry goes with its reader (the key unplugged), as the HID identity
/// cache's entries go with their plug-in.
static R34_SERIALS: std::sync::Mutex<Vec<R34Serial>> = std::sync::Mutex::new(Vec::new());

struct R34Serial {
    reader: String,
    aid_serial: String,
    printed: String,
}

/// The printed serial last read for this reader and AID serial, if any.
fn remembered_r34_serial(reader: &str, aid_serial: &str) -> Option<String> {
    let cache = R34_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache
        .iter()
        .find(|e| e.reader == reader && e.aid_serial == aid_serial)
        .map(|e| e.printed.clone())
}

/// Remember `printed` for this reader and AID serial, replacing an older one.
fn remember_r34_serial(reader: &str, aid_serial: &str, printed: &str) {
    let mut cache = R34_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.retain(|e| e.reader != reader);
    cache.push(R34Serial {
        reader: reader.to_owned(),
        aid_serial: aid_serial.to_owned(),
        printed: printed.to_owned(),
    });
}

/// Forget the readers that are gone.
fn forget_r34_serials_except(readers: &[String]) {
    let mut cache = R34_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.retain(|e| readers.contains(&e.reader));
}

/// A Molto2's printed serial (the one `molto info` shows and the token
/// carries on its back), read during a scan with the token's own keyless
/// `get info`, by reader and USB device. Each plug-in is asked until it
/// answers, at most [`MOLTO2_SERIAL_TRIES`] times, and an answer is kept
/// until the reader is gone (the token unplugged), so the rescans that
/// follow a plug-in and the app's later refreshes don't connect again. The
/// cache lives as long as the process: each `keyroostctl` run that scans
/// with [`Molto2Serials::Read`] asks once. A
/// June 2026 version connected on every scan; repeated across a plug-in's
/// rescan burst, that churn was suspected of wedging the token's reader.
static MOLTO2_SERIALS: std::sync::Mutex<Vec<Molto2Serial>> = std::sync::Mutex::new(Vec::new());

/// Reads one plug-in gets before it waits for the next plug-in.
const MOLTO2_SERIAL_TRIES: u8 = 3;

struct Molto2Serial {
    reader: String,
    /// The Windows device-tree node, where known: two tokens swapped
    /// between scans under one reader name ("TOKEN2 Molto2 0") don't share
    /// an entry. A Linux reader name carries the token's USB serial.
    usb_device: Option<UsbDeviceKey>,
    read: Molto2Read,
}

enum Molto2Read {
    Serial(String),
    /// Reads that failed so far for this plug-in.
    Failed(u8),
}

/// Forget the Molto2 readers that are gone.
fn forget_molto2_serials_except(readers: &[String]) {
    let mut cache = MOLTO2_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    cache.retain(|e| readers.contains(&e.reader));
}

/// The printed serial of the Molto2 on `name`: remembered from this
/// plug-in, or read now with the keyless `get info` on a shared connection
/// released with `LeaveCard` (the `pcsc` crate's `Drop` would reset the
/// card, ending any session another process holds on it). A reader whose
/// token isn't ready yet is skipped without spending a try. `None` when it
/// couldn't be read; the row then has no serial, as before.
fn molto2_serial(
    ctx: &pcsc::Context,
    name: &std::ffi::CStr,
    reader: &str,
    usb_device: Option<&UsbDeviceKey>,
    molto2: Molto2Serials,
    trace: bool,
) -> Option<String> {
    let mut cache = MOLTO2_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let failed = match molto2_lookup(&cache, reader, usb_device) {
        Molto2Lookup::Known(s) => return Some(s),
        Molto2Lookup::GaveUp => return None,
        Molto2Lookup::Ask { .. } if molto2 == Molto2Serials::KnownOnly => return None,
        Molto2Lookup::Ask { failed } => failed,
    };
    let mut states = [ReaderState::new(name.to_owned(), State::UNAWARE)];
    let ready = match ctx.get_status_change(std::time::Duration::ZERO, &mut states) {
        Ok(()) | Err(pcsc::Error::Timeout) => crate::recover::card_ready(states[0].event_state()),
        Err(_) => false,
    };
    if !ready {
        if trace {
            probe_note("molto2 serial: token not ready, not asked");
        }
        return None;
    }
    let read = read_molto2_serial(ctx, name);
    if trace {
        match &read {
            Ok(s) => probe_note(&format!(
                "molto2 serial -> {}",
                keyroost_proto::trace::abbreviate(s)
            )),
            Err(e) => probe_note(&format!(
                "molto2 serial -> error: {e} (try {} of {MOLTO2_SERIAL_TRIES})",
                failed + 1
            )),
        }
    }
    let serial = read.ok();
    molto2_record(&mut cache, reader, usb_device, serial.clone());
    serial
}

/// Remember `serial` as the printed serial of the Molto2 on `reader`, read
/// in a session of its own (the app opening the token): it replaces what a
/// scan read for that reader, so a token swapped in under the same reader
/// name before any scan noticed is known by its own serial from then on,
/// and a plug-in whose scan reads all failed gets one.
pub fn remember_molto2_serial(reader: &str, serial: &str) {
    let serial = clean_molto2_serial(serial);
    if serial.is_empty() {
        return;
    }
    let mut cache = MOLTO2_SERIALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    molto2_remember(&mut cache, reader, &serial);
}

/// Replace every entry for `reader` with one that carries no device node:
/// Linux and macOS scans match it; a Windows scan, which keys by node,
/// misses it and reads once more, which can't hand the serial to a token
/// swapped back in under the same reader name.
fn molto2_remember(cache: &mut Vec<Molto2Serial>, reader: &str, serial: &str) {
    cache.retain(|e| e.reader != reader);
    cache.push(Molto2Serial {
        reader: reader.to_owned(),
        usb_device: None,
        read: Molto2Read::Serial(serial.to_owned()),
    });
}

/// A Molto2 serial as `get info` gives it, without the NUL or space padding
/// a fixed-width field may carry: the one form every reader of it uses.
fn clean_molto2_serial(serial: &str) -> String {
    serial
        .trim_matches(|c: char| c == '\0' || c.is_whitespace())
        .to_owned()
}

/// What the cache says about one plug-in's Molto2.
#[derive(Debug, PartialEq, Eq)]
enum Molto2Lookup {
    /// Read earlier in this plug-in: send nothing.
    Known(String),
    /// [`MOLTO2_SERIAL_TRIES`] reads failed: wait for the next plug-in.
    GaveUp,
    /// Read it; `failed` reads failed so far.
    Ask { failed: u8 },
}

fn molto2_lookup(
    cache: &[Molto2Serial],
    reader: &str,
    usb_device: Option<&UsbDeviceKey>,
) -> Molto2Lookup {
    match cache
        .iter()
        .find(|e| e.reader == reader && e.usb_device.as_ref() == usb_device)
        .map(|e| &e.read)
    {
        Some(Molto2Read::Serial(s)) => Molto2Lookup::Known(s.clone()),
        Some(Molto2Read::Failed(n)) if *n >= MOLTO2_SERIAL_TRIES => Molto2Lookup::GaveUp,
        Some(Molto2Read::Failed(n)) => Molto2Lookup::Ask { failed: *n },
        None => Molto2Lookup::Ask { failed: 0 },
    }
}

/// Keep one read's outcome: the serial, or one more failed try.
fn molto2_record(
    cache: &mut Vec<Molto2Serial>,
    reader: &str,
    usb_device: Option<&UsbDeviceKey>,
    serial: Option<String>,
) {
    let at = cache
        .iter()
        .position(|e| e.reader == reader && e.usb_device.as_ref() == usb_device);
    let failed = match at.map(|i| &cache[i].read) {
        Some(Molto2Read::Failed(n)) => *n,
        _ => 0,
    };
    let read = match serial {
        Some(s) => Molto2Read::Serial(s),
        None => Molto2Read::Failed(failed.saturating_add(1)),
    };
    match at {
        Some(i) => cache[i].read = read,
        None => cache.push(Molto2Serial {
            reader: reader.to_owned(),
            usb_device: usb_device.cloned(),
            read,
        }),
    }
}

/// One keyless `get info` on its own shared connection, released without a
/// reset. Sends nothing else: a foreign applet SELECT resets a Molto2.
fn read_molto2_serial(
    ctx: &pcsc::Context,
    name: &std::ffi::CStr,
) -> Result<String, TransportError> {
    let card = crate::connect_shared(ctx, name)?;
    let answer = transmit_apdu(&card, &commands::get_info().apdu);
    let _ = card.disconnect(pcsc::Disposition::LeaveCard);
    let (data, sw1, sw2) = answer?;
    if !sw_ok(sw1, sw2) {
        return Err(TransportError::Apdu {
            label: "get info",
            sw1,
            sw2,
        });
    }
    let (serial, _) = commands::parse_info(&data)
        .map_err(|_| TransportError::MalformedResponse("get info: unrecognized response"))?;
    let serial = clean_molto2_serial(&serial);
    if serial.is_empty() {
        return Err(TransportError::MalformedResponse("get info: empty serial"));
    }
    Ok(serial)
}

/// Probe every connected PC/SC reader in a single pass: one context, the reader
/// list once, and **at most one card connection per reader**, on which all
/// applet SELECTs are issued in sequence.
///
/// Molto2 (Token2) readers are detected by name and sent **nothing but the
/// keyless `get info`**, once per plug-in within one process (the app; each
/// `keyroostctl` run asks again), for the printed serial — selecting
/// foreign applets on a Molto2 resets its card and invalidates a held
/// [`Session`], which is what produced spurious "the smart card has been reset"
/// failures when a refresh ran between opening the token and authenticating.
/// The connections we do make are released with `LeaveCard` so they don't reset
/// other cards either.
///
/// PC/SC service failure errors; an individual reader that can't be connected is
/// returned with all-false capabilities rather than failing the whole scan.
pub fn probe_readers() -> Result<Vec<ReaderProbe>, TransportError> {
    probe_readers_with(Molto2Serials::Read)
}

/// Whether a scan may connect to a Molto2 for its printed serial.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Molto2Serials {
    /// Read it when this plug-in hasn't answered yet (see [`probe_readers`]).
    Read,
    /// Use only a serial already read for this plug-in; connect to no
    /// Molto2. For scans repeated in a tight loop, or that can't act on a
    /// Molto2 anyway.
    KnownOnly,
}

/// [`probe_readers`], choosing whether a Molto2 may be asked its serial.
pub fn probe_readers_with(molto2: Molto2Serials) -> Result<Vec<ReaderProbe>, TransportError> {
    let ctx = crate::establish_context().map_err(TransportError::PcscUnavailable)?;
    let mut buf = [0u8; 4096];
    let names: Vec<std::ffi::CString> = ctx
        .list_readers(&mut buf)
        .map_err(TransportError::PcscUnavailable)?
        .map(|r| r.to_owned())
        .collect();

    let tree = reader_devtree_keys(&names);
    let present: Vec<String> = names
        .iter()
        .map(|n| n.to_string_lossy().into_owned())
        .collect();
    forget_r34_serials_except(&present);
    forget_molto2_serials_except(&present);
    let mut out = Vec::with_capacity(names.len());
    for (name, (tree_key, usb_product)) in names.into_iter().zip(tree) {
        let reader_name = name.to_string_lossy().into_owned();
        // Lowercased copy for the YubiKey-hint check below, taken before
        // `reader_name` is moved into a `ReaderProbe`.
        let lower = reader_name.to_ascii_lowercase();

        // Molto2: read only its printed serial, with its own keyless
        // `get info`, once per plug-in (see [`molto2_serial`]): never an
        // applet SELECT, which would reset it and end a held [`Session`].
        //
        // `is_molto2_reader` (not a bare "TOKEN2" substring) so Token2's own
        // FIDO keys — same brand, same VID, also a CCID reader — aren't
        // mis-flagged as a ghost Molto2 (issue #21).
        if keyroost_proto::is_molto2_reader(&reader_name) {
            let trace = probe_trace_on() || keyroost_proto::trace::capturing();
            if trace {
                probe_note(&format!(
                    "reader seen: {}",
                    keyroost_proto::trace::reader_name(&reader_name)
                ));
            }
            let serial = molto2_serial(&ctx, &name, &reader_name, tree_key.as_ref(), molto2, trace);
            out.push(ReaderProbe {
                reader_name,
                is_molto2: true,
                serial,
                former_serial: None,
                openpgp_manufacturer: None,
                has_oath: false,
                has_openpgp: false,
                has_piv: false,
                has_fido: false,
                fido_ctap2_confirmed: false,
                has_otp: false,
                has_feitian_otp: false,
                is_prog: false,
                prog_serial: None,
                yubikey_serial: None,
                usb_device: tree_key,
                usb_product,
            });
            continue;
        }

        let mut probe = ReaderProbe {
            reader_name,
            is_molto2: false,
            serial: None,
            former_serial: None,
            openpgp_manufacturer: None,
            has_oath: false,
            has_openpgp: false,
            has_piv: false,
            has_fido: false,
            fido_ctap2_confirmed: false,
            has_otp: false,
            has_feitian_otp: false,
            is_prog: false,
            prog_serial: None,
            yubikey_serial: None,
            usb_device: tree_key,
            usb_product,
        };
        let trace = probe_trace_on() || keyroost_proto::trace::capturing();
        if trace {
            probe_note(&format!(
                "reader seen: {}",
                keyroost_proto::trace::reader_name(&probe.reader_name)
            ));
        }
        if let Ok(card) = crate::connect_shared(&ctx, name.as_c_str()) {
            // Windows reports no bus/address here; its evidence is the device
            // tree read above, without a connection.
            if !cfg!(windows) {
                probe.usb_device = read_channel_id(&card);
            }
            // An applet SELECT counts as "present" on a 9000, and also on the
            // T=0 continuation status words 61xx ("more data available") and
            // 6Cxx ("wrong Le"): both mean the SELECT was accepted and the applet
            // is answering. Some keys (e.g. Token2 PIN+ over CCID) reply 61xx to
            // a bare SELECT rather than 9000; without this they'd be misdetected
            // as lacking the applet and the GUI would hide the tab.
            let select = |label: &str, apdu: Vec<u8>| {
                let r = transmit_apdu(&card, &apdu);
                if trace {
                    match &r {
                        Ok((_, s1, s2)) => {
                            probe_note(&format!("{label} select -> {s1:02X}{s2:02X}"))
                        }
                        Err(e) => probe_note(&format!("{label} select -> error: {e}")),
                    }
                }
                r.ok()
            };
            let accepted = |s1: u8, s2: u8| sw_ok(s1, s2) || s1 == 0x61 || s1 == 0x6C;
            let answers = |label: &str, apdu: Vec<u8>| {
                select(label, apdu).is_some_and(|(_, s1, s2)| accepted(s1, s2))
            };
            probe.has_oath = answers("oath", keyroost_oath::select());
            probe.has_openpgp = answers("openpgp", keyroost_openpgp::select());
            // Full AID first — the spec-mandated identifier every compliant
            // card recognizes, including Nitrokey's `piv-authenticator`,
            // which (unlike YubiKey) rejects the short RID-only prefix.
            // `answers` short-circuits, so the fallback SELECT only goes out
            // when the full-AID one didn't answer. See `piv::AID`'s doc
            // comment in keyroost-piv for the full story.
            probe.has_piv = answers("piv", keyroost_piv::select_full())
                || answers("piv (short aid)", keyroost_piv::select());
            // FIDO2/U2F: a SELECT of the FIDO applet that the card accepts means
            // a security key is reachable over this reader (NFC or contact), to
            // be driven by CtapPcscDevice.
            // A CanoKey on its own USB reader answers the FIDO applet under
            // CanoKey's private selector from firmware 3.1.2 on, and the
            // standard AID before that ([`keyroost_canokey::FIDO_USB_AID`]).
            let canokey_ccid = card_is_canokey_ccid(&card);
            let fido_select = if canokey_ccid {
                select("fido (canokey usb)", keyroost_canokey::select_fido_usb())
                    .filter(|(_, s1, s2)| accepted(*s1, *s2))
                    .or_else(|| {
                        select(
                            "fido",
                            keyroost_token2otp::build_select(&keyroost_token2otp::FIDO_APPLET_AID),
                        )
                    })
            } else {
                select(
                    "fido",
                    keyroost_token2otp::build_select(&keyroost_token2otp::FIDO_APPLET_AID),
                )
            };
            if let Some((data, s1, s2)) = fido_select {
                probe.has_fido = accepted(s1, s2);
                // U2F_V2 doesn't mean U2F only. A continuation or any other
                // answer leaves CTAP2 unconfirmed.
                probe.fido_ctap2_confirmed = select_names_fido2(&data, s1, s2);
                // A CanoKey answers that SELECT with `U2F_V2` though it
                // speaks CTAP2 too; its getInfo, read through this reader as
                // `fido info --reader` does, settles it.
                if canokey_ccid && probe.has_fido && !probe.fido_ctap2_confirmed {
                    probe.fido_ctap2_confirmed = get_info_names_fido2(&card);
                    if trace {
                        probe_note(&format!(
                            "fido getInfo (canokey usb) -> CTAP2 {}",
                            if probe.fido_ctap2_confirmed {
                                "confirmed"
                            } else {
                                "not confirmed"
                            }
                        ));
                    }
                }
            }
            // Token2 on-device OTP applet — select it to confirm presence,
            // rather than inferring from the reader name (which mislabels any
            // key on a "Token2" reader as having OTP).
            probe.has_otp = answers(
                "otp",
                keyroost_token2otp::build_select(&keyroost_token2otp::OTP_APPLET_AID),
            );
            // Feitian OTP applet: selected by its own AID, like the others.
            // A Feitian key answers the Yubico OATH AID above with 6700 or
            // 6D00, so `has_oath` is already false for it.
            probe.has_feitian_otp = answers("feitian", keyroost_feitianotp::select());
            // Single-profile programmable token: it has no distinctive reader
            // name and no applet to SELECT, so identify it by its info response.
            // Only flag it when the returned serial matches a known model prefix
            // — a generic NFC card that happens to answer won't be mislabeled.
            // Skip if an applet already matched (a FIDO/OATH key isn't a prog
            // token), keeping the get_info off cards that clearly aren't one.
            if !probe.has_fido && !probe.has_oath && !probe.has_piv && !probe.has_openpgp {
                let info = keyroost_token2prog::get_info();
                if let Ok((data, s1, s2)) = transmit_apdu(&card, &info.apdu) {
                    let body = if s1 == 0x61 {
                        transmit_apdu(&card, &[0x00, 0xC0, 0x00, 0x00, s2])
                            .map(|(d, _, _)| d)
                            .unwrap_or(data)
                    } else {
                        data
                    };
                    let _ = (s1, s2);
                    if let Ok(parsed) = keyroost_token2prog::parse_info(&body) {
                        if let Some(_model) = keyroost_token2prog::model_for_serial(&parsed.serial)
                        {
                            probe.is_prog = true;
                            probe.prog_serial = Some(parsed.serial);
                            if trace {
                                probe_note(&format!(
                                    "prog token -> {:?}",
                                    probe.prog_serial.as_deref().map(abbreviate)
                                ));
                            }
                        }
                    }
                }
            }
            // When OpenPGP is present, recover the card serial from its AID (the
            // standard OpenPGP AID encodes a 4-byte serial at offset 10). This
            // lets keys with no HID serial (e.g. Token2 PIN+) still show one.
            // Re-SELECT OpenPGP first: the PIV probe above left a different applet
            // current, so GET DATA would otherwise hit the wrong one.
            // Token2 keys expose a full serial via the FIDO applet's GET_INFO
            // (spec §6.10), which is longer than the 4-byte serial embedded in the
            // OpenPGP AID. Prefer it so the device header shows the complete serial.
            // Best-effort: SELECT the FIDO applet (ignore its status word, as some
            // PIN+ firmware answers 6A81 yet still switches applets), then GET_INFO.
            // Token2 full serial via the FIDO applet's GET_INFO (spec §6.10) —
            // longer than the 4-byte OpenPGP-AID serial. Gate on card content
            // (the card actually has a FIDO applet), NOT the reader name, so a
            // Token2 card in a generic reader is read too (#83). Self-
            // validating: a well-formed `D1 len ascii-hex` parse proves it is a
            // Token2 device; anything else falls through harmlessly. SELECT is
            // best-effort (some PIN+ firmware answers 6A81 yet switches applets).
            let mut otp_serial_r34 = false;
            // The OTP-applet serial read was tried (and may have failed).
            let mut otp_serial_tried = false;
            if probe.has_fido && !canokey_ccid {
                let _ = transmit_apdu(
                    &card,
                    &keyroost_token2otp::build_select(&keyroost_token2otp::FIDO_APPLET_AID),
                );
                if let Ok((body, _sw)) = exchange_apdu(
                    &card,
                    &keyroost_token2otp::read_serial_request(),
                    0x61,
                    || vec![0x00, 0xC0, 0x00, 0x00, 0x00],
                ) {
                    if let Ok(sn) = keyroost_token2otp::parse_serial(&body) {
                        let hex: String = sn.iter().map(|b| format!("{b:02x}")).collect();
                        if !hex.is_empty() {
                            probe.serial = Some(hex);
                            if trace {
                                probe_note(&format!(
                                    "token2 full serial -> {:?}",
                                    probe.serial.as_deref().map(abbreviate)
                                ));
                            }
                        }
                    } else if trace {
                        probe_note("token2 serial parse failed (not a Token2 card)");
                    }
                }
            } else if probe.has_otp {
                // A PIN+ R3.4 refuses the FIDO SELECT over its reader on
                // Windows (6A81 elevated, "access denied" from Windows
                // otherwise), but its OTP applet answers the same request with
                // the printed serial, as `piv info` reads it (and Token2's own
                // tool). Other keys carry this applet too (Thetis) and older
                // Token2 releases are unverified, so the answer is kept only
                // when its prefix names an R3.4 model; otherwise the
                // OpenPGP-AID serial below stays the serial, as before.
                otp_serial_tried = true;
                let sn = crate::token2otp::read_otp_applet_serial(|apdu| {
                    exchange_apdu(&card, apdu, 0x61, || vec![0x00, 0xC0, 0x00, 0x00, 0x00])
                });
                // Token2's prefix reference documents 12-digit serials; an
                // R3.4 reports 14.
                let r34 = sn.is_some_and(|sn| {
                    (12..=14).contains(&sn.to_string().len())
                        && keyroost_piv::fingerprint::token2_firmware_from_serial(sn)
                            == Some(&[3, 4][..])
                });
                if r34 {
                    probe.serial = sn.map(|sn| sn.to_string());
                    otp_serial_r34 = true;
                }
                if trace {
                    let shown = sn.map(|sn| abbreviate(&sn.to_string()));
                    probe_note(&if r34 {
                        format!("token2 full serial (otp applet) -> {shown:?}")
                    } else {
                        format!("token2 otp serial -> {shown:?}, not an R3.4 prefix: not used")
                    });
                }
            }
            // A Feitian key's own serial, read with the command Feitian's
            // client reads the serial it shows with; the key answers it
            // whichever application is selected. Without it such a key is
            // known by the serial field of its OpenPGP AID below, which is
            // `00000001` on both keys measured and part of the AID Feitian's
            // client selects that application by, so it does not tell one
            // key from another; and a Feitian key with no OpenPGP
            // application has no serial at all. Names saved under that AID
            // serial are not carried over (`former_serial` stays unset): it
            // would hand one key's name to the next.
            if probe.has_feitian_otp && probe.serial.is_none() {
                if let Ok((data, s1, s2)) =
                    transmit_apdu(&card, &keyroost_feitianotp::device_serial())
                {
                    let serial = if sw_ok(s1, s2) {
                        keyroost_feitianotp::parse_device_serial(&data)
                    } else {
                        None
                    };
                    if trace {
                        probe_note(&match &serial {
                            Some(sn) => format!("feitian serial -> {:?}", abbreviate(sn)),
                            None => format!(
                                "feitian serial -> {s1:02X}{s2:02X}, {} byte(s): not used",
                                data.len()
                            ),
                        });
                    }
                    probe.serial = serial;
                }
            }
            // An Identiv/Hirsch uTrust FIDO2 key's serial, from its card
            // manager's CPLC data. The key measured has no USB serial
            // string, no OATH or OpenPGP applet and a PIV applet that gives
            // no serial, so without this it has none.
            if probe.serial.is_none() && card_is_utrust(&card) {
                probe.serial = read_utrust_serial(&card, trace);
            }
            // OpenPGP present: read the AID once. Capture the manufacturer ID
            // (card-content vendor signal, #83) always; use the embedded
            // 4-byte serial only as a fallback if a vendor full-serial read
            // didn't already populate one.
            if probe.has_openpgp {
                let _ = transmit_apdu(&card, &keyroost_openpgp::select());
                let get_aid = [0x00u8, 0xCA, 0x00, 0x4F, 0x00];
                if let Ok((resp, _sw)) =
                    exchange_apdu(&card, &get_aid, 0x61, || vec![0x00, 0xC0, 0x00, 0x00, 0x00])
                {
                    // Response may be the raw AID or a `4F len …` TLV wrapper.
                    let aid = if resp.len() >= 2 && resp[0] == 0x4F {
                        &resp[2..]
                    } else {
                        &resp[..]
                    };
                    probe.openpgp_manufacturer = keyroost_openpgp::aid_manufacturer_id(aid);
                    if trace {
                        probe_note(&format!(
                            "openpgp manufacturer -> {:?}",
                            probe.openpgp_manufacturer
                        ));
                    }
                    if aid.len() >= 14 && aid[0..6] == [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01] {
                        let sn: String = aid[10..14].iter().map(|b| format!("{b:02x}")).collect();
                        if trace {
                            probe_note(&format!("openpgp serial (aid) -> {:?}", abbreviate(&sn)));
                        }
                        if probe.serial.is_none() {
                            // A PIN+ R3.4 whose printed-serial read failed
                            // this scan keeps the one read earlier.
                            match remembered_r34_serial(&probe.reader_name, &sn) {
                                Some(printed) if otp_serial_tried => {
                                    if trace {
                                        probe_note(&format!(
                                            "token2 full serial: read failed, kept {:?}",
                                            abbreviate(&printed)
                                        ));
                                    }
                                    probe.serial = Some(printed);
                                    probe.former_serial = Some(sn);
                                }
                                _ => probe.serial = Some(sn),
                            }
                        } else if otp_serial_r34 && probe.serial.as_deref() != Some(sn.as_str()) {
                            // keyroost 0.15 and earlier knew this key by the
                            // AID serial on Windows; names saved under it
                            // still apply.
                            if let Some(printed) = probe.serial.as_deref() {
                                remember_r34_serial(&probe.reader_name, &sn, printed);
                            }
                            probe.former_serial = Some(sn);
                        }
                    }
                }
            }
            if lower.contains(YUBIKEY_READER_HINT) {
                probe.yubikey_serial = read_yubikey_serial(&card).ok();
            }
            // Release without resetting, so a card another session holds is left
            // alone.
            let _ = card.disconnect(pcsc::Disposition::LeaveCard);
        } else if trace {
            probe_note("connect failed");
        }
        out.push(probe);
    }
    Ok(out)
}

/// A background thread that fires a callback whenever a PC/SC reader is added
/// or removed, so a GUI can re-enumerate on hotplug instead of only on a manual
/// refresh. Built on the `\\?PnP?\Notification` pseudo-reader, which reports
/// reader insertions/removals (not card events) without ever connecting to a
/// card — so it never disturbs a held [`Session`]. Where the PC/SC service
/// doesn't support that pseudo-reader, it falls back to re-listing reader
/// names every 1.5 s and firing when the set changes (still without
/// connecting to anything).
///
/// Best-effort: if the PC/SC service is unavailable the thread idles and retries,
/// and the app simply falls back to manual rescans. The watcher stops and joins
/// its thread when dropped.
pub struct ReaderWatcher {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ReaderWatcher {
    /// Spawn the watcher. `on_change` is invoked once shortly after start (so an
    /// already-present reader missed by a startup scan is still picked up) and
    /// again on every subsequent reader insertion/removal. It runs on the
    /// watcher thread, so it must be cheap and thread-safe — typically just
    /// setting a flag and requesting a UI repaint.
    pub fn spawn<F>(on_change: F) -> Self
    where
        F: Fn() + Send + 'static,
    {
        use std::sync::atomic::Ordering;
        use std::time::Duration;
        // A finite wait so the stop flag is observed promptly on shutdown; the
        // call still blocks in the kernel until a real change or this timeout,
        // so idle cost is negligible.
        const WAIT: Duration = Duration::from_millis(750);

        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_thread = stop.clone();
        let handle = std::thread::Builder::new()
            .name("keyroost-reader-watch".into())
            .spawn(move || {
                // Outer loop re-establishes the context if the PC/SC service
                // drops (e.g. pcscd restart).
                while !stop_thread.load(Ordering::Relaxed) {
                    let Ok(ctx) = crate::establish_context() else {
                        std::thread::sleep(Duration::from_secs(2));
                        continue;
                    };
                    let mut states = [ReaderState::new(PNP_NOTIFICATION(), State::UNAWARE)];
                    while !stop_thread.load(Ordering::Relaxed) {
                        match ctx.get_status_change(WAIT, &mut states) {
                            Ok(()) => {
                                let st = states[0].event_state();
                                if st.contains(State::CHANGED) {
                                    on_change();
                                }
                                states[0].sync_current_state();
                                // Some platforms don't support PnP notification
                                // and report the pseudo-reader as unknown or
                                // ignored (seen on macOS). Waiting on it again
                                // would never report a reader plugged in later,
                                // so poll the reader list instead. Returns on
                                // stop, or on an error worth re-establishing
                                // the context for.
                                if st.intersects(State::UNKNOWN | State::IGNORE) {
                                    poll_reader_names(&ctx, &stop_thread, &on_change);
                                    break;
                                }
                            }
                            Err(PcscError::Timeout) => {}
                            // Context likely invalidated; break to re-establish.
                            Err(_) => break,
                        }
                    }
                }
            })
            // If the OS can't spawn the watch thread (resource exhaustion),
            // degrade to no live hot-plug detection rather than aborting the
            // process — the UI still works and falls back to manual rescans.
            // Say so on stderr: a session-long loss of hot-plug detection with
            // no diagnostic reads as "the app stopped noticing my key".
            .inspect_err(|e| {
                eprintln!("warning: could not start the reader hot-plug watcher ({e}); plug/unplug events will not be detected this session");
            })
            .ok();
        ReaderWatcher { stop, handle }
    }
}

impl Drop for ReaderWatcher {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

/// [`ReaderWatcher`]'s fallback where PnP notification is unsupported: list the
/// reader names every [`READER_POLL_INTERVAL`] and call `on_change` when the
/// set differs from the last one seen. Listing names never connects to a
/// reader or card, so a Molto2 is never touched (or held) by the poll. Returns
/// when `stop` is set or listing fails with anything but "no readers", so the
/// caller can re-establish the context.
fn poll_reader_names(ctx: &Context, stop: &std::sync::atomic::AtomicBool, on_change: &dyn Fn()) {
    use std::sync::atomic::Ordering;
    use std::time::Duration;
    // Sleep in short slices so a dropped watcher joins promptly.
    const SLICE: Duration = Duration::from_millis(250);

    let Ok(mut last) = reader_names(ctx) else {
        return;
    };
    while !stop.load(Ordering::Relaxed) {
        let mut slept = Duration::ZERO;
        while slept < READER_POLL_INTERVAL && !stop.load(Ordering::Relaxed) {
            std::thread::sleep(SLICE);
            slept += SLICE;
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(now) = reader_names(ctx) else {
            return;
        };
        if reader_set_changed(&last, &now) {
            on_change();
            last = now;
        }
    }
}

/// How often [`poll_reader_names`] re-lists readers.
const READER_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1500);

/// The current reader names; "no readers available" is an empty list, not an
/// error.
fn reader_names(ctx: &Context) -> Result<Vec<String>, PcscError> {
    let mut buf = [0u8; 4096];
    match ctx.list_readers(&mut buf) {
        Ok(names) => Ok(names.map(|r| r.to_string_lossy().into_owned()).collect()),
        Err(PcscError::NoReadersAvailable) => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Whether two reader-name lists name a different set of readers. Order and
/// duplicates don't matter: a reordered listing is not a hotplug event.
fn reader_set_changed(last: &[String], now: &[String]) -> bool {
    use std::collections::BTreeSet;
    let a: BTreeSet<&str> = last.iter().map(String::as_str).collect();
    let b: BTreeSet<&str> = now.iter().map(String::as_str).collect();
    a != b
}

/// Decode a reader's PC/SC `CHANNEL_ID` into its USB bus/address. For USB
/// readers the DWORD's high word is `0x0020` and the low word is
/// `(bus << 8) | address`; anything else (or an unreadable attribute) is `None`.
fn read_channel_id(card: &Card) -> Option<UsbDeviceKey> {
    let mut buf = [0u8; 16];
    match card.get_attribute(Attribute::ChannelId, &mut buf) {
        Ok(b) if b.len() >= 4 => {
            let dw = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
            if (dw >> 16) == 0x0020 {
                Some(UsbDeviceKey::BusAddr(
                    ((dw >> 8) & 0xff) as u8,
                    (dw & 0xff) as u8,
                ))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Decode a serial that the device reports in BCD coding: read the raw value's
/// nibbles most-significant first and accumulate `acc * 10 + nibble`, rather
/// than trusting the raw integer's own value. Some applets (Token2's PIV and
/// OpenPGP; see [`piv`] and [`openpgp`]) do this — each nibble of the reply is
/// one decimal digit of the number printed on the unit. Apply this only to a
/// serial from a device known to use BCD coding — running it over an ordinary
/// integer serial would corrupt a perfectly good number. Fails safe: a nibble
/// outside `0..=9` isn't a decimal digit, so the raw serial is returned
/// unchanged rather than a bad conversion being forced through. (32 decimal
/// digits max out below `u128::MAX`, so the accumulation cannot overflow.)
pub(crate) fn decode_bcd_serial(serial: u128) -> u128 {
    let mut decoded: u128 = 0;
    for shift in (0..u128::BITS).step_by(4).rev() {
        let nibble = (serial >> shift) & 0xF;
        if nibble > 9 {
            return serial;
        }
        decoded = decoded * 10 + nibble;
    }
    decoded
}

/// Read the YubiKey management serial by selecting the OTP applet and issuing
/// its device-serial API request. Returns the serial as its decimal string.
fn read_yubikey_serial(card: &Card) -> Result<String, TransportError> {
    // SELECT the OTP applet (case-3 APDU: header + Lc + AID).
    let mut select = vec![0x00, 0xA4, 0x04, 0x00, YUBIKEY_OTP_AID.len() as u8];
    select.extend_from_slice(&YUBIKEY_OTP_AID);
    let (_, sw1, sw2) = transmit_apdu(card, &select)?;
    if !sw_ok(sw1, sw2) {
        return Err(TransportError::Apdu {
            label: "select yubikey otp applet",
            sw1,
            sw2,
        });
    }
    // API request reading the device serial (CLA INS P1 P2 Le).
    let (data, sw1, sw2) = transmit_apdu(card, &YUBIKEY_OTP_GET_SERIAL)?;
    if !sw_ok(sw1, sw2) {
        return Err(TransportError::Apdu {
            label: "read yubikey serial",
            sw1,
            sw2,
        });
    }
    if data.len() < 4 {
        return Err(TransportError::ShortResponse {
            label: "read yubikey serial",
            got: data.len(),
            expected_min: 4,
        });
    }
    let serial = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    Ok(serial.to_string())
}

/// Whether the card on `card` is a CanoKey: its ATR is a CanoKey's own
/// ([`is_canokey_ccid_atr`]), or the ATR has no historical bytes (the ATR
/// an NFC reader builds for a CanoKey, whose ATS has none, canokey-core
/// `interfaces/NFC/fm.c`) and the card's Admin applet answers a firmware
/// version. That last check SELECTs the Admin applet, so call this
/// before selecting the applet a session uses.
pub(crate) fn card_is_canokey(card: &Card) -> bool {
    let mut names = [0u8; 256];
    let mut atr = [0u8; pcsc::MAX_ATR_SIZE];
    let Ok(status) = card.status2(&mut names, &mut atr) else {
        return false;
    };
    match canokey_by_atr(status.atr()) {
        CanoKeyByAtr::Ccid => return true,
        CanoKeyByAtr::No => return false,
        CanoKeyByAtr::AskAdmin => {}
    }
    let answers = |apdu: &[u8]| {
        transmit_apdu(card, apdu)
            .ok()
            .filter(|(_, s1, s2)| sw_ok(*s1, *s2))
            .map(|(data, _, _)| data)
    };
    answers(&keyroost_canokey::select_admin()).is_some()
        && answers(&keyroost_canokey::read_firmware_version())
            .is_some_and(|v| keyroost_canokey::parse_firmware_version(&v).is_some())
}

/// What a card's ATR alone says about it being a CanoKey, for
/// [`card_is_canokey`]: only [`CanoKeyByAtr::AskAdmin`] sends the card
/// anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CanoKeyByAtr {
    /// A CanoKey's own USB CCID ATR ([`is_canokey_ccid_atr`]).
    Ccid,
    /// No historical bytes, like the ATR an NFC reader builds for a
    /// CanoKey: only its Admin applet can tell.
    AskAdmin,
    /// Any other ATR, or one that doesn't parse: not taken for a CanoKey.
    No,
}

/// See [`CanoKeyByAtr`].
pub(crate) fn canokey_by_atr(atr: &[u8]) -> CanoKeyByAtr {
    if is_canokey_ccid_atr(atr) {
        CanoKeyByAtr::Ccid
    } else if keyroost_piv::fingerprint::atr_historical_bytes(atr).is_some_and(<[u8]>::is_empty) {
        CanoKeyByAtr::AskAdmin
    } else {
        CanoKeyByAtr::No
    }
}

/// Whether `atr` is the ATR a CanoKey answers over its own USB CCID
/// interface: historical bytes `Canokey`
/// ([`keyroost_canokey::CCID_ATR_HISTORICAL_BYTES`]). A CanoKey held to an
/// NFC reader gets the reader's ATR and is not recognized by this.
pub(crate) fn is_canokey_ccid_atr(atr: &[u8]) -> bool {
    keyroost_piv::fingerprint::atr_historical_bytes(atr)
        == Some(keyroost_canokey::CCID_ATR_HISTORICAL_BYTES)
}

/// Transmit one raw APDU, returning `(payload, sw1, sw2)`.
fn transmit_apdu(card: &Card, apdu: &[u8]) -> Result<(Vec<u8>, u8, u8), TransportError> {
    // Sized like the session loop's buffer. 256 is *not* enough: a full
    // short-form chunk is 256 data bytes plus SW1/SW2, and pcsc fails the
    // whole transmit with `InsufficientBuffer` rather than truncating — which
    // `answers()` would then report as "applet absent" for a key that is
    // present. 258 is the strict minimum; 4096 keeps both transmit paths
    // consistent and costs nothing (stack-local, per call).
    let mut buf = [0u8; 4096];
    let resp = card.transmit(apdu, &mut buf)?;
    if resp.len() < 2 {
        return Err(TransportError::ShortResponse {
            label: "apdu",
            got: resp.len(),
            expected_min: 2,
        });
    }
    let (data, sw) = resp.split_at(resp.len() - 2);
    Ok((data.to_vec(), sw[0], sw[1]))
}

/// A body-returning applet exchange for the probe: send `apdu`, follow `61xx`
/// (GET RESPONSE via `get_response`) and `6Cxx` (reissue the same command with
/// the corrected Le — the ISO 7816-4 case that a raw T=0 reader surfaces and
/// broke Token2 serial reads on generic readers, #83/#84), and return
/// `(data, sw)`. Shares the status-word decision with the session path via
/// `classify_sw` + `resend_with_le`, so `6Cxx` handling lives in one place.
fn exchange_apdu(
    card: &Card,
    apdu: &[u8],
    more_data_sw: u8,
    get_response: fn() -> Vec<u8>,
) -> Result<(Vec<u8>, u16), TransportError> {
    let mut acc = Vec::new();
    let mut to_send = apdu.to_vec();
    let mut steps = 0usize;
    loop {
        let (data, s1, s2) = transmit_apdu(card, &to_send)?;
        steps += 1;
        if steps > 32 {
            return Err(TransportError::MalformedResponse(
                "applet exchange exceeded the continuation limit",
            ));
        }
        match advance_exchange(
            more_data_sw,
            get_response,
            &to_send,
            &data,
            s1,
            s2,
            &mut acc,
        ) {
            Continuation::Send(next) => {
                if acc.len() > MAX_REASSEMBLED_RESPONSE {
                    return Err(TransportError::MalformedResponse(
                        "applet exchange exceeded the reassembly limit",
                    ));
                }
                to_send = next;
            }
            Continuation::Done => return Ok((acc, u16::from_be_bytes([s1, s2]))),
        }
    }
}

pub(crate) fn hex_dump(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02X}", b));
    }
    s
}

/// Hex-dump a command APDU for `--debug` traces, hiding the data field of
/// secret-bearing commands (PIN verify, seed/key import, …): the 5-byte
/// header (CLA INS P1 P2 Lc) stays visible for framing diagnosis, the body
/// does not. Debug traces are exactly what users paste into bug reports —
/// they must never carry PINs or key material.
pub(crate) fn dump_cmd(apdu: &[u8], sensitive: bool) -> String {
    dump_cmd_redacted(apdu, sensitive.into())
}

/// How much of a command APDU a `--debug` trace hides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CmdRedact {
    /// Nothing: the whole APDU in hex.
    Nothing,
    /// The data field; the 5-byte header (with Lc) stays.
    Body,
    /// The data field and its length byte: for PIN commands, where Lc is
    /// the PIN's length (old + new for a change). Only CLA INS P1 P2 stay.
    LengthAndBody,
}

impl From<bool> for CmdRedact {
    fn from(sensitive: bool) -> Self {
        if sensitive {
            CmdRedact::Body
        } else {
            CmdRedact::Nothing
        }
    }
}

/// [`dump_cmd`] with the redaction spelled out. An APDU without a data
/// field (5 bytes or fewer) always dumps in full.
pub(crate) fn dump_cmd_redacted(apdu: &[u8], redact: CmdRedact) -> String {
    if apdu.len() <= 5 {
        return hex_dump(apdu);
    }
    match redact {
        CmdRedact::Nothing => hex_dump(apdu),
        CmdRedact::Body => format!(
            "{} [{} data bytes redacted]",
            hex_dump(&apdu[..5]),
            apdu.len() - 5
        ),
        CmdRedact::LengthAndBody => {
            format!("{} [length and data redacted]", hex_dump(&apdu[..4]))
        }
    }
}

/// Caps on `61xx` / GET RESPONSE reassembly across the CCID sessions. A
/// misbehaving card that answers every continuation with another full chunk
/// would otherwise drive an unbounded loop and allocation. No legitimate
/// applet response approaches either limit.
pub(crate) const MAX_REASSEMBLED_RESPONSE: usize = 1 << 20; // 1 MiB
pub(crate) const MAX_RESPONSE_CHUNKS: usize = 4096;

/// Molto2 commands whose data field must be redacted from `--debug` traces:
/// `C5` set seed and `D7` set customer key carry SM4-ECB ciphertext that is
/// trivially decryptable when the (public) default customer key is still in
/// use, and `CE` answer-challenge pairs with the plaintext challenge from the
/// preceding response to hand an offline brute-force oracle for the customer
/// key.
fn molto2_cmd_sensitive(apdu: &[u8]) -> bool {
    matches!(apdu.get(1), Some(0xC5) | Some(0xD7) | Some(0xCE))
}

/// Decode the ISO-7816 `63 Cx` "warning, x retries remaining" status word.
///
/// Returns `Some(x)` only for the genuine `Cx` form. Any other `63 xx` —
/// notably `63 00`, "warning, no information given" — yields `None`: an
/// *unknown* count, not zero. This is the single decoder for every applet
/// (Molto2 auth, OpenPGP and PIV PINs); keep interpretation changes here.
pub(crate) fn sw_tries_remaining(sw: u16) -> Option<u8> {
    ((sw & 0xFFF0) == 0x63C0).then_some((sw & 0x000F) as u8)
}

/// A short plain-language reading of an ISO 7816-4 status word, for the trace's
/// `< label  SW = …` annotation line (emitted only for applets that opt into
/// command labelling via [`AppletIo::describe`]). Covers the status words the
/// the applets keyroost drives actually return; anything else is reported as non-standard
/// rather than guessed at.
pub(crate) fn iso_sw_summary(sw1: u8, sw2: u8) -> &'static str {
    iso_sw_description(sw1, sw2).unwrap_or("non-standard status word")
}

/// The recognised-status-word half of [`iso_sw_summary`]: `Some(text)` for a
/// status word this table knows, `None` for anything else. Error messages use
/// this to append a parenthetical gloss only when it actually informs —
/// `device rejected piv delete key: SW=6D00 (instruction not supported or
/// invalid)` — and to stay terse (`SW=6AF8`) when there is nothing to add.
pub(crate) fn iso_sw_description(sw1: u8, sw2: u8) -> Option<&'static str> {
    Some(match (sw1, sw2) {
        (0x90, 0x00) => "success",
        (0x61, _) => "success — more response bytes pending, GET RESPONSE needed",
        (0x63, 0x00) => "verification failed",
        (0x63, n) if n & 0xF0 == 0xC0 => {
            "verification failed — retries remaining in SW2 low nibble"
        }
        (0x69, 0x82) => "security status not satisfied — authenticate first",
        (0x69, 0x83) => "authentication method blocked",
        (0x69, 0x85) => "conditions of use not satisfied",
        (0x69, 0x86) => "command not allowed",
        (0x6A, 0x80) => "incorrect parameters in the command data field",
        (0x6A, 0x81) => "function not supported",
        (0x6A, 0x82) => "file or application not found",
        (0x6A, 0x84) => "not enough memory",
        (0x6A, 0x86) => "incorrect P1/P2",
        (0x6A, 0x88) => "referenced data not found",
        (0x67, 0x00) => "wrong length",
        (0x6C, _) => "wrong Le — reissue with the length in SW2",
        (0x6D, 0x00) => "instruction not supported or invalid",
        (0x6E, 0x00) => "class not supported",
        (0x68, 0x82) => "secure messaging not supported",
        (0x6F, 0x00) => "no precise diagnosis",
        _ => return None,
    })
}

/// Decode the remaining-attempts counter from SW2 of a Molto2 `63xx`
/// auth-failure.
///
/// The Molto2 reports it in the ISO-7816 `63 Cx` form — verified on hardware,
/// which returned `63 C7` with 7 tries remaining. A device that instead
/// reports a plain small count (no `Cx` marker) is accepted as a legacy
/// fallback; `63 00` and anything else decodes to `None` (unknown), never to
/// a fabricated "0 attempts left".
fn auth_tries_remaining(sw2: u8) -> Option<u8> {
    sw_tries_remaining(0x6300 | u16::from(sw2))
        .or_else(|| ((0x01..=0x0F).contains(&sw2)).then_some(sw2))
}

/// Hex-dump a response APDU for `--debug` traces, hiding the payload of
/// responses that carry secrets (e.g. PSO:DECIPHER plaintext). The SW1/SW2
/// trailer stays visible.
pub(crate) fn dump_resp(resp: &[u8], sensitive: bool) -> String {
    if !sensitive || resp.len() <= 2 {
        return hex_dump(resp);
    }
    format!(
        "[{} data bytes redacted] {}",
        resp.len() - 2,
        hex_dump(&resp[resp.len() - 2..])
    )
}

/// Static per-applet plumbing for [`transmit_applet`]: the trace label, the
/// SW1 byte that signals more data pending, the continuation-APDU builder, and
/// an optional command-namer.
pub(crate) struct AppletIo {
    pub label: &'static str,
    pub more_data_sw: u8,
    pub get_response: fn() -> Vec<u8>,
    /// When set, each transmitted APDU (the caller's command *and* every GET
    /// RESPONSE / Le-corrected reissue) gets two extra trace lines: a `>` line
    /// naming the command via this function, and a `<` line reading its status
    /// word ([`iso_sw_summary`]). `None` leaves the applet's trace as bare
    /// `>`/`<` hex.
    pub describe: Option<fn(&[u8]) -> String>,
}

/// What [`transmit_applet`] should do after one exchange, given the status word.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum SwAction {
    /// Terminal status word — return the accumulated data and this SW.
    Done,
    /// `61xx` (SW1 == the applet's `more_data_sw`): more data pending; send
    /// GET RESPONSE and accumulate the next chunk.
    MoreData,
    /// `6Cxx` (ISO 7816-4 "wrong Le"): the card wants the *same* command
    /// reissued with `Le = xx`. Carries `xx`. No data was returned.
    WrongLe(u8),
}

/// Classify a two-byte status word for the applet reassembly loop.
///
/// `6Cxx` handling is why a T=0 smart-card reader that passes the raw card
/// response through (Alcor, SCM, Realtek, …) no longer fails where a reader
/// that absorbs the Le correction in firmware (the Token2 dual-interface
/// reader) always worked (issue #84). `61xx` is checked first via the
/// applet's `more_data_sw`; no applet uses `0x6C` for that, so the order is
/// unambiguous.
pub(crate) fn classify_sw(sw1: u8, more_data_sw: u8, sw2: u8) -> SwAction {
    if sw1 == more_data_sw {
        SwAction::MoreData
    } else if sw1 == 0x6C {
        SwAction::WrongLe(sw2)
    } else {
        SwAction::Done
    }
}

/// The next move of the applet reassembly loop, from [`advance_exchange`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Continuation {
    /// Terminal status word — `acc` now holds the complete response.
    Done,
    /// Send this APDU next and keep reassembling.
    Send(Vec<u8>),
}

/// Advance the applet reassembly state machine by one exchange: accumulate
/// whatever came back and decide what to send next.
///
/// Pure bookkeeping shared by the probe path ([`exchange_apdu`]) and the
/// session path ([`transmit_applet`]) so both react to a status word
/// identically — and so the `61xx`/`6Cxx` interplay is testable without a card.
///
/// * `61xx` — append the chunk, then ask for exactly the `xx` bytes the card
///   says are pending by putting them in the GET RESPONSE's Le (`xx == 0`
///   meaning 256, the short-form convention). Asking blindly for 256 is what
///   makes a card that validates Le answer `6Cxx` mid-read.
/// * `6Cxx` — no data came back, so `acc` is left alone and the command that
///   was *actually* sent is reissued with the corrected Le. Restarting the
///   caller's original command instead would discard the bytes read so far and
///   re-run a command with side effects (PIV GENERATE ASYMMETRIC KEY PAIR
///   mints a fresh key pair on every reissue). For the first exchange the two
///   are the same command, so nothing changes there.
/// * anything else — terminal; append the chunk and stop.
///
/// The caller owns the iteration and reassembly caps: every response, `6Cxx`
/// included, costs one step there, so a card that answers `6Cxx` forever still
/// terminates. Re-correcting the Le never grows the APDU either — the corrected
/// command already ends in Le, so the byte is replaced rather than appended.
pub(crate) fn advance_exchange(
    more_data_sw: u8,
    get_response: fn() -> Vec<u8>,
    to_send: &[u8],
    data: &[u8],
    sw1: u8,
    sw2: u8,
    acc: &mut Vec<u8>,
) -> Continuation {
    match classify_sw(sw1, more_data_sw, sw2) {
        SwAction::MoreData => {
            acc.extend_from_slice(data);
            Continuation::Send(keyroost_proto::apdu::resend_with_le(&get_response(), sw2))
        }
        SwAction::WrongLe(le) => {
            Continuation::Send(keyroost_proto::apdu::resend_with_le(to_send, le))
        }
        SwAction::Done => {
            acc.extend_from_slice(data);
            Continuation::Done
        }
    }
}

/// One applet APDU exchange with `61xx`-continuation reassembly, shared by the
/// OATH, OpenPGP, and PIV sessions (each computes its own sensitivity
/// predicates). `cmd_redact` says how much of each command a `--debug` trace
/// hides;
/// `resp_sensitive` redacts every response chunk of the reassembly loop
/// (sticky, so GET RESPONSE chunks of a secret payload stay hidden). The
/// transmitted copy is zeroized so PIN/key bodies don't linger on the heap.
pub(crate) fn transmit_applet(
    card: &Card,
    debug: bool,
    io: &AppletIo,
    apdu: &[u8],
    cmd_redact: CmdRedact,
    resp_sensitive: bool,
) -> Result<(Vec<u8>, u16), TransportError> {
    let mut acc = Vec::new();
    // The command currently in flight — the caller's APDU, then a GET RESPONSE
    // or an Le-corrected reissue of either. Zeroizing because a sensitive
    // command (VERIFY, CHANGE REFERENCE DATA, key import) must not linger on
    // the heap.
    let mut to_send = zeroize::Zeroizing::new(apdu.to_vec());
    let mut chunks = 0usize;
    loop {
        if let Some(describe) = io.describe {
            trace::line(debug, || {
                format_line(Dir::Sent, io.label, &describe(&to_send))
            });
        }
        trace::line(debug, || {
            format_line(
                Dir::Sent,
                io.label,
                &dump_cmd_redacted(&to_send, cmd_redact),
            )
        });
        let mut buf = [0u8; 4096];
        let resp = card
            .transmit(&to_send, &mut buf)
            .inspect_err(|e| trace_pcsc_error(debug, io.label, e))?;
        trace::line(debug, || {
            format_line(Dir::Received, io.label, &dump_resp(resp, resp_sensitive))
        });
        if resp.len() < 2 {
            return Err(TransportError::ShortResponse {
                label: io.label,
                got: resp.len(),
                expected_min: 2,
            });
        }
        let (data, sw) = resp.split_at(resp.len() - 2);
        if io.describe.is_some() {
            let (sw1, sw2) = (sw[0], sw[1]);
            trace::line(debug, || {
                format_line(
                    Dir::Received,
                    io.label,
                    &format!("SW = {sw1:02X} {sw2:02X} ({})", iso_sw_summary(sw1, sw2)),
                )
            });
        }
        chunks += 1;
        if chunks > MAX_RESPONSE_CHUNKS {
            return Err(TransportError::MalformedResponse(
                "applet continuation exceeded the chunk limit",
            ));
        }
        match advance_exchange(
            io.more_data_sw,
            io.get_response,
            &to_send,
            data,
            sw[0],
            sw[1],
            &mut acc,
        ) {
            Continuation::Send(next) => {
                if acc.len() > MAX_REASSEMBLED_RESPONSE {
                    return Err(TransportError::MalformedResponse(
                        "61xx continuation exceeded the reassembly limit",
                    ));
                }
                to_send = zeroize::Zeroizing::new(next);
            }
            Continuation::Done => return Ok((acc, u16::from_be_bytes([sw[0], sw[1]]))),
        }
    }
}

#[cfg(test)]
mod ct_eq_tests {
    use super::ct_eq;

    #[test]
    fn equal_slices_match() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(&[0x5A; 32], &[0x5A; 32]));
    }

    #[test]
    fn any_differing_byte_or_length_does_not_match() {
        let a = [0x5A; 32];
        for i in 0..a.len() {
            let mut b = a;
            b[i] ^= 0x01;
            assert!(!ct_eq(&a, &b), "byte {i}");
        }
        assert!(!ct_eq(&a, &a[..31]));
        assert!(!ct_eq(b"", b"x"));
    }
}

#[cfg(test)]
mod molto2_one_connection_tests {
    // A Molto2 is refused before any PC/SC context is made, so these never
    // reach a reader.
    const MOLTO2: &str = "Token2 Molto2 (TEST0000) 00 00";

    #[test]
    fn reader_atr_refuses_a_molto2() {
        assert!(matches!(
            super::reader_atr(MOLTO2),
            Err(super::TransportError::Molto2ReaderRefused)
        ));
    }

    #[test]
    fn reader_usb_device_leaves_a_molto2_alone() {
        assert!(super::reader_usb_device(MOLTO2).is_none());
    }
}

#[cfg(test)]
mod reader_poll_tests {
    use super::reader_set_changed;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn same_readers_is_no_change() {
        assert!(!reader_set_changed(&names(&[]), &names(&[])));
        assert!(!reader_set_changed(
            &names(&["Yubico YubiKey 00 00"]),
            &names(&["Yubico YubiKey 00 00"])
        ));
    }

    #[test]
    fn reordered_listing_is_no_change() {
        assert!(!reader_set_changed(
            &names(&["A 00 00", "B 01 00"]),
            &names(&["B 01 00", "A 00 00"])
        ));
    }

    #[test]
    fn added_or_removed_reader_is_a_change() {
        assert!(reader_set_changed(&names(&[]), &names(&["A 00 00"])));
        assert!(reader_set_changed(&names(&["A 00 00"]), &names(&[])));
        assert!(reader_set_changed(
            &names(&["A 00 00"]),
            &names(&["A 00 00", "B 01 00"])
        ));
    }

    #[test]
    fn swapped_reader_with_same_count_is_a_change() {
        assert!(reader_set_changed(
            &names(&["A 00 00"]),
            &names(&["B 00 00"])
        ));
    }
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    /// The warm reset is traced when it is tried and with its outcome; any
    /// other reader or error is returned untouched, with no reset and no
    /// line.
    #[test]
    fn the_warm_reset_retry_is_traced() {
        let run = |reader: &str,
                   first: Result<u8, PcscError>,
                   reset_ok: bool,
                   again: Result<u8, PcscError>| {
            let mut reset_called = false;
            keyroost_proto::trace::begin();
            let out = retry_after_warm_reset(
                reader,
                first,
                || {
                    reset_called = true;
                    reset_ok
                },
                || again,
            );
            let lines = keyroost_proto::trace::take().unwrap_or_default();
            (out, reset_called, lines)
        };

        let (out, reset, lines) = run("FS CCID 0", Err(PcscError::UnresponsiveCard), true, Ok(7));
        assert_eq!((out, reset), (Ok(7), true));
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].starts_with("! connect"), "{lines:?}");
        assert!(
            lines[0].ends_with(
                "FS CCID 0: UnresponsiveCard; warm reset of the card, then connect again"
            ),
            "{lines:?}"
        );
        assert!(lines[1].ends_with("FS CCID 0: connected after the warm reset"));

        // The reset can't be done: the first error stands, and says so.
        let (out, _, lines) = run("FS CCID 1", Err(PcscError::ProtoMismatch), false, Ok(7));
        assert_eq!(out, Err(PcscError::ProtoMismatch));
        assert!(lines[1].ends_with("FS CCID 1: warm reset not done; ProtoMismatch stands"));

        // The second connect fails too: its error is returned and traced.
        let (out, _, lines) = run(
            "FS CCID 0",
            Err(PcscError::UnresponsiveCard),
            true,
            Err(PcscError::RemovedCard),
        );
        assert_eq!(out, Err(PcscError::RemovedCard));
        assert!(lines[1].ends_with("FS CCID 0: RemovedCard after the warm reset"));

        // Another reader, or another error: nothing reset, nothing traced.
        for (reader, first) in [
            (
                "Yubico YubiKey OTP+FIDO+CCID 0",
                Err(PcscError::UnresponsiveCard),
            ),
            ("FS CCID 0", Err(PcscError::NoSmartcard)),
            ("FS CCID 0", Ok(1)),
        ] {
            let (out, reset, lines) = run(reader, first, true, Ok(9));
            assert_eq!(out, first, "{reader}");
            assert!(!reset, "{reader}");
            assert!(lines.is_empty(), "{reader}: {lines:?}");
        }
    }

    /// The warm-reset retry is for a Feitian key's own reader only: no
    /// other reader is reset because a connect failed.
    #[test]
    fn only_feitian_readers_get_the_warm_reset_retry() {
        assert!(is_feitian_reader("FS CCID 0"));
        assert!(is_feitian_reader("FS CCID 1"));
        for other in [
            "FT CCID 0",
            "Yubico YubiKey OTP+FIDO+CCID 0",
            "TOKEN2 Molto2 0",
            "FSCCID 0",
            "Generic FS CCID 0",
            "",
        ] {
            assert!(!is_feitian_reader(other), "{other}");
        }
    }

    #[test]
    fn fido_select_names_ctap2_by_prefix() {
        assert!(select_names_fido2(b"FIDO_2_0", 0x90, 0x00));
        assert!(select_names_fido2(b"FIDO_2_0_extra", 0x90, 0x00));
        assert!(!select_names_fido2(b"U2F_V2", 0x90, 0x00));
        assert!(!select_names_fido2(b"FIDO_2_0", 0x6A, 0x82));
    }

    #[test]
    fn only_an_atr_without_historical_bytes_is_sent_the_canokey_admin_probe() {
        // A CanoKey on its own USB reader: known from its ATR, nothing sent.
        let canokey = [
            0x3B, 0xF7, 0x11, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x65, 0x43, 0x61, 0x6E, 0x6F, 0x6B,
            0x65, 0x79, 0x99,
        ];
        assert_eq!(canokey_by_atr(&canokey), CanoKeyByAtr::Ccid);
        // A contactless card whose ATS has no historical bytes, as a
        // CanoKey's: only its Admin applet can tell.
        assert_eq!(
            canokey_by_atr(&[0x3B, 0x80, 0x80, 0x01, 0x01]),
            CanoKeyByAtr::AskAdmin
        );
        // Cards whose ATR carries historical bytes get no Admin SELECT: a
        // YubiKey over USB, a YubiKey NEO held to an NFC reader, and an
        // ATR that doesn't parse.
        let yubikey_usb = [
            0x3B, 0xFD, 0x13, 0x00, 0x00, 0x81, 0x31, 0xFE, 0x15, 0x80, 0x73, 0xC0, 0x21, 0xC0,
            0x57, 0x59, 0x75, 0x62, 0x69, 0x4B, 0x65, 0x79, 0x40,
        ];
        let yubikey_nfc = [
            0x3B, 0x8C, 0x80, 0x01, 0x59, 0x75, 0x62, 0x69, 0x6B, 0x65, 0x79, 0x4E, 0x45, 0x4F,
            0x72, 0x33, 0x58,
        ];
        for atr in [&yubikey_usb[..], &yubikey_nfc, &[], &[0x3B]] {
            assert_eq!(canokey_by_atr(atr), CanoKeyByAtr::No, "{atr:02X?}");
        }
    }

    #[test]
    fn get_info_names_ctap2_by_its_versions() {
        // Status 00, then {1: ["U2F_V2", "FIDO_2_0"]}.
        let mut ctap2 = vec![0x00, 0xA1, 0x01, 0x82, 0x66];
        ctap2.extend_from_slice(b"U2F_V2");
        ctap2.push(0x68);
        ctap2.extend_from_slice(b"FIDO_2_0");
        assert!(get_info_reply_names_fido2(&ctap2));
        // {1: ["U2F_V2"]}: U2F only.
        let mut u2f = vec![0x00, 0xA1, 0x01, 0x81, 0x66];
        u2f.extend_from_slice(b"U2F_V2");
        assert!(!get_info_reply_names_fido2(&u2f));
        // A CTAP error status, nothing at all, and bytes that aren't CBOR.
        let mut failed = ctap2.clone();
        failed[0] = 0x01;
        assert!(!get_info_reply_names_fido2(&failed));
        assert!(!get_info_reply_names_fido2(&[]));
        assert!(!get_info_reply_names_fido2(&[0x00, 0xFF, 0xFF]));
    }

    /// The applet reassembly loop must distinguish `61xx` (more data),
    /// `6Cxx` (wrong Le — reissue with the corrected length; issue #84), and
    /// terminal status words. `61xx` is keyed off the applet's `more_data_sw`.
    #[test]
    fn classify_sw_handles_more_data_wrong_le_and_terminal() {
        // 61xx: SW1 matches the applet's more-data byte (0x61 for all three).
        assert_eq!(classify_sw(0x61, 0x61, 0x00), SwAction::MoreData);
        // 6Cxx: wrong Le — carries the correct length to reissue with.
        assert_eq!(classify_sw(0x6C, 0x61, 0xFF), SwAction::WrongLe(0xFF));
        assert_eq!(classify_sw(0x6C, 0x61, 0x1D), SwAction::WrongLe(0x1D));
        // Terminal status words fall through to Done.
        assert_eq!(classify_sw(0x90, 0x61, 0x00), SwAction::Done); // 9000 OK
        assert_eq!(classify_sw(0x6A, 0x61, 0x82), SwAction::Done); // 6A82 not found
        assert_eq!(classify_sw(0x69, 0x61, 0x83), SwAction::Done); // 6983 blocked
    }

    #[test]
    fn iso_sw_summary_reads_common_status_words() {
        assert_eq!(iso_sw_summary(0x90, 0x00), "success");
        assert_eq!(iso_sw_summary(0x6A, 0x82), "file or application not found");
        assert_eq!(
            iso_sw_summary(0x69, 0x82),
            "security status not satisfied — authenticate first"
        );
        assert!(iso_sw_summary(0x61, 0x11).starts_with("success"));
        assert!(iso_sw_summary(0x63, 0xC3).starts_with("verification failed"));
        assert!(iso_sw_summary(0x6C, 0x20).starts_with("wrong Le"));
        assert_eq!(iso_sw_summary(0x12, 0x34), "non-standard status word");
    }

    #[test]
    fn apdu_error_appends_known_sw_gloss_and_omits_unknown() {
        // The status word the user's example is about: 6D00 gains a gloss.
        let known = TransportError::Apdu {
            label: "piv delete key",
            sw1: 0x6D,
            sw2: 0x00,
        };
        assert_eq!(
            known.to_string(),
            "device rejected piv delete key: SW=6D00 (instruction not supported or invalid)"
        );

        // A status word not in the table stays terse — no empty parens.
        let unknown = TransportError::Apdu {
            label: "piv sign",
            sw1: 0x6A,
            sw2: 0xF8,
        };
        assert_eq!(unknown.to_string(), "device rejected piv sign: SW=6AF8");
    }

    /// A `6Cxx` on the case-2 GET DATA APDU that OpenPGP `status()` sends
    /// (`00 CA p1 p2 00`) must reissue the SAME command with the trailing Le
    /// replaced by `xx` — the exact behavior that unbreaks OpenPGP reads on
    /// T=0 readers (#84).
    #[test]
    fn wrong_le_reissues_get_data_with_corrected_le() {
        let get_data = keyroost_proto::apdu::build_apdu_get(0x00, 0xCA, 0x00, 0x6E, 0x00);
        assert_eq!(get_data, vec![0x00, 0xCA, 0x00, 0x6E, 0x00]);
        // Card answered 6C FF -> reissue with Le = FF, replacing the 00.
        let reissued = keyroost_proto::apdu::resend_with_le(&get_data, 0xFF);
        assert_eq!(reissued, vec![0x00, 0xCA, 0x00, 0x6E, 0xFF]);
    }

    /// The GET RESPONSE the reassembly loop builds, matching the shape every
    /// applet's builder produces: case 2, `Le = 00`.
    fn test_get_response() -> Vec<u8> {
        vec![0x00, 0xC0, 0x00, 0x00, 0x00]
    }

    /// The Le correction must be applied to the command that was *actually*
    /// sent, and never overwrite a body byte: a case-2 APDU (header + Le) has
    /// its trailing Le replaced, a case-3 APDU (header + Lc + data) gets the Le
    /// appended.
    #[test]
    fn resend_with_le_replaces_case2_le_and_appends_to_case3_body() {
        use keyroost_proto::apdu::resend_with_le;
        // Case 2 — the GET RESPONSE of a continuation.
        assert_eq!(
            resend_with_le(&test_get_response(), 0x08),
            vec![0x00, 0xC0, 0x00, 0x00, 0x08]
        );
        // Case 3 — PIV GENERATE ASYMMETRIC KEY PAIR (RSA-2048, slot 9A). The
        // last byte is the algorithm ID, not an Le; replacing it would ask the
        // card to generate a different key.
        let generate = vec![0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x07];
        let mut expected = generate.clone();
        expected.push(0x20);
        assert_eq!(resend_with_le(&generate, 0x20), expected);
    }

    /// A `6Cxx` answered to the GET RESPONSE in the middle of a multi-chunk
    /// read must re-ask for the pending bytes and KEEP the accumulated data.
    /// Restarting the caller's command instead would drop the chunks read so
    /// far and re-run a side-effecting command (PIV key generation) on every
    /// iteration until the chunk cap fired.
    #[test]
    fn wrong_le_mid_read_reasks_get_response_and_keeps_acc() {
        let generate = vec![0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x07];
        let mut acc = Vec::new();

        // 1. The card answers the command with 16 bytes and "16 more pending":
        //    the continuation asks for exactly those 16, not a blind 256.
        let step = advance_exchange(
            0x61,
            test_get_response,
            &generate,
            &[0xAA; 16],
            0x61,
            0x10,
            &mut acc,
        );
        let get_resp_16 = vec![0x00, 0xC0, 0x00, 0x00, 0x10];
        assert_eq!(step, Continuation::Send(get_resp_16.clone()));
        assert_eq!(acc.len(), 16);

        // 2. The card rejects that Le with `6C 08` (no data). The retry targets
        //    the GET RESPONSE — not `generate` — and `acc` survives untouched.
        let step = advance_exchange(
            0x61,
            test_get_response,
            &get_resp_16,
            &[],
            0x6C,
            0x08,
            &mut acc,
        );
        let get_resp_8 = vec![0x00, 0xC0, 0x00, 0x00, 0x08];
        assert_eq!(step, Continuation::Send(get_resp_8.clone()));
        assert_ne!(step, Continuation::Send(generate.clone()));
        assert_eq!(acc, vec![0xAA; 16]);

        // 3. The corrected GET RESPONSE completes the object: 16 + 8 bytes.
        let step = advance_exchange(
            0x61,
            test_get_response,
            &get_resp_8,
            &[0xBB; 8],
            0x90,
            0x00,
            &mut acc,
        );
        assert_eq!(step, Continuation::Done);
        assert_eq!(acc.len(), 24);
        assert_eq!(&acc[16..], &[0xBB; 8]);
    }

    /// `6Cxx` on the *first* exchange still reissues the caller's own command —
    /// the behavior that unbroke reads on T=0 readers (#84) is unchanged,
    /// because there the command in flight *is* the original.
    #[test]
    fn wrong_le_on_first_exchange_reissues_the_callers_command() {
        let get_data = vec![0x00, 0xCA, 0x00, 0x6E, 0x00];
        let mut acc = Vec::new();
        let step = advance_exchange(
            0x61,
            test_get_response,
            &get_data,
            &[],
            0x6C,
            0xFF,
            &mut acc,
        );
        assert_eq!(step, Continuation::Send(vec![0x00, 0xCA, 0x00, 0x6E, 0xFF]));
        assert!(acc.is_empty());
    }

    /// `61 00` means 256 bytes pending, the short-form Le convention — the
    /// continuation keeps `Le = 00` rather than inventing a length.
    #[test]
    fn more_data_with_zero_hint_asks_for_256() {
        let mut acc = Vec::new();
        let step = advance_exchange(
            0x61,
            test_get_response,
            &[0x00, 0xA4, 0x04, 0x00, 0x00],
            &[0x01, 0x02],
            0x61,
            0x00,
            &mut acc,
        );
        assert_eq!(step, Continuation::Send(test_get_response()));
        assert_eq!(acc, vec![0x01, 0x02]);
    }

    /// A card that answers `6Cxx` forever must not grow the APDU: every retry
    /// replaces the Le of a command that already ends in one, so the reissue
    /// is length-stable and the caller's per-response step cap is what stops
    /// the loop.
    #[test]
    fn repeated_wrong_le_retries_are_length_stable() {
        let mut acc = Vec::new();
        let mut to_send = vec![0x00, 0x47, 0x00, 0x9A, 0x05, 0xAC, 0x03, 0x80, 0x01, 0x07];
        for round in 0..8u8 {
            let Continuation::Send(next) = advance_exchange(
                0x61,
                test_get_response,
                &to_send,
                &[],
                0x6C,
                round + 1,
                &mut acc,
            ) else {
                panic!("6Cxx must ask for a retry");
            };
            to_send = next;
            // First round appends the Le to the case-3 body (11 bytes); every
            // later round replaces it.
            assert_eq!(to_send.len(), 11);
            assert_eq!(*to_send.last().unwrap(), round + 1);
        }
        assert!(acc.is_empty());
    }

    /// `TransportError::PublicData` must chain its inner error via
    /// `source()` like the OATH/OpenPGP/PIV parse siblings do, so callers
    /// walking the chain (or `anyhow`-style reporters) see the strict-envelope
    /// detail instead of a dead end.
    #[test]
    fn public_data_error_chains_via_source() {
        use std::error::Error;
        let e = TransportError::PublicData(PublicDataError::BadOuterTag);
        let src = e.source().expect("PublicData must expose a source");
        assert!(src.downcast_ref::<PublicDataError>().is_some());
        assert_eq!(src.to_string(), "leading tag is not 0x95");
    }

    #[test]
    fn auth_tries_decodes_iso_63cx_form() {
        // The Molto2 reports the auth retry counter in ISO-7816 `63 Cx` form
        // (low nibble = tries remaining) — verified on hardware, which returned
        // `63 C7` with 7 attempts left. Reading the raw SW2 byte reported 199.
        assert_eq!(auth_tries_remaining(0xC7), Some(7));
        assert_eq!(auth_tries_remaining(0xC0), Some(0));
        assert_eq!(auth_tries_remaining(0xCA), Some(10));
        // A device that reports a plain count (< 0xCx form) is passed through.
        assert_eq!(auth_tries_remaining(0x03), Some(3));
        // `63 00` is ISO "warning, no information" — the count is unknown,
        // not zero; reporting Some(0) would falsely tell the user the key is
        // out of attempts.
        assert_eq!(auth_tries_remaining(0x00), None);
        assert_eq!(auth_tries_remaining(0x81), None);
    }

    #[test]
    fn sw_tries_remaining_only_decodes_cx_form() {
        assert_eq!(sw_tries_remaining(0x63C5), Some(5));
        assert_eq!(sw_tries_remaining(0x63C0), Some(0));
        assert_eq!(sw_tries_remaining(0x6300), None);
        assert_eq!(sw_tries_remaining(0x6983), None);
        assert_eq!(sw_tries_remaining(0x9000), None);
    }

    #[test]
    fn sensitive_cmd_hides_body_keeps_header() {
        // OpenPGP VERIFY PW1 with PIN "123456".
        let apdu = [
            0x00, 0x20, 0x00, 0x81, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
        ];
        let dumped = dump_cmd(&apdu, true);
        assert_eq!(dumped, "00 20 00 81 06 [6 data bytes redacted]");
        assert!(!dumped.contains("31 32"));
        // Non-sensitive commands and bodiless APDUs dump in full.
        assert_eq!(dump_cmd(&apdu, false), hex_dump(&apdu));
        let get_response = [0x00, 0xC0, 0x00, 0x00, 0x00];
        assert_eq!(dump_cmd(&get_response, true), hex_dump(&get_response));
    }

    #[test]
    fn pin_commands_hide_the_length_byte_too() {
        // The same VERIFY: with the length hidden, nothing tells a 6-digit
        // PIN from an 8-digit one.
        let six = [
            0x00, 0x20, 0x00, 0x81, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36,
        ];
        let mut eight = six.to_vec();
        eight[4] = 0x08;
        eight.extend_from_slice(b"78");
        for apdu in [&six[..], &eight] {
            assert_eq!(
                dump_cmd_redacted(apdu, CmdRedact::LengthAndBody),
                "00 20 00 81 [length and data redacted]"
            );
        }
        // A bodiless APDU (GET RESPONSE) still dumps whole.
        let get_response = [0x00, 0xC0, 0x00, 0x00, 0x00];
        assert_eq!(
            dump_cmd_redacted(&get_response, CmdRedact::LengthAndBody),
            hex_dump(&get_response)
        );
        assert_eq!(dump_cmd_redacted(&six, CmdRedact::Nothing), hex_dump(&six));
        assert_eq!(
            dump_cmd_redacted(&six, CmdRedact::Body),
            dump_cmd(&six, true)
        );
    }

    #[test]
    fn sensitive_resp_hides_payload_keeps_sw() {
        let resp = [0xDE, 0xAD, 0xBE, 0xEF, 0x90, 0x00];
        assert_eq!(dump_resp(&resp, true), "[4 data bytes redacted] 90 00");
        assert_eq!(dump_resp(&resp, false), hex_dump(&resp));
        assert_eq!(dump_resp(&[0x90, 0x00], true), "90 00");
    }

    #[test]
    fn molto2_secret_bearing_ins_flagged() {
        for ins in [0xC5, 0xD7, 0xCE] {
            assert!(molto2_cmd_sensitive(&[0x84, ins, 0x00, 0x00]));
        }
        assert!(!molto2_cmd_sensitive(&[0x80, 0x41, 0x00, 0x00, 0x00]));
        assert!(!molto2_cmd_sensitive(&[]));
    }

    #[test]
    fn decode_bcd_serial_reads_nibbles_as_decimal_digits() {
        // Every nibble is a decimal digit: 0x1234 -> digits 1,2,3,4 -> 1234.
        assert_eq!(decode_bcd_serial(0x1234), 1234);
        // Leading zero nibbles just contribute nothing to the accumulator.
        assert_eq!(decode_bcd_serial(0x0009_0009), 90009);
        // A nibble outside 0-9 isn't a decimal digit, so the decode fails safe
        // and the raw value passes through unchanged.
        assert_eq!(decode_bcd_serial(0xABCD), 0xABCD);
        // Zero round-trips trivially either way.
        assert_eq!(decode_bcd_serial(0), 0);
        // A full 32-nibble all-nines serial decodes without overflowing u128.
        assert_eq!(
            decode_bcd_serial(0x9999_9999_9999_9999_9999_9999_9999_9999),
            99_999_999_999_999_999_999_999_999_999_999
        );
    }
}

#[cfg(test)]
mod r34_serial_tests {
    use super::{forget_r34_serials_except, remember_r34_serial, remembered_r34_serial};

    /// A PIN+ R3.4's printed serial is kept per reader and AID serial,
    /// replaced by a newer read on that reader, and forgotten with the reader.
    /// (Reader names are unique to this test: the cache is process-wide.)
    #[test]
    fn the_r34_printed_serial_is_kept_until_its_reader_goes() {
        let (a, b) = ("test-r34 reader A", "test-r34 reader B");
        remember_r34_serial(a, "12345678", "65103697982395");
        assert_eq!(
            remembered_r34_serial(a, "12345678").as_deref(),
            Some("65103697982395")
        );
        // Another key in the same reader (another AID serial) gets nothing.
        assert_eq!(remembered_r34_serial(a, "87654321"), None);
        assert_eq!(remembered_r34_serial(b, "12345678"), None);
        // A newer read on the reader replaces the old entry.
        remember_r34_serial(a, "87654321", "65103000000001");
        assert_eq!(remembered_r34_serial(a, "12345678"), None);
        // Gone with its reader; other readers stay.
        remember_r34_serial(b, "11112222", "65103000000002");
        forget_r34_serials_except(&[b.to_owned()]);
        assert_eq!(remembered_r34_serial(a, "87654321"), None);
        assert_eq!(
            remembered_r34_serial(b, "11112222").as_deref(),
            Some("65103000000002")
        );
        forget_r34_serials_except(&[]);
    }
}

#[cfg(test)]
mod molto2_serial_tests {
    use super::{molto2_lookup, molto2_record, Molto2Lookup, MOLTO2_SERIAL_TRIES};
    use keyroost_hid::UsbDeviceKey;

    const READER: &str = "TOKEN2 Molto2 (5C7D6241EF67245B) 02 00";

    /// A plug-in is asked until it answers, at most MOLTO2_SERIAL_TRIES
    /// times, and an answer is kept: later scans send nothing.
    #[test]
    fn a_plug_in_is_asked_until_it_answers_then_kept() {
        let mut cache = Vec::new();
        assert_eq!(
            molto2_lookup(&cache, READER, None),
            Molto2Lookup::Ask { failed: 0 }
        );
        molto2_record(&mut cache, READER, None, None);
        assert_eq!(
            molto2_lookup(&cache, READER, None),
            Molto2Lookup::Ask { failed: 1 }
        );
        molto2_record(&mut cache, READER, None, Some("826658711763730".into()));
        assert_eq!(
            molto2_lookup(&cache, READER, None),
            Molto2Lookup::Known("826658711763730".into())
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn a_plug_in_that_never_answers_is_left_alone_after_the_last_try() {
        let mut cache = Vec::new();
        for n in 0..MOLTO2_SERIAL_TRIES {
            assert_eq!(
                molto2_lookup(&cache, READER, None),
                Molto2Lookup::Ask { failed: n }
            );
            molto2_record(&mut cache, READER, None, None);
        }
        assert_eq!(molto2_lookup(&cache, READER, None), Molto2Lookup::GaveUp);
    }

    /// Two tokens under one Windows reader name, on different device-tree
    /// nodes, don't share an answer.
    #[test]
    fn another_usb_device_under_the_same_reader_name_is_asked_again() {
        let a = UsbDeviceKey::WinNode("USB\\VID_349E&PID_0300\\AAAA".into());
        let b = UsbDeviceKey::WinNode("USB\\VID_349E&PID_0300\\BBBB".into());
        let mut cache = Vec::new();
        molto2_record(&mut cache, "TOKEN2 Molto2 0", Some(&a), Some("1".into()));
        assert_eq!(
            molto2_lookup(&cache, "TOKEN2 Molto2 0", Some(&b)),
            Molto2Lookup::Ask { failed: 0 }
        );
        assert_eq!(
            molto2_lookup(&cache, "TOKEN2 Molto2 0", Some(&a)),
            Molto2Lookup::Known("1".into())
        );
    }
}

#[cfg(test)]
mod molto2_remember_tests {
    use super::{clean_molto2_serial, molto2_lookup, molto2_record, molto2_remember, Molto2Lookup};
    use keyroost_hid::UsbDeviceKey;

    /// A session's own read replaces what a scan read for that reader: a
    /// token swapped in before any scan noticed is known by its own serial,
    /// and a plug-in whose scan reads failed gets one.
    #[test]
    fn a_session_read_replaces_the_scan_read_for_its_reader() {
        let node = UsbDeviceKey::WinNode("USB\\VID_349E&PID_0300\\AAAA".into());
        let mut cache = Vec::new();
        molto2_record(
            &mut cache,
            "TOKEN2 Molto2 0",
            Some(&node),
            Some("OLD".into()),
        );
        molto2_remember(&mut cache, "TOKEN2 Molto2 0", "NEW");
        // Without a node, a Linux or macOS scan finds it...
        assert_eq!(
            molto2_lookup(&cache, "TOKEN2 Molto2 0", None),
            Molto2Lookup::Known("NEW".into())
        );
        // ...and a Windows scan reads once more rather than trust the old
        // node's entry (a token swapped back in there isn't given "NEW").
        assert_eq!(
            molto2_lookup(&cache, "TOKEN2 Molto2 0", Some(&node)),
            Molto2Lookup::Ask { failed: 0 }
        );
        assert_eq!(cache.len(), 1);
        let mut failed = Vec::new();
        molto2_record(&mut failed, "TOKEN2 Molto2 1", None, None);
        molto2_remember(&mut failed, "TOKEN2 Molto2 1", "S");
        assert_eq!(
            molto2_lookup(&failed, "TOKEN2 Molto2 1", None),
            Molto2Lookup::Known("S".into())
        );
        // A reader no scan has seen yet gets an entry of its own.
        molto2_remember(&mut failed, "TOKEN2 Molto2 2", "T");
        assert_eq!(
            molto2_lookup(&failed, "TOKEN2 Molto2 2", None),
            Molto2Lookup::Known("T".into())
        );
    }

    #[test]
    fn padding_is_trimmed_the_same_everywhere() {
        assert_eq!(
            clean_molto2_serial("826658711763730\0\0"),
            "826658711763730"
        );
        assert_eq!(clean_molto2_serial(" 82665871 "), "82665871");
        assert_eq!(clean_molto2_serial("\0"), "");
    }
}
