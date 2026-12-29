//! TrustKey OTP (TOTP/HOTP) pane for the desktop GUI.
//!
//! Same shape as the Feitian OTP pane: a per-selection state struct,
//! `spawn_job`-driven operations that do the key I/O off the UI thread, and
//! a `cap_tkotp` render function. It drives
//! [`keyroost_transport::TrustKeySession`] over the selected key's FIDO HID
//! interface.
//!
//! Listing, reading a code and every change need the key's FIDO2 PIN. The
//! PIN is held from the unlock until the tab locks (Lock now, the idle lock,
//! another key selected) or the key refuses it ([`drops_pin`]); each job
//! opens a session and takes a fresh PIN token with it. The key computes a
//! code for the time keyroost sends, with no touch, so TOTP codes are read
//! on their own as each window ends; HOTP codes are read only with a button,
//! because the key may move the counter on with each read.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use keyroost_ctap::trustkey::{self as tk, Account, OtpKind, TouchAssignments};
use keyroost_ctap::CtapError;
use keyroost_import::entry::HashAlg;
use keyroost_import::plan::{
    limits, trustkey_account, trustkey_checked_name, trustkey_refusal, Skip, Store,
};
use keyroost_proto::code_window::CodeWindow;
use keyroost_transport::{TrustKeyError, TrustKeySession};
use zeroize::Zeroizing;

use crate::ui::theme::{self, BtnKind, Palette};
use crate::{completion_still_valid, wipe, App, Severity, TypedSecrets};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the pane, and an import into this key, say for a key row with no
/// FIDO HID interface.
pub(crate) const NO_HID: &str = "This key has no FIDO HID interface keyroost can open.";

/// The HOTP buttons' hover texts: what keyroost asks the key for. Whether
/// the key moves its counter on was not seen, so they don't say.
const HOTP_NEXT_HOVER: &str = "Ask the key for this account's next code";
const HOTP_READ_HOVER: &str = "Ask the key for this account's code";

/// The HID-HOTP form's note: what the setting does.
const HIDHOTP_NOTE: &str =
    "A short touch types the chosen HOTP account's code (TrustKey Manager's Configure Touch).";

/// The add form's one line about the settings it doesn't offer.
const CONFIRMED_SETTINGS: &str =
    "SHA-1 \u{b7} 30 s, the only settings confirmed on TrustKey keys so far";

/// Whether the key refused the PIN, or the request signed with its token:
/// the held PIN is dropped at once, so no automatic refresh sends it again
/// and uses up the key's PIN retries.
pub(crate) fn drops_pin(e: &TrustKeyError) -> bool {
    matches!(
        e,
        TrustKeyError::Ctap(CtapError::StatusCode(0x31 | 0x32 | 0x34))
            | TrustKeyError::Ctap(CtapError::PinChangeRequired)
            | TrustKeyError::NoPin
            | TrustKeyError::AuthRejected
    )
}

/// Whether the key refused the PIN itself (not the signed request): a PIN
/// the FIDO2 tab lent is then wrong there too.
fn pin_itself_refused(e: &TrustKeyError) -> bool {
    matches!(
        e,
        TrustKeyError::Ctap(CtapError::StatusCode(0x31 | 0x32 | 0x34))
            | TrustKeyError::Ctap(CtapError::PinChangeRequired)
    )
}

/// Said after the error when the key refuses keyroost's signed request:
/// the CLI's request for `trustkey probe` output, naming the command to run.
const AUTH_REJECTED_HINT: &str = "keyroost's signature for TrustKey requests was confirmed on \
                                  one B210H; please repeat the step with `keyroostctl --debug \
                                  trustkey …`, then run `keyroostctl --debug trustkey probe`, \
                                  and share both outputs.";

/// A TrustKey error in the app's words: as the session says it, except
/// where it names a CLI command the app has a tab for, and a refused
/// signature, which is followed by the request for `trustkey probe` output.
pub(crate) fn error_text(e: &TrustKeyError) -> String {
    match e {
        TrustKeyError::NoPin => {
            "this key has no FIDO2 PIN; TrustKey OTP needs one (set it on the FIDO2 tab)".to_owned()
        }
        TrustKeyError::AuthRejected => format!("{e}\n{AUTH_REJECTED_HINT}"),
        other => other.to_string(),
    }
}

/// One account in the list.
pub struct TkotpRow {
    pub slot: u8,
    /// The name as the key stores it.
    pub stored: String,
    /// The app part of the name (empty when none) and the account.
    pub app: String,
    pub account: String,
    pub hotp: bool,
    /// A type number the key reported that keyroost doesn't know; no code
    /// is read for such an account. `None` for TOTP and HOTP.
    pub unknown_type: Option<u64>,
    /// The algorithm number the key reported (1 is SHA-1).
    pub algorithm: u64,
    pub digits: u8,
    /// TOTP period in seconds as the key reports it; 0 for HOTP.
    pub period: u32,
    /// The code last read.
    pub code: Option<String>,
    /// The TOTP time window `code` was computed for: it shows, and counts
    /// down, until that ends. `None` for HOTP.
    pub window: Option<CodeWindow>,
}

impl TkotpRow {
    pub(crate) fn from_account(a: &Account) -> Self {
        let (app, account) = trustkey_account(&a.name);
        let hotp = a.kind == OtpKind::Hotp;
        TkotpRow {
            slot: a.slot,
            stored: a.name.clone(),
            app: app.to_owned(),
            account: account.to_owned(),
            hotp,
            unknown_type: match a.kind {
                OtpKind::Other(n) => Some(n),
                _ => None,
            },
            algorithm: a.algorithm,
            digits: a.digits,
            period: if a.kind == OtpKind::Totp {
                a.period.unwrap_or(tk::CONFIRMED_PERIOD)
            } else {
                0
            },
            code: None,
            window: None,
        }
    }

    /// Display label `app:account`, or the account alone.
    pub(crate) fn label(&self) -> String {
        if self.app.is_empty() {
            self.account.clone()
        } else {
            format!("{}:{}", self.app, self.account)
        }
    }

    pub(crate) fn type_str(&self) -> &'static str {
        match (self.hotp, self.unknown_type) {
            (true, _) => "HOTP",
            (false, None) => "TOTP",
            (false, Some(_)) => "OTP",
        }
    }

    /// A TOTP account: its code is read without a button.
    fn is_totp(&self) -> bool {
        !self.hotp && self.unknown_type.is_none()
    }

    /// The line under the label: kind, algorithm, period, digits and slot,
    /// in `keyroostctl trustkey list`'s terms.
    fn meta(&self) -> String {
        let kind = match self.unknown_type {
            Some(n) => format!("type {n}"),
            None => self.type_str().to_owned(),
        };
        let algo = if self.algorithm == tk::ALG_SHA1 {
            "SHA1".to_owned()
        } else {
            format!("algorithm {}", self.algorithm)
        };
        let mut meta = format!("{kind}/{algo}");
        if self.is_totp() {
            meta.push_str(&format!("  \u{00b7} {}s", self.period));
        }
        meta.push_str(&format!(
            "  \u{00b7} {} digits  \u{00b7} slot {}",
            self.digits, self.slot
        ));
        meta
    }

    /// Drop the shown code, wiping it.
    pub(crate) fn forget_code(&mut self) {
        if let Some(mut code) = self.code.take() {
            wipe(&mut code);
        }
        self.window = None;
    }

    /// Whether the shown code is a TOTP code whose time window has ended at
    /// `now`. An HOTP code has no window.
    fn code_expired(&self, now: u64) -> bool {
        self.code.is_some() && self.window.is_some_and(|w| w.expired(now))
    }
}

// A row replaced by a new listing, or dropped with the pane, takes its code
// with it.
impl Drop for TkotpRow {
    fn drop(&mut self) {
        self.forget_code();
    }
}

/// "Add account" form state.
pub struct TkotpAddDialog {
    pub open: bool,
    pub issuer: String,
    pub account: String,
    /// Base32 secret, entered masked.
    pub secret: String,
    /// True = TOTP, false = HOTP.
    pub totp: bool,
    /// 6, 7 or 8.
    pub digits: u8,
}

impl Default for TkotpAddDialog {
    fn default() -> Self {
        TkotpAddDialog {
            open: false,
            issuer: String::new(),
            account: String::new(),
            secret: String::new(),
            totp: true,
            digits: 6,
        }
    }
}

impl TypedSecrets for TkotpAddDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let Self {
            open: _,
            issuer: _,
            account: _,
            secret,
            totp: _,
            digits: _,
        } = self;
        vec![secret]
    }
}

// Wipe the typed seed on drop (the form is replaced wholesale after an add).
impl Drop for TkotpAddDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// What the add form asks the key to store: checked, with the secret decoded.
struct TkotpNew {
    /// The account name as it will be stored.
    name: String,
    kind: OtpKind,
    digits: u8,
    secret: Zeroizing<Vec<u8>>,
}

/// Why an add of `name` is refused: the key already holds an account of
/// that name (`names`). The words of `keyroostctl trustkey add`, pointing at
/// the list's Delete button.
fn add_refusal<'a>(mut names: impl Iterator<Item = &'a str>, name: &str) -> Option<String> {
    names.any(|n| n == name).then(|| {
        format!(
            "an account {name:?} is already on the key; nothing was added (delete it first \
             with its Delete button)"
        )
    })
}

impl TkotpAddDialog {
    /// Check the form the way `keyroostctl trustkey add` checks its flags,
    /// before anything is sent to the key. `rows` is what the list shows.
    fn validate(&self, rows: &[TkotpRow]) -> Result<TkotpNew, String> {
        let issuer = self.issuer.trim();
        let account = self.account.trim();
        if account.is_empty() {
            return Err("account name is required".into());
        }
        let kind = if self.totp {
            OtpKind::Totp
        } else {
            OtpKind::Hotp
        };
        let period = self.totp.then_some(tk::CONFIRMED_PERIOD);
        if let Some(refusal) = trustkey_refusal(HashAlg::Sha1, self.digits, period) {
            return Err(refusal);
        }
        let name =
            trustkey_checked_name(issuer, account).map_err(|s| s.reason(Store::TrustKeyOtp))?;
        if let Some(refusal) = add_refusal(rows.iter().map(|r| r.stored.as_str()), &name) {
            return Err(refusal);
        }
        let secret = match keyroost_proto::codec::base32_decode(self.secret.trim()) {
            Ok(s) if !s.is_empty() => Zeroizing::new(s),
            Ok(_) => return Err("Enter a Base32 secret for this account.".into()),
            Err(e) => return Err(format!("invalid Base32 secret: {e}")),
        };
        if let Some(max) = limits(Store::TrustKeyOtp)
            .secret_max
            .filter(|max| secret.len() > *max)
        {
            let len = secret.len();
            return Err(Skip::SecretLength { len, max }.reason(Store::TrustKeyOtp));
        }
        Ok(TkotpNew {
            name,
            kind,
            digits: self.digits,
            secret,
        })
    }
}

/// The "HID-HOTP (keystroke)" form: which HOTP account the key types on a
/// short touch (TrustKey Manager's Configure Touch).
#[derive(Default)]
pub struct TkHidHotpDialog {
    pub open: bool,
    /// The chosen account's slot; `None` is "(none)", which clears it.
    pub slot: Option<u8>,
}

impl TkHidHotpDialog {
    /// The form as it opens: on the account HOTP-on-touch names when that
    /// is one of its [`choices`](Self::choices), else on "(none)", so the
    /// list never shows "(none)" while a slot it doesn't offer is held
    /// (Save then clears the setting, as the list says).
    pub(crate) fn opened(rows: &[TkotpRow], touch: Option<TouchAssignments>) -> Self {
        let stored = touch.and_then(|t| t.short_touch);
        let offered = Self::choices(rows).iter().any(|(s, _)| *s == stored);
        TkHidHotpDialog {
            open: true,
            slot: stored.filter(|_| offered),
        }
    }

    /// What the "Short touch types" list offers: "(none)", then each HOTP
    /// account by slot, as TrustKey Manager offers Configure Touch on HOTP
    /// accounts only.
    pub(crate) fn choices(rows: &[TkotpRow]) -> Vec<(Option<u8>, String)> {
        std::iter::once((None, "(none)".to_owned()))
            .chain(
                rows.iter()
                    .filter(|r| r.hotp)
                    .map(|r| (Some(r.slot), r.label())),
            )
            .collect()
    }
}

/// Per-selection state for the TrustKey OTP pane.
#[derive(Default)]
pub struct TkotpState {
    pub rows: Vec<TkotpRow>,
    pub error: Option<String>,
    pub info: Option<String>,
    /// The account list has been read (with the PIN).
    pub loaded: bool,
    /// The key's firmware version, read without the PIN.
    pub firmware: Option<String>,
    /// The PIN box of the locked tab.
    pub pin_input: String,
    /// The PIN the key accepted, held until the tab locks.
    pub pin: Option<Zeroizing<String>>,
    pub add: TkotpAddDialog,
    /// The account a delete is being confirmed for: slot and stored name.
    pub confirm_delete: Option<(u8, String)>,
    /// Configure Touch's assignments, from the last read; `None` when they
    /// couldn't be read (the accounts show all the same).
    pub touch: Option<TouchAssignments>,
    pub hidhotp: TkHidHotpDialog,
    /// The held PIN came from the FIDO2 tab's session, so a refusal of it
    /// locks that tab too.
    pub pin_from_fido: bool,
    /// The window of the last automatic code read that failed (not for the
    /// PIN): no other starts until it ends, so a failing key is asked once
    /// a window, not every frame. `None` after a read that worked.
    pub codes_failed: Option<CodeWindow>,
}

impl TkotpState {
    /// Why "Configure HID-HOTP…" is disabled, for its hover text: the key
    /// holds a touch setting keyroost doesn't know (a write would clear
    /// it), or there is no HOTP account to type and none set to clear.
    pub(crate) fn hidhotp_blocked(&self) -> Option<String> {
        if let Some(slot) = self.touch.and_then(|t| t.key6_unknown) {
            return Some(TrustKeyError::UnknownTouchSetting { slot }.to_string());
        }
        let set = self.touch.is_some_and(|t| t.short_touch.is_some());
        (!set && !self.rows.iter().any(|r| r.hotp)).then(|| "Add an HOTP account first.".to_owned())
    }

    /// The line under the delete question for the account in `slot`: it
    /// says when that account is on HOTP-on-touch. Nothing is cleared with
    /// it: what the key does with that setting when its account goes is not
    /// known yet.
    pub(crate) fn delete_note(&self, slot: u8) -> &'static str {
        if self.touch.is_some_and(|t| t.short_touch == Some(slot)) {
            "It is on HOTP-on-touch. This cannot be undone."
        } else {
            "This cannot be undone."
        }
    }

    /// Whether any row shows a code.
    pub(crate) fn has_codes(&self) -> bool {
        self.rows.iter().any(|r| r.code.is_some())
    }

    /// Drop every shown code, wiping it.
    pub(crate) fn forget_codes(&mut self) {
        for row in &mut self.rows {
            row.forget_code();
        }
    }

    /// Whether a TOTP code is showing: its countdown needs a repaint.
    pub(crate) fn shows_totp_code(&self) -> bool {
        self.rows.iter().any(|r| r.is_totp() && r.code.is_some())
    }

    /// Lock the tab: the PIN and every code are wiped, and so is the list
    /// and the add form (reading either again takes the PIN).
    pub(crate) fn lock(&mut self) {
        self.pin = None;
        self.pin_from_fido = false;
        wipe(&mut self.pin_input);
        self.rows.clear();
        self.touch = None;
        self.loaded = false;
        self.codes_failed = None;
        self.add = TkotpAddDialog::default();
        self.hidhotp = TkHidHotpDialog::default();
        self.confirm_delete = None;
    }

    /// The TOTP slots whose code is due at `now`: none shown yet, or its
    /// window has ended. Never an HOTP slot: reading one may move its
    /// counter on.
    pub(crate) fn totp_rows_due(&self, now: u64) -> Vec<u8> {
        self.rows
            .iter()
            .filter(|r| r.is_totp())
            .filter(|r| r.code.is_none() || r.window.is_none_or(|w| w.expired(now)))
            .map(|r| r.slot)
            .collect()
    }
}

impl TypedSecrets for TkotpState {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let mut out = vec![&mut self.pin_input];
        out.extend(self.add.secrets_mut());
        out
    }
}

// The PIN box is a plain `String` egui edits in place: wipe it when the
// state is replaced (another key selected).
impl Drop for TkotpState {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// A job's failure: from the key, or keyroost's own refusal before a write.
enum JobError {
    Key(TrustKeyError),
    Plain(String),
}

impl From<TrustKeyError> for JobError {
    fn from(e: TrustKeyError) -> Self {
        JobError::Key(e)
    }
}

/// Open the key at `path` and take a PIN token with `pin`.
fn open_unlocked(path: &Path, pin: &str) -> Result<TrustKeySession, TrustKeyError> {
    let mut session = TrustKeySession::open(path)?;
    session.unlock(pin)?;
    Ok(session)
}

/// Codes read in one session: each account's slot, stored name and code.
type ReadCodes = Vec<(u8, String, String)>;

/// What an automatic code read brought back: the time sent, the codes,
/// and the accounts the key gave no code for.
pub(crate) struct CodesRead {
    at: u64,
    codes: ReadCodes,
    skipped: Vec<(u8, TrustKeyError)>,
}

impl CodesRead {
    fn wipe(&mut self) {
        for (_, _, code) in &mut self.codes {
            wipe(code);
        }
        self.codes.clear();
    }
}

/// Whether a code read's failure is about that one account (the key
/// answered it with a status of its own, or an answer keyroost couldn't
/// read), so the other accounts' codes are still read. A refused PIN, and
/// the link or the session failing, are not.
fn skips_account(e: &TrustKeyError) -> bool {
    !drops_pin(e)
        && matches!(
            e,
            TrustKeyError::Ctap(CtapError::StatusCode(_) | CtapError::InvalidResponseShape(_))
        )
}

/// Where the PIN an import into a TrustKey key sends came from: what that
/// key's refusal of it locks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TkPinSource {
    /// Typed in the import dialog: only that field is wiped.
    Typed,
    /// The TrustKey OTP tab's held PIN: the tab locks.
    Tab,
    /// The FIDO2 tab's session PIN: that tab locks when the PIN itself is
    /// refused.
    Fido,
}

/// What a pane read brought back.
struct TkotpLoad {
    firmware: Option<String>,
    /// The accounts and the touch setting; `None` when read without a PIN.
    listed: Option<(Vec<TkotpRow>, Option<TouchAssignments>)>,
}

impl App {
    /// A TrustKey OTP job's success: shown in the pane and written to the
    /// activity log.
    fn tkotp_done(&mut self, msg: String) {
        self.log(Severity::Ok, msg.trim_end_matches('.').to_string());
        self.tkotp.info = Some(msg);
    }

    /// A TrustKey OTP job's failure: shown in the pane and written to the
    /// activity log (once, for an automatic read). A refused PIN is dropped
    /// first ([`drops_pin`]), and when the FIDO2 tab lent it, that tab
    /// locks too.
    pub(crate) fn tkotp_apply_error(&mut self, e: &TrustKeyError, background: bool) {
        if drops_pin(e) {
            let lent = self.tkotp.pin_from_fido;
            self.tkotp.lock();
            if lent && pin_itself_refused(e) {
                self.relock_fido_session();
            }
        }
        self.tkotp_failed_text(error_text(e), background);
    }

    /// The key refused the PIN an import sent (from `source`), or its
    /// signed request: the tab that lent the PIN drops it, as it would
    /// itself. A PIN typed in the import dialog locks no tab (the dialog
    /// wipes its own field).
    pub(crate) fn tkotp_import_refused(
        &mut self,
        source: TkPinSource,
        device: &crate::DeviceId,
        e: &TrustKeyError,
    ) {
        if !drops_pin(e) || self.selected_device.as_ref() != Some(device) {
            return;
        }
        match source {
            TkPinSource::Typed => {}
            TkPinSource::Tab => self.tkotp_apply_error(e, true),
            TkPinSource::Fido => {
                if pin_itself_refused(e) && self.fido_session().is_some() {
                    self.relock_fido_session();
                }
            }
        }
    }

    fn tkotp_failed_text(&mut self, err: String, background: bool) {
        if background {
            self.log_bg_once(Severity::Err, format!("TrustKey OTP: {err}"));
        } else {
            self.log(Severity::Err, format!("TrustKey OTP: {err}"));
        }
        self.tkotp.info = None;
        self.tkotp.error = Some(err);
    }

    fn tkotp_job_failed(&mut self, e: JobError) {
        match e {
            JobError::Key(e) => self.tkotp_apply_error(&e, false),
            JobError::Plain(text) => self.tkotp_failed_text(text, false),
        }
    }

    /// The selected key's FIDO HID path. `Err` when nothing is selected or
    /// the key has none, so no other key is opened.
    fn tkotp_target(&self) -> Result<PathBuf, String> {
        let dev = self
            .selected_device()
            .ok_or_else(|| "no key selected".to_string())?;
        dev.hid_path.clone().ok_or_else(|| NO_HID.to_string())
    }

    /// The selected key's path and the held PIN, or why there are none (in
    /// the pane's error line).
    fn tkotp_path_and_pin(&mut self) -> Option<(PathBuf, Zeroizing<String>)> {
        let path = match self.tkotp_target() {
            Ok(p) => p,
            Err(e) => {
                self.tkotp.error = Some(e);
                return None;
            }
        };
        let Some(pin) = self.tkotp.pin.clone() else {
            self.tkotp.error = Some("Unlock the tab with the key's FIDO2 PIN first.".into());
            return None;
        };
        Some((path, pin))
    }

    /// Read the pane again from scratch. The pane's part of a Refresh.
    pub(crate) fn refresh_tkotp(&mut self) {
        self.tkotp.error = None;
        self.tkotp.codes_failed = None;
        self.load_tkotp_accounts();
    }

    /// Read the key's firmware version and, with the PIN held, its accounts
    /// and then its touch setting (sub 6). The touch read's failure leaves
    /// the setting unknown and the accounts shown, as `keyroostctl trustkey
    /// list` does.
    pub(crate) fn load_tkotp_accounts(&mut self) {
        let pin = self.tkotp.pin.clone();
        self.spawn_tkotp_load(pin, None);
    }

    /// Unlock the tab: the FIDO2 tab's PIN when that tab is unlocked on this
    /// key with one, else the one typed in the box, which empties. The PIN
    /// is held only once the key has accepted it.
    pub(crate) fn unlock_tkotp(&mut self) {
        if self.refuse_if_busy() {
            return;
        }
        let shared = self
            .fido_session()
            .and_then(|s| s.unlock.pin())
            .filter(|pin| !pin.is_empty())
            .cloned();
        let (pin, from_fido) = match shared {
            Some(pin) => (pin, true),
            None => {
                let pin = Zeroizing::new(std::mem::take(&mut self.tkotp.pin_input));
                if pin.is_empty() {
                    self.tkotp.error = Some("Enter the key's FIDO2 PIN.".into());
                    return;
                }
                (pin, false)
            }
        };
        self.tkotp.pin_from_fido = from_fido;
        self.tkotp.codes_failed = None;
        self.spawn_tkotp_load(Some(pin.clone()), Some(pin));
    }

    /// The pane read. `unlocking` is a PIN not held yet, kept once the key
    /// accepts it.
    fn spawn_tkotp_load(
        &mut self,
        pin: Option<Zeroizing<String>>,
        unlocking: Option<Zeroizing<String>>,
    ) {
        self.tkotp.error = None;
        let path = match self.tkotp_target() {
            Ok(p) => p,
            Err(e) => {
                self.tkotp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        let is_unlock = unlocking.is_some();
        let label = if pin.is_some() {
            "Reading TrustKey OTP accounts\u{2026}"
        } else {
            "Reading TrustKey OTP\u{2026}"
        };
        let queued = self.spawn_job(label, move || {
            let result = (|| -> Result<TkotpLoad, TrustKeyError> {
                let mut session = TrustKeySession::open(&path)?;
                let firmware = session.firmware_version().ok();
                let Some(pin) = pin else {
                    return Ok(TkotpLoad {
                        firmware,
                        listed: None,
                    });
                };
                session.unlock(&pin)?;
                let listing = session.list()?;
                // Shown without the touch setting when that read fails.
                let touch = session.touch().ok();
                Ok(TkotpLoad {
                    firmware,
                    listed: Some((
                        listing
                            .accounts
                            .iter()
                            .map(TkotpRow::from_account)
                            .collect(),
                        touch,
                    )),
                })
            })();
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    return; // another key was selected mid-read; the PIN drops here
                }
                match result {
                    Ok(load) => {
                        if load.firmware.is_some() {
                            app.tkotp.firmware = load.firmware;
                        }
                        if let Some((mut rows, touch)) = load.listed {
                            // A code already showing stays with its account;
                            // the rows it leaves behind wipe what they hold.
                            for row in &mut rows {
                                if let Some(old) = app
                                    .tkotp
                                    .rows
                                    .iter_mut()
                                    .find(|o| o.slot == row.slot && o.stored == row.stored)
                                {
                                    row.code = old.code.take();
                                    row.window = old.window.take();
                                }
                            }
                            app.tkotp.rows = rows;
                            app.tkotp.touch = touch;
                            app.tkotp.loaded = true;
                            app.tkotp.error = None;
                            if let Some(pin) = unlocking {
                                app.tkotp.pin = Some(pin);
                            }
                        }
                    }
                    Err(e) => {
                        let background = unlocking.is_none();
                        app.tkotp_apply_error(&e, background);
                    }
                }
            })
        });
        if !queued && is_unlock {
            // The job dropped (and wiped) the PIN it took: nothing typed
            // waits for a retry.
            self.tkotp.error = Some("The unlock couldn't start; enter the PIN again.".into());
        }
    }

    /// The TOTP codes the tab reads on its own now: those due
    /// ([`TkotpState::totp_rows_due`]) while the list is read with a held
    /// PIN and the last automatic read didn't fail. Empty otherwise, so a
    /// dropped PIN is never sent again unasked.
    pub(crate) fn tkotp_codes_due(&self, now: u64) -> Vec<u8> {
        let waiting = self.tkotp.codes_failed.is_some_and(|w| !w.expired(now));
        if self.tkotp.pin.is_none() || !self.tkotp.loaded || waiting {
            return Vec::new();
        }
        self.tkotp.totp_rows_due(now)
    }

    /// Read every TOTP code that is due, all for one time, in one session.
    pub(crate) fn refresh_tkotp_codes(&mut self) {
        let due = self.tkotp_codes_due(unix_now());
        if due.is_empty() {
            return;
        }
        let Some((path, pin)) = self.tkotp_path_and_pin() else {
            return;
        };
        let reads: Vec<(u8, String, u8)> = self
            .tkotp
            .rows
            .iter()
            .filter(|r| due.contains(&r.slot))
            .map(|r| (r.slot, r.stored.clone(), r.digits))
            .collect();
        let for_device = self.selected_device.clone();
        // Not queued while another job runs: tried again on a later frame.
        self.spawn_job("Reading TrustKey OTP codes\u{2026}", move || {
            // The key computes each code for the time sent; that time is
            // also the start of the codes' window.
            // An account the key won't compute is skipped; the PIN, the
            // session or the link failing stops the batch.
            let result = (|| -> Result<CodesRead, TrustKeyError> {
                let mut session = open_unlocked(&path, &pin)?;
                let at = unix_now();
                let mut read = CodesRead {
                    at,
                    codes: Vec::new(),
                    skipped: Vec::new(),
                };
                for (slot, stored, digits) in reads {
                    match session.calculate_at(slot, at, digits) {
                        Ok(code) => read.codes.push((slot, stored, code)),
                        Err(e) if skips_account(&e) => read.skipped.push((slot, e)),
                        Err(e) => {
                            read.wipe();
                            return Err(e);
                        }
                    }
                }
                Ok(read)
            })();
            drop(pin);
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    if let Ok(mut read) = result {
                        read.wipe();
                    }
                    return;
                }
                match result {
                    Ok(read) => app.tkotp_codes_read(read),
                    Err(e) => app.tkotp_codes_read_failed(&e, unix_now()),
                }
            })
        });
    }

    /// An automatic code read's codes: each in its row, with the window of
    /// the time sent. An account the key wouldn't compute stays at "—",
    /// and is tried again once that window ends (one try a window).
    pub(crate) fn tkotp_codes_read(&mut self, read: CodesRead) {
        let CodesRead { at, codes, skipped } = read;
        let window = CodeWindow::for_time(at, u64::from(tk::CONFIRMED_PERIOD));
        self.tkotp_set_codes(codes, Some(window));
        match skipped.first() {
            None => self.tkotp.codes_failed = None,
            Some((slot, e)) => {
                self.tkotp.codes_failed = Some(window);
                let label = self
                    .tkotp
                    .rows
                    .iter()
                    .find(|r| r.slot == *slot)
                    .map_or_else(|| format!("slot {slot}"), TkotpRow::label);
                self.tkotp_failed_text(
                    format!("the key gave no code for {label:?}: {}", error_text(e)),
                    true,
                );
            }
        }
    }

    /// An automatic code read failed at `now`. A refused PIN is dropped at
    /// once ([`Self::tkotp_apply_error`]); any other failure is tried again
    /// once the current window ends, not before, as the On-device OTP tab
    /// does.
    pub(crate) fn tkotp_codes_read_failed(&mut self, e: &TrustKeyError, now: u64) {
        self.tkotp_apply_error(e, true);
        if self.tkotp.pin.is_some() {
            self.tkotp.codes_failed =
                Some(CodeWindow::for_time(now, u64::from(tk::CONFIRMED_PERIOD)));
        }
    }

    /// Put the codes read into their rows (`window` for every one: `None`
    /// for HOTP). A code whose account is gone from the list is wiped.
    fn tkotp_set_codes(&mut self, codes: ReadCodes, window: Option<CodeWindow>) {
        for (slot, stored, mut code) in codes {
            match self
                .tkotp
                .rows
                .iter_mut()
                .find(|r| r.slot == slot && r.stored == stored)
            {
                Some(row) => {
                    row.forget_code();
                    row.code = Some(code);
                    row.window = if row.hotp { None } else { window };
                }
                None => wipe(&mut code),
            }
        }
    }

    /// Read one HOTP account's code. Only on its button: the key may move
    /// the counter on with each read.
    pub(crate) fn read_tkotp_code(&mut self, slot: u8) {
        self.tkotp.error = None;
        self.tkotp.info = None;
        let Some(row) = self.tkotp.rows.iter().find(|r| r.slot == slot) else {
            return;
        };
        let (stored, digits, hotp) = (row.stored.clone(), row.digits, row.hotp);
        let Some((path, pin)) = self.tkotp_path_and_pin() else {
            return;
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Reading code\u{2026}", move || {
            let result = (|| -> Result<(u64, String), TrustKeyError> {
                let mut session = open_unlocked(&path, &pin)?;
                let at = unix_now();
                Ok((at, session.calculate_at(slot, at, digits)?))
            })();
            drop(pin);
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    app.log_moved_on(
                        for_device.as_ref(),
                        "reading a TrustKey OTP code",
                        &result.as_ref().map(|_| ()).map_err(error_text),
                    );
                    if let Ok((_, mut code)) = result {
                        wipe(&mut code);
                    }
                    return;
                }
                match result {
                    Ok((at, code)) => {
                        let window = (!hotp)
                            .then(|| CodeWindow::for_time(at, u64::from(tk::CONFIRMED_PERIOD)));
                        app.tkotp_set_codes(vec![(slot, stored, code)], window);
                    }
                    Err(e) => app.tkotp_apply_error(&e, false),
                }
            })
        });
    }

    /// Store the account the add form describes, in the lowest free slot.
    /// The form stays open until the key has stored it.
    pub(crate) fn provision_tkotp(&mut self) {
        self.tkotp.error = None;
        self.tkotp.info = None;
        let new = match self.tkotp.add.validate(&self.tkotp.rows) {
            Ok(n) => n,
            Err(e) => {
                self.tkotp.error = Some(e);
                return;
            }
        };
        let Some((path, pin)) = self.tkotp_path_and_pin() else {
            return;
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Adding account\u{2026}", move || {
            let result = (|| -> Result<u8, JobError> {
                let mut session = open_unlocked(&path, &pin)?;
                // What the key holds now, not what the list showed.
                let listing = session.list()?;
                if let Some(refusal) =
                    add_refusal(listing.accounts.iter().map(|a| a.name.as_str()), &new.name)
                {
                    return Err(JobError::Plain(refusal));
                }
                let capacity = listing.capacity.unwrap_or(tk::SLOTS_SEEN);
                let slot = tk::first_free_slot(&listing.accounts, capacity)
                    .ok_or(TrustKeyError::NoFreeSlot { capacity })?;
                session.add(&tk::NewAccount {
                    slot,
                    name: &new.name,
                    kind: new.kind,
                    digits: new.digits,
                    secret: &new.secret,
                })?;
                Ok(slot)
            })();
            drop(pin);
            drop(new);
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    app.log_moved_on(
                        for_device.as_ref(),
                        "adding a TrustKey OTP account",
                        &result.map(|_| ()).map_err(|e| match e {
                            JobError::Key(e) => error_text(&e),
                            JobError::Plain(t) => t,
                        }),
                    );
                    return;
                }
                match result {
                    Ok(slot) => {
                        app.tkotp.add = TkotpAddDialog::default();
                        app.tkotp_done(format!("Account added (slot {slot})."));
                        app.load_tkotp_accounts();
                    }
                    Err(e) => app.tkotp_job_failed(e),
                }
            })
        });
    }

    /// Delete the account in `slot`, once the key still holds `stored`
    /// there.
    pub(crate) fn delete_tkotp_account(&mut self, slot: u8, stored: String) {
        self.tkotp.error = None;
        self.tkotp.info = None;
        let Some((path, pin)) = self.tkotp_path_and_pin() else {
            return;
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Deleting account\u{2026}", move || {
            let result = (|| -> Result<(), JobError> {
                let mut session = open_unlocked(&path, &pin)?;
                // A slot that no longer holds that name is refused before
                // anything is sent, as `keyroostctl trustkey delete` does.
                let listing = session.list()?;
                if !listing
                    .accounts
                    .iter()
                    .any(|a| a.slot == slot && a.name == stored)
                {
                    return Err(JobError::Plain(format!(
                        "no TrustKey OTP account {stored:?} in slot {slot}; nothing was deleted"
                    )));
                }
                Ok(session.delete(slot)?)
            })();
            drop(pin);
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    app.log_moved_on(
                        for_device.as_ref(),
                        "deleting a TrustKey OTP account",
                        &result.map_err(|e| match e {
                            JobError::Key(e) => error_text(&e),
                            JobError::Plain(t) => t,
                        }),
                    );
                    return;
                }
                match result {
                    Ok(()) => app.tkotp_done("Account deleted.".into()),
                    Err(e) => app.tkotp_job_failed(e),
                }
                // Either way the list is read again: it shows what the key
                // holds now.
                app.load_tkotp_accounts();
            })
        });
    }

    /// Set (`Some(slot)`, an HOTP account) or clear (`None`) the account the
    /// key types on a short touch. The session reads the touch setting
    /// first and writes nothing when it holds one keyroost doesn't know.
    pub(crate) fn set_tkotp_touch(&mut self, slot: Option<u8>) {
        self.tkotp.error = None;
        self.tkotp.info = None;
        let Some((path, pin)) = self.tkotp_path_and_pin() else {
            return;
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Setting touch HOTP\u{2026}", move || {
            let result = (|| -> Result<(), JobError> {
                let mut session = open_unlocked(&path, &pin)?;
                if let Some(slot) = slot {
                    let listing = session.list()?;
                    match listing.accounts.iter().find(|a| a.slot == slot) {
                        Some(a) if a.kind == OtpKind::Hotp => {}
                        Some(a) => {
                            return Err(JobError::Plain(format!(
                                "HOTP-on-touch takes an HOTP account; {:?} isn't one",
                                a.name
                            )))
                        }
                        None => {
                            return Err(JobError::Plain(format!(
                                "slot {slot} holds no account on the key now; nothing was changed"
                            )))
                        }
                    }
                }
                Ok(session.set_short_touch(slot)?)
            })();
            drop(pin);
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    app.log_moved_on(
                        for_device.as_ref(),
                        "setting TrustKey touch HOTP",
                        &result.map_err(|e| match e {
                            JobError::Key(e) => error_text(&e),
                            JobError::Plain(t) => t,
                        }),
                    );
                    return;
                }
                match result {
                    Ok(()) => {
                        app.tkotp.hidhotp = TkHidHotpDialog::default();
                        app.tkotp_done(
                            if slot.is_some() {
                                "Touch HOTP configured."
                            } else {
                                "Touch HOTP cleared."
                            }
                            .into(),
                        );
                    }
                    Err(e) => app.tkotp_job_failed(e),
                }
                app.load_tkotp_accounts();
            })
        });
    }

    /// Lock the tab now ("Lock now").
    pub(crate) fn lock_tkotp(&mut self) {
        self.tkotp.lock();
        self.tkotp.error = None;
        self.tkotp.info =
            Some("Locked. Unlock with the key's FIDO2 PIN to see the accounts.".into());
    }

    /// Fill the add form from a scanned otpauth QR, refusing what the key
    /// isn't confirmed to take (in the CLI's words), as the import does.
    #[cfg(any(feature = "qr", test))]
    pub(crate) fn tkotp_apply_scan(&mut self, secret: String, parsed: &keyroost_import::OtpAuth) {
        let mut secret = secret;
        let hash = match parsed.algorithm {
            keyroost_proto::commands::HmacAlgo::Sha1 => HashAlg::Sha1,
            keyroost_proto::commands::HmacAlgo::Sha256 => HashAlg::Sha256,
        };
        let period = match parsed.time_step {
            keyroost_proto::commands::TimeStep::Seconds30 => 30,
            keyroost_proto::commands::TimeStep::Seconds60 => 60,
        };
        if let Some(refusal) = trustkey_refusal(hash, parsed.digits as u8, Some(period)) {
            wipe(&mut secret);
            self.tkotp.info = None;
            self.tkotp.error = Some(refusal);
            return;
        }
        self.tkotp.error = None;
        self.tkotp.add.secret = secret;
        if let Some(issuer) = &parsed.issuer {
            self.tkotp.add.issuer = issuer.clone();
        }
        if let Some(account) = &parsed.account {
            self.tkotp.add.account = account.clone();
        }
        self.tkotp.add.digits = parsed.digits as u8;
        self.tkotp.add.totp = true; // otpauth://totp
    }

    /// Fill the add form from a QR on the screen.
    #[cfg(feature = "qr")]
    pub(crate) fn tkotp_scan_qr(&mut self) {
        match self.scan_qr_parsed() {
            Ok((secret, parsed)) => self.tkotp_apply_scan(secret, &parsed),
            Err(e) => self.log(Severity::Err, format!("scan QR: {e}")),
        }
    }

    /// Drop TOTP codes whose time window has ended.
    fn tkotp_expire_codes(&mut self, now: u64) {
        for row in &mut self.tkotp.rows {
            if row.code_expired(now) {
                row.forget_code();
            }
        }
    }

    pub(crate) fn cap_tkotp(&mut self, ui: &mut egui::Ui, p: &Palette) {
        // Non-admin Windows: the FIDO HID interface is closed to keyroost,
        // as on the FIDO2 tab.
        #[cfg(windows)]
        if self.fido_non_admin() {
            self.fido2_non_admin_card(ui, p);
            return;
        }
        let waiting = self.waiting_for().map(str::to_owned);
        // Read the firmware (and, unlocked, the list) once per selection; a
        // hard error won't auto-retry.
        if !self.tkotp_tried && !self.busy() && self.tkotp.error.is_none() {
            self.tkotp_tried = true;
            self.load_tkotp_accounts();
        }
        let now = unix_now();
        self.tkotp_expire_codes(now);
        // TOTP codes come as their window turns, with no button.
        if !self.busy() && !self.tkotp_codes_due(now).is_empty() {
            self.refresh_tkotp_codes();
        }
        let unlocked = self.tkotp.pin.is_some();

        let mut open_hidhotp = false;
        let mut lock = false;
        let blocked = self.tkotp.hidhotp_blocked();
        let help_active = self.help_open == Some("trustkey");
        let buttons = [
            crate::HeadButton {
                label: "+ Add account",
                kind: BtnKind::Primary,
                enabled: unlocked,
            },
            crate::HeadButton {
                label: "Import file\u{2026}",
                kind: BtnKind::Default,
                enabled: unlocked,
            },
        ];
        let (dot, chosen) = {
            let mut menu = |ui: &mut egui::Ui| {
                ui.set_min_width(180.0);
                // Configure HID-HOTP — disabled, with the reason, as the
                // Token2 OTP tab does.
                ui.add_enabled_ui(blocked.is_none(), |ui| {
                    let r = ui.selectable_label(false, "Configure HID-HOTP\u{2026}");
                    let r = match &blocked {
                        Some(why) => r.on_disabled_hover_text(why),
                        None => r,
                    };
                    if r.clicked() {
                        open_hidhotp = true;
                    }
                });
                ui.separator();
                if ui.selectable_label(false, "Lock now").clicked() {
                    lock = true;
                }
            };
            crate::pane_head(
                ui,
                p,
                "TrustKey OTP",
                help_active,
                &buttons,
                "tkotp_more_menu",
                if unlocked { Some(&mut menu) } else { None },
            )
        };
        if let Some(r) = dot {
            self.on_help_dot(ui, &r, "trustkey");
        }
        match chosen {
            Some(0) if unlocked => {
                // TkotpAddDialog has a Drop impl (wipes the typed seed), so
                // `..Default` struct-update isn't allowed.
                let mut dlg = TkotpAddDialog::default();
                dlg.open = true;
                self.tkotp.add = dlg;
                self.secret_reveal.insert("tkotp-add-secret", false);
            }
            Some(1) if unlocked => {
                if let Some(id) = self.selected_device.clone() {
                    self.import_pick_file(crate::import_flow::Origin::View(
                        crate::import_flow::DestKey {
                            device: id,
                            store: crate::import_flow::StoreKind::TrustKeyOtp,
                        },
                    ));
                }
            }
            _ => {}
        }
        if open_hidhotp {
            self.tkotp.hidhotp = TkHidHotpDialog::opened(&self.tkotp.rows, self.tkotp.touch);
        }
        if lock {
            self.lock_tkotp();
        }

        // The details line: the firmware, and the key's own serial (shown
        // only; the key is known by its USB serial).
        let mut bits: Vec<String> = Vec::new();
        if let Some(fw) = &self.tkotp.firmware {
            bits.push(format!("firmware {fw}"));
        }
        if let Some(serial) = self.selected_device().and_then(|d| d.key_serial.clone()) {
            bits.push(format!("key serial {serial}"));
        }
        if unlocked && self.tkotp.loaded && self.tkotp.touch.is_none() {
            bits.push("HOTP-on-touch: (unavailable)".to_owned());
        }
        if !bits.is_empty() {
            ui.label(
                egui::RichText::new(bits.join("  \u{00b7}  "))
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
        }
        ui.add_space(12.0);

        if let Some(info) = &self.tkotp.info {
            ui.colored_label(p.ok, info);
            ui.add_space(6.0);
        }
        if let Some(err) = &self.tkotp.error {
            ui.colored_label(p.err, err);
            ui.add_space(6.0);
        }

        if !unlocked {
            self.render_tkotp_unlock(ui, p, waiting.as_deref());
            return;
        }

        self.render_tkotp_add_form(ui, p);
        self.render_tkotp_hidhotp_form(ui, p);
        self.render_tkotp_delete_confirm(ui, p);

        if !self.tkotp.loaded {
            ui.label(
                egui::RichText::new("Reading accounts\u{2026}")
                    .font(theme::f_reg(13.0))
                    .color(p.txt3),
            );
            return;
        }
        if self.tkotp.rows.is_empty() {
            if self.tkotp.error.is_none() {
                ui.label(
                    egui::RichText::new("No OTP accounts on this key.")
                        .font(theme::f_reg(13.0))
                        .color(p.txt3),
                );
            }
            return;
        }

        let mut copy: Option<(String, String)> = None;
        let copied = self.copied.as_ref().map(|(k, _)| k.clone());
        let mut delete: Option<(u8, String)> = None;
        let mut read: Option<u8> = None;
        let mut wait_help: Option<egui::Response> = None;
        let wait_help_open = self.help_open == Some(crate::CODE_WAIT_HELP);
        let touch = self.tkotp.touch;
        // The filter only picks which rows draw: every click below names the
        // row it was drawn for, and the codes' expiry and the due reads
        // (above) keep reading every row.
        let needle = crate::list_filter::Needle::new(&self.list_filters.tkotp);
        // It matches the label as drawn, `Issuer:account`, so typing what is
        // on screen (`bank:c`) finds the row.
        let visible: Vec<&TkotpRow> = self
            .tkotp
            .rows
            .iter()
            .filter(|row| needle.matches(&[&row.label()]))
            .collect();
        let id = self.list_filters.box_id("tkotp");
        crate::list_filter::filter_bar(
            ui,
            p,
            &mut self.list_filters.tkotp,
            id,
            "Filter accounts\u{2026}",
            visible.len(),
            self.tkotp.rows.len(),
        );
        theme::card_frame(p).show(ui, |ui| {
            if visible.is_empty() {
                crate::list_filter::no_matches(ui, p);
            }
            let n = visible.len();
            for (i, row) in visible.iter().enumerate() {
                theme::split_row(
                    ui,
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                egui::RichText::new(row.label())
                                    .font(theme::f_sb(13.5))
                                    .color(p.txt),
                            );
                            if touch.is_some_and(|t| t.short_touch == Some(row.slot)) {
                                theme::pill(ui, "HID-HOTP", p.txt2, p.raised2);
                            }
                        });
                        let mut meta = row.meta();
                        if touch.is_some_and(|t| t.key6_unknown == Some(row.slot)) {
                            meta.push_str("  \u{00b7} touch setting unknown to keyroost");
                        }
                        ui.label(
                            egui::RichText::new(meta)
                                .font(theme::f_reg(12.0))
                                .color(p.txt3),
                        );
                    },
                    |ui| {
                        // Reading order, left to right: the code (or the
                        // way to read it), its countdown, copy, then
                        // delete; the same pieces, sizes and gaps as the
                        // Authenticator rows.
                        match &row.code {
                            Some(code) => {
                                let copy_key = tkotp_copy_key(row.slot, &row.stored);
                                let is_copied = copied.as_ref().is_some_and(|k| k == &copy_key);
                                let countdown =
                                    row.window.map(|w| crate::totp_countdown(p, now, &w));
                                let code_color = countdown
                                    .as_ref()
                                    .map_or_else(|| crate::code_row_color(p, None), |c| c.color);
                                crate::code_row_code(ui, code, code_color);
                                ui.add_space(crate::CODE_ROW_CODE_GAP);
                                if let Some(c) = &countdown {
                                    let dot = crate::code_row_totp_countdown(
                                        ui,
                                        p,
                                        c,
                                        Some(wait_help_open),
                                    );
                                    crate::keep_wait_help(&mut wait_help, dot);
                                }
                                ui.add_space(crate::CODE_ROW_COPY_GAP);
                                if crate::code_row_copy(ui, p, is_copied) {
                                    copy = Some((copy_key, code.clone()));
                                }
                                // An HOTP code is used once: offer the next.
                                if row.hotp {
                                    ui.add_space(crate::CODE_ROW_DELETE_GAP);
                                    if theme::key_button(
                                        ui,
                                        p,
                                        BtnKind::Ghost,
                                        "Next code",
                                        waiting.as_deref(),
                                    )
                                    .on_hover_text(HOTP_NEXT_HOVER)
                                    .clicked()
                                    {
                                        read = Some(row.slot);
                                    }
                                }
                            }
                            None if row.hotp => {
                                if theme::key_button(
                                    ui,
                                    p,
                                    BtnKind::Ghost,
                                    "Read code",
                                    waiting.as_deref(),
                                )
                                .on_hover_text(HOTP_READ_HOVER)
                                .clicked()
                                {
                                    read = Some(row.slot);
                                }
                            }
                            // A TOTP code is read on its own; one of a type
                            // keyroost doesn't know is never read.
                            None => {
                                ui.label(
                                    egui::RichText::new("\u{2014}")
                                        .font(theme::f_reg(13.0))
                                        .color(p.txt3),
                                );
                            }
                        }
                        ui.add_space(crate::CODE_ROW_DELETE_GAP);
                        if crate::code_row_delete(ui, p) {
                            delete = Some((row.slot, row.stored.clone()));
                        }
                    },
                );
                if i + 1 < n {
                    ui.add_space(5.0);
                    let y = ui.cursor().top();
                    ui.painter().hline(
                        ui.max_rect().x_range(),
                        y,
                        egui::Stroke::new(1.0, p.line_soft),
                    );
                    ui.add_space(5.0);
                }
            }
        });

        if let Some(r) = &wait_help {
            self.on_help_dot(ui, r, crate::CODE_WAIT_HELP);
        }
        if let Some((key, code)) = copy {
            self.copied = Some((key, crate::now_secs_f64() + 1.2));
            self.copy_secret(ui.ctx(), code);
        }
        if let Some(target) = delete {
            self.tkotp.confirm_delete = Some(target);
        }
        if let Some(slot) = read {
            self.read_tkotp_code(slot);
        }
    }

    /// The locked tab: the FIDO2 tab's PIN when that tab holds one for this
    /// key, else a PIN box.
    fn render_tkotp_unlock(&mut self, ui: &mut egui::Ui, p: &Palette, waiting: Option<&str>) {
        let shared = self
            .fido_session()
            .and_then(|s| s.unlock.pin())
            .is_some_and(|pin| !pin.is_empty());
        let mut unlock = false;
        theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new("Unlock TrustKey OTP")
                    .font(theme::f_sb(14.5))
                    .color(p.txt),
            );
            ui.add_space(8.0);
            if shared {
                ui.label(
                    egui::RichText::new(
                        "Uses the key's FIDO2 PIN \u{2014} already unlocked on the FIDO2 tab.",
                    )
                    .font(theme::f_reg(13.0))
                    .color(p.txt2),
                );
                ui.add_space(8.0);
                unlock = theme::key_button(ui, p, BtnKind::Primary, "Unlock", waiting).clicked();
            } else {
                ui.horizontal(|ui| {
                    let resp = crate::secret_text::SecretEdit::singleline(
                        &mut self.tkotp.pin_input,
                        crate::secret_id("tkotp-unlock-pin"),
                    )
                    .style(|e| {
                        e.margin(theme::TEXT_EDIT_MARGIN)
                            .align(egui::Align2::LEFT_CENTER)
                            .hint_text("FIDO2 PIN")
                    })
                    .sized([220.0, 32.0])
                    .show_with_eye(ui, p);
                    let submit =
                        theme::key_button(ui, p, BtnKind::Primary, "Unlock", waiting).clicked();
                    if submit
                        || (resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                    {
                        unlock = true;
                    }
                });
            }
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "The key lists its accounts, gives codes and takes changes only with its \
                     FIDO2 PIN.",
                )
                .font(theme::f_reg(11.5))
                .color(p.txt3),
            );
        });
        if unlock {
            self.unlock_tkotp();
        }
    }

    /// The add-account form, shown inline when `add.open`.
    fn render_tkotp_add_form(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.tkotp.add.open {
            return;
        }
        let mut submit = false;
        let mut cancel = false;
        let card = theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new("Add OTP account")
                    .font(theme::f_sb(13.5))
                    .color(p.txt),
            );
            ui.add_space(8.0);
            egui::Grid::new("tkotp_add_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    // A narrow window must not break a label mid-word; the
                    // fields take the squeeze instead.
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    ui.label("Issuer / app");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tkotp.add.issuer)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Account");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.tkotp.add.account)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Secret (Base32)");
                    {
                        let mut rev = self
                            .secret_reveal
                            .get("tkotp-add-secret")
                            .copied()
                            .unwrap_or(false);
                        let w = (ui.available_width() - 34.0).clamp(80.0, 260.0);
                        crate::secret_edit(
                            ui,
                            p,
                            &mut self.tkotp.add.secret,
                            &mut rev,
                            "",
                            w,
                            crate::secret_id("tkotp-add-secret"),
                        );
                        self.secret_reveal.insert("tkotp-add-secret", rev);
                    }
                    ui.end_row();

                    #[cfg(feature = "qr")]
                    {
                        ui.label("");
                        if crate::scan_qr_button(ui, p) {
                            self.tkotp_scan_qr();
                        }
                        ui.end_row();
                    }

                    ui.label("Type");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.tkotp.add.totp, true, "TOTP");
                        ui.selectable_value(&mut self.tkotp.add.totp, false, "HOTP");
                    });
                    ui.end_row();

                    ui.label("Digits");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.tkotp.add.digits, 6, "6");
                        ui.selectable_value(&mut self.tkotp.add.digits, 7, "7");
                        ui.selectable_value(&mut self.tkotp.add.digits, 8, "8");
                    });
                    ui.end_row();
                });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new(CONFIRMED_SETTINGS)
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if theme::key_button(ui, p, BtnKind::Primary, "Add", waiting.as_deref()).clicked() {
                    submit = true;
                }
                ui.add_space(6.0);
                if theme::button(ui, p, BtnKind::Default, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= self.esc_closes_form(ui.ctx(), card.response.rect);
        ui.add_space(10.0);
        if submit {
            self.provision_tkotp();
        } else if cancel {
            self.tkotp.add = TkotpAddDialog::default();
        }
    }

    /// The "HID-HOTP (keystroke)" form, shown inline when `hidhotp.open`.
    fn render_tkotp_hidhotp_form(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.tkotp.hidhotp.open {
            return;
        }
        let choices = TkHidHotpDialog::choices(&self.tkotp.rows);
        let mut submit = false;
        let mut cancel = false;
        let card = theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("HID-HOTP (keystroke)")
                        .font(theme::f_sb(13.5))
                        .color(p.txt),
                );
                ui.add_space(6.0);
                self.help_dot(ui, p, "trustkey-touch-hotp");
            });
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(HIDHOTP_NOTE)
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
            ui.add_space(8.0);
            let selected = choices
                .iter()
                .find(|(s, _)| *s == self.tkotp.hidhotp.slot)
                .map_or_else(|| "(none)".to_owned(), |(_, l)| l.clone());
            ui.horizontal(|ui| {
                ui.label("Short touch types");
                egui::ComboBox::from_id_salt("tkotp-short-touch")
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        for (slot, label) in &choices {
                            ui.selectable_value(&mut self.tkotp.hidhotp.slot, *slot, label);
                        }
                    });
            });
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if theme::key_button(ui, p, BtnKind::Primary, "Save", waiting.as_deref()).clicked()
                {
                    submit = true;
                }
                ui.add_space(6.0);
                if theme::button(ui, p, BtnKind::Default, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= self.esc_closes_form(ui.ctx(), card.response.rect);
        ui.add_space(10.0);
        if submit {
            if self.refuse_if_busy() {
                return;
            }
            let slot = self.tkotp.hidhotp.slot;
            self.set_tkotp_touch(slot);
        } else if cancel {
            self.tkotp.hidhotp = TkHidHotpDialog::default();
        }
    }

    /// The delete confirmation, shown inline while one is pending.
    fn render_tkotp_delete_confirm(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        let Some((slot, stored)) = self.tkotp.confirm_delete.clone() else {
            return;
        };
        let label = self
            .tkotp
            .rows
            .iter()
            .find(|r| r.slot == slot && r.stored == stored)
            .map_or_else(|| stored.clone(), TkotpRow::label);
        let mut confirm = false;
        let mut cancel = false;
        theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.colored_label(p.err, format!("Delete OTP account \"{label}\"?"));
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(self.tkotp.delete_note(slot))
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if theme::key_button(ui, p, BtnKind::Danger, "Delete", waiting.as_deref()).clicked()
                {
                    confirm = true;
                }
                ui.add_space(6.0);
                if theme::button(ui, p, BtnKind::Default, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        ui.add_space(10.0);
        if confirm {
            // Refused while a job runs, before the confirmation is taken: it
            // stays for the next try.
            if self.refuse_if_busy() {
                return;
            }
            self.tkotp.confirm_delete = None;
            self.delete_tkotp_account(slot, stored);
        } else if cancel {
            self.tkotp.confirm_delete = None;
        }
    }
}

/// The key a copied TrustKey OTP code's check is shown under: apart from
/// the other code tabs' rows, so a same-named account there shows no check.
fn tkotp_copy_key(slot: u8, stored: &str) -> String {
    format!("tkotp\u{1f}{slot}\u{1f}{stored}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list_filter::test_support::{
        click_at, ctx, has, palette, settle, x_icon_beside, PAGE,
    };

    /// The HOTP buttons say what keyroost asks for, with no claim about the
    /// key's counter; the touch texts name the vendor's feature plainly.
    #[test]
    fn hotp_and_touch_texts_say_what_happens() {
        for text in [HOTP_NEXT_HOVER, HOTP_READ_HOVER] {
            assert!(text.starts_with("Ask the key for"), "{text}");
            assert!(!text.contains("counter"), "{text}");
        }
        let help = crate::ui::help::help("trustkey-touch-hotp").expect("topic");
        for text in [HIDHOTP_NOTE, help.body] {
            assert!(text.starts_with("A short touch types"), "{text}");
            assert!(text.contains("Configure Touch"), "{text}");
            assert!(!text.contains("confirmed"), "{text}");
        }
    }

    fn account(slot: u8, name: &str, kind: OtpKind, digits: u8) -> Account {
        Account {
            slot,
            name: name.into(),
            kind,
            algorithm: tk::ALG_SHA1,
            period: Some(30),
            digits,
        }
    }

    fn row(slot: u8, name: &str, kind: OtpKind) -> TkotpRow {
        TkotpRow::from_account(&account(slot, name, kind, 6))
    }

    fn form(issuer: &str, account: &str, secret: &str) -> TkotpAddDialog {
        let mut d = TkotpAddDialog::default();
        d.issuer = issuer.into();
        d.account = account.into();
        d.secret = secret.into();
        d
    }

    #[test]
    fn a_row_reads_app_and_account_from_the_stored_name() {
        let r = TkotpRow::from_account(&account(0, "GitHub:me", OtpKind::Totp, 7));
        assert_eq!((r.app.as_str(), r.account.as_str()), ("GitHub", "me"));
        assert_eq!(r.label(), "GitHub:me");
        assert_eq!(r.type_str(), "TOTP");
        assert_eq!(r.digits, 7);
        assert_eq!(r.period, 30);
        assert_eq!(
            r.meta(),
            "TOTP/SHA1  \u{00b7} 30s  \u{00b7} 7 digits  \u{00b7} slot 0"
        );

        // A name TrustKey Manager wrote has no app part.
        let r = row(1, "TOTP Test", OtpKind::Hotp);
        assert_eq!((r.app.as_str(), r.account.as_str()), ("", "TOTP Test"));
        assert_eq!(r.label(), "TOTP Test");
        assert_eq!(r.type_str(), "HOTP");
        assert_eq!((r.hotp, r.period), (true, 0));

        // A type keyroost doesn't know is never read as TOTP.
        let r = row(2, "x", OtpKind::Other(9));
        assert!(!r.is_totp() && !r.hotp);
        assert!(r.meta().starts_with("type 9/SHA1"));
    }

    #[test]
    fn the_hidhotp_form_offers_only_hotp_accounts() {
        let rows = vec![
            row(0, "GitHub:me", OtpKind::Totp),
            row(1, "HOTP Test", OtpKind::Hotp),
            row(2, "Bank:me", OtpKind::Hotp),
        ];
        let choices = TkHidHotpDialog::choices(&rows);
        assert_eq!(
            choices.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![None, Some(1), Some(2)]
        );
        assert_eq!(choices[0].1, "(none)");
        assert_eq!(choices[2].1, "Bank:me");
    }

    #[test]
    fn an_unknown_touch_setting_disables_hidhotp_with_its_reason() {
        let mut state = TkotpState::default();
        state.rows = vec![row(1, "HOTP Test", OtpKind::Hotp)];
        state.touch = Some(TouchAssignments {
            short_touch: None,
            key6_unknown: Some(1),
        });
        let why = state.hidhotp_blocked().expect("blocked");
        assert!(why.contains("doesn't know yet"), "{why}");

        // No HOTP account to type, and none set to clear.
        let mut state = TkotpState::default();
        state.rows = vec![row(0, "GitHub:me", OtpKind::Totp)];
        state.touch = Some(TouchAssignments::default());
        assert_eq!(
            state.hidhotp_blocked().as_deref(),
            Some("Add an HOTP account first.")
        );
        // An HOTP account: offered.
        state.rows.push(row(1, "HOTP Test", OtpKind::Hotp));
        assert_eq!(state.hidhotp_blocked(), None);
        // An unread touch setting doesn't block: the session reads it first.
        state.touch = None;
        assert_eq!(state.hidhotp_blocked(), None);
    }

    #[test]
    fn the_add_form_refuses_what_the_key_would_not_take() {
        let rows = vec![row(0, "GitHub:me", OtpKind::Totp)];
        let err = |d: &TkotpAddDialog| d.validate(&rows).err().unwrap();
        assert_eq!(
            err(&form("x", "alice", "  ")),
            "Enter a Base32 secret for this account."
        );
        assert_eq!(
            err(&form("", "a:b", "JBSWY3DPEHPK3PXP")),
            Skip::AmbiguousName.reason(Store::TrustKeyOtp)
        );
        assert_eq!(
            err(&form("GitHub", "me", "JBSWY3DPEHPK3PXP")),
            "an account \"GitHub:me\" is already on the key; nothing was added (delete it \
             first with its Delete button)"
        );
        // 65 bytes with the separator.
        assert!(err(&form("x", &"a".repeat(63), "JBSWY3DPEHPK3PXP")).contains("65 bytes"));
        let mut d = form("x", "alice", "JBSWY3DPEHPK3PXP");
        d.digits = 9;
        assert_eq!(
            err(&d),
            trustkey_refusal(HashAlg::Sha1, 9, Some(30)).unwrap()
        );
        assert!(err(&d).starts_with(keyroost_import::plan::TRUSTKEY_UNCONFIRMED));
        assert_eq!(
            err(&form("x", "  ", "JBSWY3DPEHPK3PXP")),
            "account name is required"
        );

        // What it takes: 7 digits, HOTP, a name with no app.
        let mut d = form("", "alice", "JBSWY3DPEHPK3PXP");
        d.digits = 7;
        d.totp = false;
        let new = d.validate(&rows).unwrap();
        assert_eq!(new.name, "alice");
        assert_eq!((new.kind, new.digits), (OtpKind::Hotp, 7));
        assert_eq!(new.secret.as_slice(), b"Hello!\xDE\xAD\xBE\xEF");
        let new = form(" GitHub ", " you ", "JBSWY3DPEHPK3PXP")
            .validate(&rows)
            .unwrap();
        assert_eq!(new.name, "GitHub:you");
        assert_eq!(new.kind, OtpKind::Totp);
    }

    #[test]
    fn a_scanned_sha256_code_is_refused_with_the_confirmed_sentence() {
        let mut app = App::default();
        let uri = "otpauth://totp/Bank:me?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256";
        let parsed = keyroost_import::parse_otpauth(uri).unwrap();
        app.tkotp_apply_scan("JBSWY3DPEHPK3PXP".into(), &parsed);
        let err = app.tkotp.error.clone().expect("refused");
        assert!(
            err.starts_with(keyroost_import::plan::TRUSTKEY_UNCONFIRMED),
            "{err}"
        );
        assert!(err.ends_with("(this one: SHA-256)"), "{err}");
        assert!(app.tkotp.add.secret.is_empty(), "nothing filled in");

        // A SHA-1, 30-second code fills the form.
        let uri = "otpauth://totp/GitHub:me?secret=JBSWY3DPEHPK3PXP&digits=8";
        let parsed = keyroost_import::parse_otpauth(uri).unwrap();
        app.tkotp_apply_scan("JBSWY3DPEHPK3PXP".into(), &parsed);
        assert_eq!(app.tkotp.error, None);
        assert_eq!(app.tkotp.add.secret, "JBSWY3DPEHPK3PXP");
        assert_eq!(app.tkotp.add.account, "me");
        assert_eq!(app.tkotp.add.digits, 8);
    }

    #[test]
    fn totp_codes_come_due_with_their_window_and_hotp_never() {
        let mut state = TkotpState::default();
        let mut shown = row(0, "GitHub:me", OtpKind::Totp);
        shown.code = Some("123456".into());
        shown.window = Some(CodeWindow::for_time(1020, 30)); // good until 1050
        state.rows = vec![
            shown,
            row(1, "Bank:me", OtpKind::Totp),
            row(2, "HOTP Test", OtpKind::Hotp),
            row(3, "x", OtpKind::Other(9)),
        ];
        assert_eq!(state.totp_rows_due(1049), vec![1]);
        assert_eq!(state.totp_rows_due(1050), vec![0, 1]);
    }

    /// A code is shown only within its window: it goes when the window
    /// ends, before the list is drawn.
    #[test]
    fn a_totp_code_is_gone_when_its_window_ends() {
        let mut app = App::default();
        let mut r = row(0, "GitHub:me", OtpKind::Totp);
        r.code = Some("123456".into());
        r.window = Some(CodeWindow::for_time(1020, 30));
        let mut h = row(1, "HOTP Test", OtpKind::Hotp);
        h.code = Some("654321".into());
        app.tkotp.rows = vec![r, h];
        app.tkotp_expire_codes(1049);
        assert!(app.tkotp.rows[0].code.is_some());
        app.tkotp_expire_codes(1050);
        assert_eq!(app.tkotp.rows[0].code, None);
        assert_eq!(app.tkotp.rows[1].code.as_deref(), Some("654321"));
        assert!(!app.tkotp.shows_totp_code());
    }

    /// Codes read for one time all get that time's window, HOTP none.
    #[test]
    fn read_codes_keep_the_window_of_the_time_sent() {
        let mut app = App::default();
        app.tkotp.rows = vec![
            row(0, "GitHub:me", OtpKind::Totp),
            row(1, "HOTP Test", OtpKind::Hotp),
        ];
        let w = CodeWindow::for_time(1_000, 30);
        app.tkotp_set_codes(
            vec![
                (0, "GitHub:me".into(), "111111".into()),
                (1, "HOTP Test".into(), "222222".into()),
                (5, "gone".into(), "333333".into()),
            ],
            Some(w),
        );
        assert_eq!(app.tkotp.rows[0].window, Some(w));
        assert_eq!(app.tkotp.rows[1].window, None);
        assert!(app.tkotp.has_codes());
        assert!(app.tkotp.shows_totp_code());
    }

    #[test]
    fn a_refused_pin_is_dropped_so_no_refresh_retries_it() {
        assert!(drops_pin(&TrustKeyError::Ctap(CtapError::StatusCode(0x31))));
        assert!(drops_pin(&TrustKeyError::Ctap(CtapError::StatusCode(0x32))));
        assert!(drops_pin(&TrustKeyError::Ctap(CtapError::StatusCode(0x34))));
        assert!(drops_pin(&TrustKeyError::Ctap(
            CtapError::PinChangeRequired
        )));
        assert!(drops_pin(&TrustKeyError::NoPin));
        assert!(drops_pin(&TrustKeyError::AuthRejected));
        assert!(!drops_pin(&TrustKeyError::Hid("timeout".into())));
        assert!(!drops_pin(&TrustKeyError::Ctap(CtapError::StatusCode(
            0x2E
        ))));

        let mut app = App::default();
        app.tkotp.pin = Some(Zeroizing::new("1234".into()));
        app.tkotp.loaded = true;
        app.tkotp.rows = vec![row(0, "GitHub:me", OtpKind::Totp)];
        assert_eq!(
            app.tkotp_codes_due(1_000),
            vec![0],
            "due while the PIN is held"
        );

        app.tkotp_apply_error(&TrustKeyError::Ctap(CtapError::StatusCode(0x31)), true);
        assert!(app.tkotp.pin.is_none());
        assert!(app.tkotp.error.is_some());
        assert!(app.tkotp_codes_due(1_000).is_empty());
        // And no job starts: without a PIN the refresh returns before
        // anything is opened (there is no key selected here to open).
        let before = app.tkotp.error.clone();
        app.refresh_tkotp_codes();
        assert_eq!(app.tkotp.error, before);
    }

    /// A failure that isn't about the PIN keeps it, and the codes are read
    /// again once the window it failed in ends: once a window, not every
    /// frame, and not never (as the On-device OTP tab). A refused PIN
    /// still locks at once.
    #[test]
    fn a_failed_code_read_is_tried_again_the_next_window() {
        let unlocked = || {
            let mut app = App::default();
            app.tkotp.pin = Some(Zeroizing::new("1234".into()));
            app.tkotp.loaded = true;
            app.tkotp.rows = vec![row(0, "GitHub:me", OtpKind::Totp)];
            app
        };
        let mut app = unlocked();
        app.tkotp_codes_read_failed(&TrustKeyError::Hid("timeout".into()), 1_020);
        assert!(app.tkotp.pin.is_some());
        assert!(app.tkotp.error.is_some());
        assert!(app.tkotp_codes_due(1_020).is_empty());
        assert!(
            app.tkotp_codes_due(1_049).is_empty(),
            "not again this window"
        );
        assert_eq!(
            app.tkotp_codes_due(1_050),
            vec![0],
            "due at the next window"
        );

        let mut app = unlocked();
        app.tkotp_codes_read_failed(&TrustKeyError::Ctap(CtapError::StatusCode(0x31)), 1_020);
        assert!(app.tkotp.pin.is_none());
        assert!(app.tkotp_codes_due(1_050).is_empty(), "never again unasked");
    }

    /// An account the key won't compute stays at "—" while the others get
    /// their codes; it is asked for again the next window, not every frame.
    #[test]
    fn one_account_without_a_code_leaves_the_others_shown() {
        assert!(skips_account(&TrustKeyError::Ctap(CtapError::StatusCode(
            0x2E
        ))));
        assert!(skips_account(&TrustKeyError::Ctap(
            CtapError::InvalidResponseShape("x")
        )));
        assert!(!skips_account(&TrustKeyError::Ctap(CtapError::StatusCode(
            0x31
        ))));
        assert!(!skips_account(&TrustKeyError::AuthRejected));
        assert!(!skips_account(&TrustKeyError::Hid("gone".into())));
        assert!(!skips_account(&TrustKeyError::Ctap(CtapError::Transport(
            "gone".into()
        ))));

        let mut app = App::default();
        app.tkotp.pin = Some(Zeroizing::new("1234".into()));
        app.tkotp.loaded = true;
        app.tkotp.rows = vec![
            row(0, "GitHub:me", OtpKind::Totp),
            row(1, "Bank:me", OtpKind::Totp),
        ];
        app.tkotp_codes_read(CodesRead {
            at: 1_020,
            codes: vec![(0, "GitHub:me".into(), "111111".into())],
            skipped: vec![(1, TrustKeyError::Ctap(CtapError::StatusCode(0x2E)))],
        });
        assert_eq!(app.tkotp.rows[0].code.as_deref(), Some("111111"));
        assert_eq!(app.tkotp.rows[1].code, None);
        assert!(app
            .tkotp
            .error
            .as_deref()
            .is_some_and(|e| e.contains("Bank:me")));
        assert!(app.tkotp_codes_due(1_049).is_empty());
        assert_eq!(app.tkotp_codes_due(1_050), vec![0, 1]);

        // A read with nothing skipped clears the wait.
        app.tkotp_codes_read(CodesRead {
            at: 1_050,
            codes: vec![(1, "Bank:me".into(), "222222".into())],
            skipped: Vec::new(),
        });
        assert_eq!(app.tkotp.codes_failed, None);
    }

    /// An import's refusal locks only the tab whose PIN it sent: a PIN
    /// typed in the dialog locks nothing.
    #[test]
    fn an_import_refusal_locks_only_the_tab_that_lent_the_pin() {
        let refused = TrustKeyError::Ctap(CtapError::StatusCode(0x31));
        let id: crate::DeviceId = "serial:TK".into();
        let held = || {
            let mut app = App {
                selected_device: Some(id.clone()),
                ..App::default()
            };
            app.tkotp.pin = Some(Zeroizing::new("1234".into()));
            app
        };
        let mut app = held();
        app.tkotp_import_refused(TkPinSource::Typed, &id, &refused);
        assert!(app.tkotp.pin.is_some(), "a typed PIN locks no tab");
        app.tkotp_import_refused(TkPinSource::Tab, &"serial:OTHER".into(), &refused);
        assert!(app.tkotp.pin.is_some(), "another key's refusal");
        app.tkotp_import_refused(TkPinSource::Tab, &id, &refused);
        assert!(app.tkotp.pin.is_none());
    }

    #[test]
    fn locking_wipes_the_pin_the_codes_and_the_list() {
        let mut state = TkotpState::default();
        state.pin = Some(Zeroizing::new("1234".into()));
        state.pin_input = "12".into();
        let mut r = row(0, "GitHub:me", OtpKind::Totp);
        r.code = Some("123456".into());
        state.rows = vec![r];
        state.loaded = true;
        state.add.secret = "JBSWY3DP".into();
        state.lock();
        assert!(state.pin.is_none());
        assert!(state.pin_input.is_empty());
        assert!(!state.has_codes() && state.rows.is_empty() && !state.loaded);
        assert!(state.add.secret.is_empty());
    }

    #[test]
    fn no_pin_names_the_fido2_tab() {
        assert_eq!(
            error_text(&TrustKeyError::NoPin),
            "this key has no FIDO2 PIN; TrustKey OTP needs one (set it on the FIDO2 tab)"
        );
        assert_eq!(
            error_text(&TrustKeyError::Locked),
            TrustKeyError::Locked.to_string()
        );
    }

    /// A refused signature asks for the CLI's `trustkey probe` output, as
    /// the CLI does, naming the command to run.
    #[test]
    fn auth_rejected_asks_for_the_probe_output() {
        let text = error_text(&TrustKeyError::AuthRejected);
        assert_eq!(
            text,
            format!("{}\n{AUTH_REJECTED_HINT}", TrustKeyError::AuthRejected)
        );
        assert!(text.contains("CTAP2_ERR_PIN_AUTH_INVALID"), "{text}");
        assert!(
            text.contains("run `keyroostctl --debug trustkey probe`, and share both outputs"),
            "{text}"
        );
    }

    /// The delete question says when the account is on HOTP-on-touch, and
    /// only then; an unread touch setting says nothing.
    #[test]
    fn delete_note_names_hotp_on_touch() {
        let mut state = TkotpState::default();
        assert_eq!(state.delete_note(2), "This cannot be undone.");
        state.touch = Some(TouchAssignments {
            short_touch: Some(2),
            key6_unknown: None,
        });
        assert_eq!(
            state.delete_note(2),
            "It is on HOTP-on-touch. This cannot be undone."
        );
        assert_eq!(state.delete_note(3), "This cannot be undone.");
    }

    /// The HID-HOTP form opens on the stored account only when the list
    /// offers it; a stored slot that isn't an HOTP row (or isn't listed)
    /// opens on "(none)", so Save does what the list shows.
    #[test]
    fn the_hidhotp_form_opens_on_an_offered_slot_only() {
        let rows = vec![
            row(0, "Mail:me", OtpKind::Totp),
            row(1, "Bank:me", OtpKind::Hotp),
        ];
        let touch = |slot: Option<u8>| {
            Some(TouchAssignments {
                short_touch: slot,
                key6_unknown: None,
            })
        };
        let opened = TkHidHotpDialog::opened(&rows, touch(Some(1)));
        assert!(opened.open);
        assert_eq!(opened.slot, Some(1));
        for stale in [touch(Some(0)), touch(Some(7)), touch(None), None] {
            let d = TkHidHotpDialog::opened(&rows, stale);
            assert!(d.open);
            assert_eq!(d.slot, None, "{stale:?}");
        }
    }

    /// With no key selected nothing is opened: the pane shows why.
    #[test]
    fn nothing_is_read_without_a_selected_key() {
        let mut app = App::default();
        app.load_tkotp_accounts();
        assert_eq!(app.tkotp.error.as_deref(), Some("no key selected"));
        app.tkotp.pin = Some(Zeroizing::new("1234".into()));
        app.tkotp.error = None;
        app.read_tkotp_code(0);
        app.delete_tkotp_account(0, "x".into());
        assert_eq!(app.tkotp.error.as_deref(), Some("no key selected"));
    }

    /// The TrustKey OTP tab of a key listing `rows`, unlocked and read, with
    /// no key selected: a due code read stops at "no key selected" and
    /// starts no job.
    fn tkotp_app(rows: Vec<TkotpRow>) -> App {
        let mut app = App {
            tkotp_tried: true,
            cap_tab: crate::ui::device::CapTab::Tkotp,
            ..Default::default()
        };
        app.tkotp.pin = Some(Zeroizing::new("1234".into()));
        app.tkotp.loaded = true;
        app.tkotp.rows = rows;
        // A FIDO key's info already read: on Windows without admin rights,
        // with a FIDO key plugged in, the pane would otherwise draw the
        // "Administrator rights needed" card in place of the list.
        app.security_keys.info = Some(Default::default());
        app
    }

    fn tkotp(app: &mut App) -> impl FnMut(&mut egui::Ui) + '_ {
        let p = palette();
        move |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.cap_tkotp(ui, &p));
        }
    }

    /// A delete clicked on a filtered list asks about the account it was
    /// drawn beside, slot and stored name, not the list's first.
    #[test]
    fn delete_on_a_filtered_trustkey_list_asks_for_that_account() {
        let names = [
            "GitHub:alice",
            "Example:bob",
            "Mail:dan",
            "Shop:erin",
            "Cloud:frank",
            "Chat:gina",
            "Bank:carol",
            "News:hank",
            "Forum:ivan",
            "Games:judy",
        ];
        let rows = names
            .iter()
            .zip(0u8..)
            .map(|(n, slot)| row(slot, n, OtpKind::Totp))
            .collect();
        let ctx = ctx();
        let mut app = tkotp_app(rows);
        // What the row shows, `Issuer:account`, finds it.
        app.list_filters.tkotp = "bank:c".into();
        let (texts, _) = settle(&ctx, PAGE, tkotp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(has(&texts, "Bank:carol"), "{texts:?}");
        app.list_filters.tkotp = "carol".into();
        let (texts, shapes) = settle(&ctx, PAGE, tkotp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(!has(&texts, "GitHub:alice"), "{texts:?}");
        let x = x_icon_beside(&texts, &shapes, "Bank:carol");
        click_at(&ctx, PAGE, x, tkotp(&mut app));
        assert_eq!(app.tkotp.confirm_delete, Some((6, "Bank:carol".into())));
        assert!(!app.busy());
    }

    /// The filter only picks which rows draw: a hidden TOTP row whose
    /// window ended is still due for a read and its code still goes, and a
    /// live hidden code is there, counting down, when the filter clears.
    #[test]
    fn hidden_trustkey_rows_stay_due_and_expire() {
        let now = unix_now();
        let ctx = ctx();
        let mut ended = row(1, "Mail:dan", OtpKind::Totp);
        ended.code = Some("999999".into());
        ended.window = Some(CodeWindow::for_time(0, 30));
        let mut live = row(2, "Bank:carol", OtpKind::Totp);
        live.code = Some("424242".into());
        // Read ahead two windows: its window begins at least 31 s from now,
        // so it is drawn, waiting, however the test is timed.
        live.window = Some(CodeWindow::for_time(now + 60, 30));
        let mut app = tkotp_app(vec![row(0, "GitHub:alice", OtpKind::Hotp), ended, live]);
        app.list_filters.tkotp = "zzz".into();
        assert_eq!(app.tkotp_codes_due(now), vec![1], "hidden, and still due");

        let (texts, _) = settle(&ctx, PAGE, tkotp(&mut app));
        assert!(has(&texts, crate::list_filter::NO_MATCHES), "{texts:?}");
        assert!(!has(&texts, "424242"), "{texts:?}");
        assert_eq!(app.tkotp.rows[1].code, None, "hidden, and still expired");
        assert_eq!(app.tkotp.rows[2].code.as_deref(), Some("424242"));
        assert!(!app.busy());

        app.list_filters.tkotp.clear();
        let (texts, _) = settle(&ctx, PAGE, tkotp(&mut app));
        assert!(has(&texts, "424242"), "{texts:?}");
        assert!(
            texts.iter().any(|(t, _)| t.starts_with("wait ")),
            "{texts:?}"
        );
        assert!(!has(&texts, "999999"), "{texts:?}");
        assert!(!app.busy());
    }
}
