//! Feitian OTP (TOTP/HOTP) pane for the desktop GUI.
//!
//! Same shape as the on-device OTP pane: a per-selection state struct,
//! `spawn_job`-driven operations that do the card I/O off the UI thread, and
//! a `cap_ftotp` render function. It drives
//! [`keyroost_transport::FeitianOtpSession`] on the selected key's own
//! smart-card reader.
//!
//! The key lists its accounts without a touch, and computes a code, stores
//! an account or deletes one only once it is touched
//! (`docs/PROTOCOL-feitianotp.md`). So the list shows no codes: each is read
//! with its own button, and a TOTP code stays until its time window ends.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use keyroost_feitianotp as fotp;
use keyroost_proto::code_window::CodeWindow;
use keyroost_transport::{FeitianOtpListing, FeitianOtpSession, TransportError};

use crate::ui::theme::{self, BtnKind, Palette};
use crate::{completion_still_valid, wipe, App, Severity, TypedSecrets};

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the pane, and an import into this applet, say for a key with
/// neither a reader nor a FIDO HID path.
pub(crate) const NO_INTERFACE: &str =
    "This key has no smart-card reader and no FIDO HID interface keyroost can open.";

/// Where the Feitian OTP applet of one key is reached. A session opens the
/// endpoint of the key that was picked, never the first that answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FtotpTarget {
    /// The key's smart-card reader.
    Reader(String),
    /// A key with both: its reader, and its FIDO HID interface when the
    /// reader can't be opened.
    ReaderThenHid(String, PathBuf),
    /// A key with no reader here: its FIDO HID interface, which carries the
    /// same commands (as `keyroostctl feitian` does for such a key).
    Hid(PathBuf),
}

impl FtotpTarget {
    /// The target for a key with this reader and this FIDO HID path.
    pub(crate) fn of(reader: Option<&str>, hid_path: Option<&Path>) -> Option<Self> {
        match (reader, hid_path) {
            (Some(r), Some(p)) => Some(FtotpTarget::ReaderThenHid(r.to_owned(), p.to_owned())),
            (Some(r), None) => Some(FtotpTarget::Reader(r.to_owned())),
            (None, Some(p)) => Some(FtotpTarget::Hid(p.to_owned())),
            (None, None) => None,
        }
    }

    /// Open a session on this endpoint. With both interfaces, a reader that
    /// can't be opened is followed by the HID interface; if that fails too,
    /// both errors are reported, the reader's first, in the CLI's words.
    pub(crate) fn open(&self) -> Result<FeitianOtpSession, TransportError> {
        match self {
            FtotpTarget::Reader(r) => FeitianOtpSession::open(r),
            FtotpTarget::Hid(p) => FeitianOtpSession::open_hid(p),
            FtotpTarget::ReaderThenHid(r, p) => FeitianOtpSession::open(r).or_else(|card_err| {
                FeitianOtpSession::open_hid(p).map_err(|hid_err| {
                    TransportError::FeitianOtpBothFailed {
                        reader: Box::new(card_err),
                        hid: Box::new(hid_err),
                    }
                })
            }),
        }
    }
}

/// One account in the list.
pub struct FtotpRow {
    pub slot: fotp::Slot,
    /// The name as the key stores it, period prefix included: what a code
    /// read and a delete send back.
    pub stored: String,
    pub issuer: Option<String>,
    pub account: String,
    pub hotp: bool,
    pub sha256: bool,
    /// TOTP period in seconds (30 or 60); 0 for HOTP.
    pub period: u32,
    /// The code read on the last touch.
    pub code: Option<String>,
    /// The TOTP time window `code` was computed for: it shows, and counts
    /// down, until that ends. `None` for HOTP.
    pub window: Option<CodeWindow>,
}

impl FtotpRow {
    fn from_credential(c: &fotp::Credential) -> Self {
        let parts = fotp::parse_name(&c.name, c.oath_type);
        let hotp = c.oath_type == fotp::OathType::Hotp;
        FtotpRow {
            slot: c.slot,
            stored: c.name.clone(),
            issuer: parts.issuer.map(str::to_owned),
            account: parts.account.to_owned(),
            hotp,
            sha256: c.algorithm == fotp::Algorithm::Sha256,
            period: if hotp { 0 } else { fotp::totp_period(&c.name) },
            code: None,
            window: None,
        }
    }

    /// Display label `issuer:account`, or the account alone.
    pub(crate) fn label(&self) -> String {
        match &self.issuer {
            Some(issuer) => format!("{issuer}:{}", self.account),
            None => self.account.clone(),
        }
    }

    pub(crate) fn type_str(&self) -> &'static str {
        if self.hotp {
            "HOTP"
        } else {
            "TOTP"
        }
    }

    /// The line under the label: kind, algorithm, period, and the slot when
    /// it is one of the keyboard slots.
    fn meta(&self) -> String {
        let mut meta = format!(
            "{}/{}",
            self.type_str(),
            if self.sha256 { "SHA256" } else { "SHA1" }
        );
        if !self.hotp {
            meta.push_str(&format!("  \u{00b7} {}s", self.period));
        }
        if self.slot != fotp::Slot::Default {
            meta.push_str(&format!("  \u{00b7} slot {}", self.slot.label()));
        }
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
impl Drop for FtotpRow {
    fn drop(&mut self) {
        self.forget_code();
    }
}

/// "Add account" form state.
pub struct FtotpAddDialog {
    pub open: bool,
    pub issuer: String,
    pub account: String,
    /// Base32 secret, entered masked.
    pub secret: String,
    /// True = TOTP, false = HOTP.
    pub totp: bool,
    /// True = SHA256, false = SHA1.
    pub sha256: bool,
    /// 6 or 8.
    pub digits: u8,
    /// 30 or 60 (TOTP only).
    pub period: u32,
}

impl Default for FtotpAddDialog {
    fn default() -> Self {
        FtotpAddDialog {
            open: false,
            issuer: String::new(),
            account: String::new(),
            secret: String::new(),
            totp: true,
            sha256: false,
            digits: 6,
            period: 30,
        }
    }
}

impl TypedSecrets for FtotpAddDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let Self {
            open: _,
            issuer: _,
            account: _,
            secret,
            totp: _,
            sha256: _,
            digits: _,
            period: _,
        } = self;
        vec![secret]
    }
}

// Wipe the typed seed on drop (the form is replaced wholesale after an add).
impl Drop for FtotpAddDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// What the add form asks the key to store: checked, with the secret decoded.
struct FtotpNew {
    /// The name as it will be stored (period prefix and separator included).
    stored: String,
    /// The app (empty when none) and account it holds.
    app: String,
    account: String,
    secret: zeroize::Zeroizing<Vec<u8>>,
    oath_type: fotp::OathType,
    algorithm: fotp::Algorithm,
    digits: u8,
}

impl FtotpAddDialog {
    /// Check the form the way `keyroostctl feitian add` checks its flags,
    /// before anything is sent to the key.
    fn validate(&self) -> Result<FtotpNew, String> {
        let account = self.account.trim();
        if account.is_empty() {
            return Err("account name is required".into());
        }
        let issuer = Some(self.issuer.trim()).filter(|i| !i.is_empty());
        let oath_type = if self.totp {
            fotp::OathType::Totp
        } else {
            fotp::OathType::Hotp
        };
        // The same name check, in the same words, as `keyroostctl feitian
        // add`.
        let stored = fotp::checked_stored_name(issuer, account, oath_type, self.period)
            .map_err(|e| e.to_string())?;
        let limits = keyroost_import::plan::limits(keyroost_import::plan::Store::FeitianOtp);
        let secret = match keyroost_proto::codec::base32_decode(self.secret.trim()) {
            Ok(s) if !s.is_empty() => zeroize::Zeroizing::new(s),
            Ok(_) => return Err("Enter a Base32 secret for this account.".into()),
            Err(e) => return Err(format!("invalid Base32 secret: {e}")),
        };
        if let Some(max) = limits.secret_max.filter(|max| secret.len() > *max) {
            return Err(format!(
                "the secret is {} bytes; keyroost stores secrets of up to {max} bytes on \
                 this key",
                secret.len()
            ));
        }
        if !matches!(self.digits, 6 | 8) {
            return Err("codes on this key have 6 or 8 digits".into());
        }
        Ok(FtotpNew {
            stored,
            app: issuer.unwrap_or("").to_owned(),
            account: account.to_owned(),
            secret,
            oath_type,
            algorithm: if self.sha256 {
                fotp::Algorithm::Sha256
            } else {
                fotp::Algorithm::Sha1
            },
            digits: self.digits,
        })
    }
}

/// The key a copied Feitian OTP code's check is shown under: apart from the
/// Authenticator and On-device OTP rows, so a same-named account there shows
/// no check.
fn ftotp_copy_key(slot: fotp::Slot, stored: &str) -> String {
    format!("ftotp\u{1f}{slot:?}\u{1f}{stored}")
}

/// Why the add form refuses `app` / `account`: the default slot (where it
/// writes) already holds that account, under any type or period. The words
/// of `keyroostctl feitian add`, pointing at the list's Delete button.
fn add_refusal(listing: &FeitianOtpListing, app: &str, account: &str) -> Option<String> {
    listing
        .credentials
        .iter()
        .any(|c| {
            c.slot == fotp::Slot::Default && fotp::holds_account(&c.name, c.oath_type, app, account)
        })
        .then(|| {
            format!(
                "{} (delete it first with its Delete button)",
                fotp::already_on_key(app, account)
            )
        })
}

/// Per-selection state for the Feitian OTP pane.
#[derive(Default)]
pub struct FtotpState {
    pub rows: Vec<FtotpRow>,
    pub error: Option<String>,
    pub info: Option<String>,
    pub loaded: bool,
    /// The applet's version, from the last read.
    pub version: Option<(u8, u8, u8)>,
    /// Whether each slot has an access code, from the last read, default
    /// slot first (`None`: the key didn't say).
    pub access: Vec<(fotp::Slot, Option<bool>)>,
    /// What the last listing could not show (see [`partial_note`]).
    pub partial: Option<String>,
    pub add: FtotpAddDialog,
    /// The account a delete is being confirmed for: slot and stored name.
    pub confirm_delete: Option<(fotp::Slot, String)>,
    /// The reset confirmation is showing.
    pub confirm_reset: bool,
}

impl FtotpState {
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
        self.rows.iter().any(|r| !r.hotp && r.code.is_some())
    }
}

impl TypedSecrets for FtotpState {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        self.add.secrets_mut()
    }
}

/// What a listing leaves out, in one line: entries that are not shown, and
/// keyboard slots that did not answer. `None` when the listing is complete.
fn partial_note(listing: &FeitianOtpListing) -> Option<String> {
    let mut parts = Vec::new();
    if listing.skipped > 0 {
        parts.push(format!(
            "{} entr{} on the key {} not shown (not a TOTP or HOTP account, or not readable).",
            listing.skipped,
            if listing.skipped == 1 { "y" } else { "ies" },
            if listing.skipped == 1 { "is" } else { "are" },
        ));
    }
    for (slot, sw) in &listing.unread {
        parts.push(format!(
            "Slot {} did not answer (status {sw:04X}); any accounts in it are not listed.",
            slot.label()
        ));
    }
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// The slots in the order `keyroostctl feitian info` shows them: the default
/// slot, where Feitian's apps store accounts, first.
const INFO_SLOTS: [fotp::Slot; 3] = [
    fotp::Slot::Default,
    fotp::Slot::Keyboard1,
    fotp::Slot::Keyboard2,
];

/// Each slot's access-code state in `keyroostctl feitian info`'s words, in
/// one line: `slot default: no access code · slot 1: access code set · …`.
pub(crate) fn access_line(access: &[(fotp::Slot, Option<bool>)]) -> String {
    access
        .iter()
        .map(|(slot, set)| {
            format!(
                "slot {}: {}",
                slot.label(),
                match set {
                    Some(true) => "access code set",
                    Some(false) => "no access code",
                    None => "(unavailable)",
                }
            )
        })
        .collect::<Vec<_>>()
        .join("  \u{00b7}  ")
}

/// Result of a successful pane load.
struct FtotpLoad {
    rows: Vec<FtotpRow>,
    version: Option<(u8, u8, u8)>,
    access: Vec<(fotp::Slot, Option<bool>)>,
    partial: Option<String>,
}

impl App {
    /// A Feitian OTP job's success: shown in the pane and written to the
    /// activity log.
    fn ftotp_done(&mut self, msg: String) {
        self.log(Severity::Ok, msg.trim_end_matches('.').to_string());
        self.ftotp.info = Some(msg);
    }

    /// The list read's failure: shown in the pane, and logged once in the
    /// background, since the read also runs unasked when the tab opens.
    fn ftotp_read_failed(&mut self, err: String) {
        self.log_bg_once(Severity::Err, format!("Feitian OTP: {err}"));
        self.ftotp.error = Some(err);
    }

    /// A Feitian OTP job's failure: shown in the pane and written to the
    /// activity log.
    fn ftotp_failed(&mut self, err: String) {
        self.log(Severity::Err, format!("Feitian OTP: {err}"));
        self.ftotp.error = Some(err);
    }

    /// Where to reach the applet on the selected key: its own smart-card
    /// reader, or its FIDO HID interface. `Err` when nothing is selected or
    /// the key has neither, so no other key is opened.
    fn ftotp_target(&self) -> Result<FtotpTarget, String> {
        let dev = self
            .selected_device()
            .ok_or_else(|| "no key selected".to_string())?;
        FtotpTarget::of(dev.reader.as_deref(), dev.hid_path.as_deref())
            .ok_or_else(|| NO_INTERFACE.to_string())
    }

    /// Read the pane again from scratch. The pane's part of a Refresh.
    pub(crate) fn refresh_ftotp(&mut self) {
        self.load_ftotp_accounts();
    }

    /// List the accounts on the selected key. Needs no touch.
    pub(crate) fn load_ftotp_accounts(&mut self) {
        self.ftotp.error = None;
        let target = match self.ftotp_target() {
            Ok(r) => r,
            Err(e) => {
                self.ftotp.error = Some(e);
                self.ftotp.loaded = true; // show the error, not a stuck "Reading…"
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Reading Feitian OTP accounts\u{2026}", move || {
            let result = (|| -> Result<FtotpLoad, TransportError> {
                let mut session = target.open()?;
                let version = session.version();
                let access = INFO_SLOTS
                    .iter()
                    .map(|s| (*s, session.access_code_set(*s)))
                    .collect();
                let listing = session.list()?;
                Ok(FtotpLoad {
                    access,
                    rows: listing
                        .credentials
                        .iter()
                        .map(FtotpRow::from_credential)
                        .collect(),
                    version,
                    partial: partial_note(&listing),
                })
            })();
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    return; // another key was selected mid-read
                }
                match result {
                    Ok(mut load) => {
                        // A code already showing stays with its account; the
                        // rows it leaves behind wipe what they still hold.
                        for row in &mut load.rows {
                            if let Some(old) = app
                                .ftotp
                                .rows
                                .iter_mut()
                                .find(|o| o.slot == row.slot && o.stored == row.stored)
                            {
                                row.code = old.code.take();
                                row.window = old.window.take();
                            }
                        }
                        app.ftotp.rows = load.rows;
                        app.ftotp.version = load.version;
                        app.ftotp.access = load.access;
                        app.ftotp.partial = load.partial;
                        app.ftotp.loaded = true;
                        app.ftotp.error = None;
                    }
                    Err(e) => {
                        app.ftotp_read_failed(e.to_string());
                        app.ftotp.loaded = true;
                    }
                }
            })
        });
    }

    /// Read one account's code. The key computes it once it is touched; an
    /// HOTP read moves the key's counter on.
    pub(crate) fn read_ftotp_code(&mut self, slot: fotp::Slot, stored: String) {
        self.ftotp.error = None;
        self.ftotp.info = None;
        let target = match self.ftotp_target() {
            Ok(r) => r,
            Err(e) => {
                self.ftotp.error = Some(e);
                return;
            }
        };
        let Some(row) = self
            .ftotp
            .rows
            .iter()
            .find(|r| r.slot == slot && r.stored == stored)
        else {
            return;
        };
        let hotp = row.hotp;
        let period = row.period.max(1);
        let for_device = self.selected_device.clone();
        self.spawn_job("Reading code \u{2014} touch your key\u{2026}", move || {
            // A TOTP code is read a few seconds ahead, as the Authenticator
            // tab reads a touch code: the command carries the time window to
            // compute it for (`docs/PROTOCOL-feitianotp.md`), so it doesn't
            // run out right after the touch. One whose window ended while the
            // key waited for the touch is refused by the session, in the same
            // words as `keyroostctl feitian code`.
            let result = (|| -> Result<(String, Option<CodeWindow>), TransportError> {
                let mut session = target.open()?;
                Ok(if hotp {
                    (session.calculate_hotp(slot, &stored)?.code, None)
                } else {
                    let (at, window) = CodeWindow::touch_read(unix_now(), u64::from(period));
                    let (answer, _) =
                        session.calculate_totp_in_window(slot, &stored, at, period)?;
                    (answer.code, Some(window))
                })
            })();
            Box::new(move |app: &mut App| {
                if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                    app.log_moved_on(for_device.as_ref(), "reading a Feitian OTP code", &result);
                    return;
                }
                match result {
                    Ok((mut code, window)) => {
                        match app
                            .ftotp
                            .rows
                            .iter_mut()
                            .find(|r| r.slot == slot && r.stored == stored)
                        {
                            Some(row) => {
                                row.forget_code();
                                row.code = Some(code);
                                row.window = window;
                            }
                            None => wipe(&mut code),
                        }
                    }
                    Err(e) => app.ftotp_failed(e.to_string()),
                }
            })
        });
    }

    /// Store the account the add form describes, in the default slot. The
    /// form stays open until the key has stored it.
    pub(crate) fn provision_ftotp(&mut self) {
        self.ftotp.error = None;
        self.ftotp.info = None;
        let new = match self.ftotp.add.validate() {
            Ok(n) => n,
            Err(e) => {
                self.ftotp.error = Some(e);
                return;
            }
        };
        let target = match self.ftotp_target() {
            Ok(r) => r,
            Err(e) => {
                self.ftotp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job(
            "Adding account \u{2014} touch your key\u{2026}",
            move || {
                let result = (|| -> Result<(), String> {
                    let mut session = target.open().map_err(|e| e.to_string())?;
                    // One app and account is one account, whatever its type or
                    // period, as for `keyroostctl feitian add` and the import:
                    // the key never gets a second code for an account it holds.
                    let listing = session.list().map_err(|e| e.to_string())?;
                    if let Some(refusal) = add_refusal(&listing, &new.app, &new.account) {
                        return Err(refusal);
                    }
                    session
                        .put(&fotp::PutParams {
                            slot: fotp::Slot::Default,
                            name: &new.stored,
                            secret: &new.secret,
                            oath_type: new.oath_type,
                            algorithm: new.algorithm,
                            digits: new.digits,
                        })
                        .map_err(|e| e.to_string())
                })();
                Box::new(move |app: &mut App| {
                    if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                        app.log_moved_on(
                            for_device.as_ref(),
                            "adding a Feitian OTP account",
                            &result,
                        );
                        return;
                    }
                    match result {
                        Ok(()) => {
                            app.ftotp.add = FtotpAddDialog::default();
                            app.ftotp_done("Account added.".into());
                            app.load_ftotp_accounts();
                        }
                        Err(e) => app.ftotp_failed(e),
                    }
                })
            },
        );
    }

    /// Delete one account. The key deletes it once it is touched.
    pub(crate) fn delete_ftotp_account(&mut self, slot: fotp::Slot, stored: String) {
        self.ftotp.error = None;
        self.ftotp.info = None;
        let target = match self.ftotp_target() {
            Ok(r) => r,
            Err(e) => {
                self.ftotp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job(
            "Deleting account \u{2014} touch your key\u{2026}",
            move || {
                let result = (|| -> Result<(), String> {
                    let mut session = target.open().map_err(|e| e.to_string())?;
                    // A name the key no longer holds is refused before anything
                    // is sent, as `keyroostctl feitian delete` does.
                    let listing = session.list().map_err(|e| e.to_string())?;
                    if !listing
                        .credentials
                        .iter()
                        .any(|c| c.slot == slot && c.name == stored)
                    {
                        return Err(format!(
                            "no Feitian OTP account named {stored:?} on this key; nothing was \
                             deleted"
                        ));
                    }
                    session.delete(slot, &stored).map_err(|e| e.to_string())
                })();
                Box::new(move |app: &mut App| {
                    if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                        app.log_moved_on(
                            for_device.as_ref(),
                            "deleting a Feitian OTP account",
                            &result,
                        );
                        return;
                    }
                    match result {
                        Ok(()) => app.ftotp_done("Account deleted.".into()),
                        Err(e) => app.ftotp_failed(e),
                    }
                    // Either way the list is read again: it shows what the key
                    // holds now.
                    app.load_ftotp_accounts();
                })
            },
        );
    }

    /// Wipe the applet with its own RESET, as `keyroostctl feitian reset`
    /// does. The key wipes it once it is touched.
    pub(crate) fn reset_ftotp(&mut self) {
        self.ftotp.error = None;
        self.ftotp.info = None;
        let target = match self.ftotp_target() {
            Ok(r) => r,
            Err(e) => {
                self.ftotp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job(
            "Resetting Feitian OTP \u{2014} touch your key\u{2026}",
            move || {
                // The error, and whether the key took the reset: then the
                // rows shown are out of date whatever the check found.
                let result = target
                    .open()
                    .and_then(|mut session| session.reset())
                    .map_err(|e| {
                        let took = matches!(e, TransportError::FeitianOtpResetUnconfirmed { .. });
                        (e.to_string(), took)
                    });
                Box::new(move |app: &mut App| {
                    if !completion_still_valid(for_device.as_ref(), app.selected_device.as_ref()) {
                        let result = result.map_err(|(e, _)| e);
                        app.log_moved_on(for_device.as_ref(), "resetting Feitian OTP", &result);
                        return;
                    }
                    match result {
                        Ok(()) => {
                            // Replaced whole: the rows, their codes and any
                            // open form belonged to what was wiped. The tab
                            // reads the now-empty applet again on its own.
                            app.ftotp = FtotpState::default();
                            app.ftotp_tried = false;
                            app.ftotp_done("Feitian OTP applet reset: all accounts wiped.".into());
                        }
                        Err((e, true)) => {
                            // The key took the reset but not every slot
                            // reads empty: the old rows are gone, the error
                            // says what is left, and Refresh lists it.
                            app.ftotp = FtotpState {
                                loaded: true,
                                ..FtotpState::default()
                            };
                            app.ftotp_failed(e);
                        }
                        Err((e, false)) => app.ftotp_failed(e),
                    }
                })
            },
        );
    }

    /// Drop TOTP codes whose time window has ended.
    fn ftotp_expire_codes(&mut self, now: u64) {
        for row in &mut self.ftotp.rows {
            if row.code_expired(now) {
                row.forget_code();
            }
        }
    }

    pub(crate) fn cap_ftotp(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        // Auto-read once per selection (a hard error won't auto-retry).
        if !self.ftotp_tried && !self.busy() && self.ftotp.error.is_none() {
            self.ftotp_tried = true;
            self.load_ftotp_accounts();
        }
        let now = unix_now();
        self.ftotp_expire_codes(now);

        // Same header as the Authenticator tab: when the row runs short,
        // "Import file…" moves into a "…" menu, so the row stays one line and
        // the applet line below stays under the title.
        let (dot, chosen) = crate::pane_head(
            ui,
            p,
            "Feitian OTP",
            self.help_open == Some("feitian"),
            &[
                crate::HeadButton::new("+ Add account", BtnKind::Primary),
                crate::HeadButton::new("Import file\u{2026}", BtnKind::Default),
            ],
            "ftotp_more_menu",
            None,
        );
        if let Some(r) = dot {
            self.on_help_dot(ui, &r, "feitian");
        }
        match chosen {
            Some(0) => {
                // FtotpAddDialog has a Drop impl (wipes the typed seed),
                // so `..Default` struct-update isn't allowed.
                let mut dlg = FtotpAddDialog::default();
                dlg.open = true;
                self.ftotp.add = dlg;
                // A reopened form starts masked, whatever a reveal
                // toggle was left at.
                self.secret_reveal.insert("ftotp-add-secret", false);
            }
            Some(1) => {
                if let Some(id) = self.selected_device.clone() {
                    self.import_pick_file(crate::import_flow::Origin::View(
                        crate::import_flow::DestKey {
                            device: id,
                            store: crate::import_flow::StoreKind::FeitianOtp,
                        },
                    ));
                }
            }
            _ => {}
        }
        if let Some((a, b, c)) = self.ftotp.version {
            ui.label(
                egui::RichText::new(format!("applet {a}.{b}.{c}"))
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
        }
        // Which slots have an access code, as `keyroostctl feitian info`
        // shows it: a slot with one answers 6982, which keyroost can't
        // unlock.
        if !self.ftotp.access.is_empty() {
            ui.label(
                egui::RichText::new(access_line(&self.ftotp.access))
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
        }
        ui.add_space(12.0);

        if let Some(info) = &self.ftotp.info {
            ui.colored_label(p.ok, info);
            ui.add_space(6.0);
        }
        if let Some(err) = &self.ftotp.error {
            ui.colored_label(p.err, err);
            ui.add_space(6.0);
        }

        self.render_ftotp_add_form(ui, p);
        self.render_ftotp_delete_confirm(ui, p);
        self.render_ftotp_reset_confirm(ui, p);

        if !self.ftotp.loaded {
            ui.label(
                egui::RichText::new("Reading accounts\u{2026}")
                    .font(theme::f_reg(13.0))
                    .color(p.txt3),
            );
            return;
        }
        if let Some(note) = &self.ftotp.partial {
            ui.colored_label(p.warn, note);
            ui.add_space(6.0);
        }
        if self.ftotp.rows.is_empty() {
            if self.ftotp.error.is_none() {
                ui.label(
                    egui::RichText::new("No OTP accounts on this key.")
                        .font(theme::f_reg(13.0))
                        .color(p.txt3),
                );
            }
            return;
        }

        let mut copy: Option<(String, String)> = None;
        // Which row shows the check after a copy, as the Authenticator rows do.
        let copied = self.copied.as_ref().map(|(k, _)| k.clone());
        let mut delete: Option<(fotp::Slot, String)> = None;
        let mut read: Option<(fotp::Slot, String)> = None;
        let mut wait_help: Option<egui::Response> = None;
        let wait_help_open = self.help_open == Some(crate::CODE_WAIT_HELP);
        // The filter only picks which rows draw: every click below names the
        // row it was drawn for, and the codes' expiry (above) keeps reading
        // every row.
        let needle = crate::list_filter::Needle::new(&self.list_filters.ftotp);
        // It matches the label as drawn, `Issuer:account`, so typing what is
        // on screen (`bank:c`) finds the row.
        let visible: Vec<&FtotpRow> = self
            .ftotp
            .rows
            .iter()
            .filter(|row| needle.matches(&[&row.label()]))
            .collect();
        let id = self.list_filters.box_id("ftotp");
        crate::list_filter::filter_bar(
            ui,
            p,
            &mut self.list_filters.ftotp,
            id,
            "Filter accounts\u{2026}",
            visible.len(),
            self.ftotp.rows.len(),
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
                        ui.label(
                            egui::RichText::new(row.label())
                                .font(theme::f_sb(13.5))
                                .color(p.txt),
                        );
                        ui.label(
                            egui::RichText::new(row.meta())
                                .font(theme::f_reg(12.0))
                                .color(p.txt3),
                        );
                    },
                    |ui| {
                        // Reading order, left to right: the code (or the
                        // way to read it), its countdown, copy, then delete;
                        // the same pieces, sizes and gaps as the
                        // Authenticator rows.
                        match &row.code {
                            Some(code) => {
                                let copy_key = ftotp_copy_key(row.slot, &row.stored);
                                let is_copied = copied.as_ref().is_some_and(|k| k == &copy_key);
                                // A TOTP code counts down to the end of the
                                // window it was read for.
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
                                    .on_hover_text("Touch the key to read the next code")
                                    .clicked()
                                    {
                                        read = Some((row.slot, row.stored.clone()));
                                    }
                                }
                            }
                            None => {
                                if theme::key_button(
                                    ui,
                                    p,
                                    BtnKind::Ghost,
                                    "Read code",
                                    waiting.as_deref(),
                                )
                                .on_hover_text("Touch the key to read this code")
                                .clicked()
                                {
                                    read = Some((row.slot, row.stored.clone()));
                                }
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

        // Resetting the applet: a danger card under the list, shaped like
        // the Authenticator tab's "Reset applet" card.
        ui.add_space(14.0);
        if self.danger_card(
            ui,
            p,
            "feitian-reset",
            "Reset Feitian OTP",
            "Reset\u{2026}",
            "Wipes every account in this applet. Cannot be undone.",
        ) {
            self.ftotp.confirm_reset = true;
        }

        if let Some(r) = &wait_help {
            self.on_help_dot(ui, r, crate::CODE_WAIT_HELP);
        }
        if let Some((key, code)) = copy {
            self.copied = Some((key, crate::now_secs_f64() + 1.2));
            self.copy_secret(ui.ctx(), code);
        }
        if let Some(target) = delete {
            self.ftotp.confirm_delete = Some(target);
        }
        if let Some((slot, stored)) = read {
            self.read_ftotp_code(slot, stored);
        }
    }

    /// The reset confirmation, shown inline while it is pending.
    fn render_ftotp_reset_confirm(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.ftotp.confirm_reset {
            return;
        }
        let mut confirm = false;
        let mut cancel = false;
        theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.colored_label(
                p.err,
                "Reset Feitian OTP? This wipes ALL its accounts and cannot be undone.",
            );
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "After you confirm, touch the key: it wipes the accounts once it is \
                     touched.",
                )
                .font(theme::f_reg(11.5))
                .color(p.txt3),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if theme::key_button(ui, p, BtnKind::Danger, "Reset", waiting.as_deref()).clicked()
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
            self.ftotp.confirm_reset = false;
            self.reset_ftotp();
        } else if cancel {
            self.ftotp.confirm_reset = false;
        }
    }

    /// The add-account form, shown inline when `add.open`.
    fn render_ftotp_add_form(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.ftotp.add.open {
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
            egui::Grid::new("ftotp_add_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    // A narrow window must not break a label mid-word; the
                    // fields take the squeeze instead.
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    ui.label("Issuer / app");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ftotp.add.issuer)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Account");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.ftotp.add.account)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Secret (Base32)");
                    {
                        let mut rev = self
                            .secret_reveal
                            .get("ftotp-add-secret")
                            .copied()
                            .unwrap_or(false);
                        // Narrower in a narrow window (the eye button takes
                        // ~34 px), so the field stays inside the card.
                        let w = (ui.available_width() - 34.0).clamp(80.0, 260.0);
                        crate::secret_edit(
                            ui,
                            p,
                            &mut self.ftotp.add.secret,
                            &mut rev,
                            "",
                            w,
                            crate::secret_id("ftotp-add-secret"),
                        );
                        self.secret_reveal.insert("ftotp-add-secret", rev);
                    }
                    ui.end_row();

                    #[cfg(feature = "qr")]
                    {
                        ui.label("");
                        if crate::scan_qr_button(ui, p) {
                            self.ftotp_scan_qr();
                        }
                        ui.end_row();
                    }

                    ui.label("Type");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.ftotp.add.totp, true, "TOTP");
                        ui.selectable_value(&mut self.ftotp.add.totp, false, "HOTP");
                    });
                    ui.end_row();

                    ui.label("Algorithm");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.ftotp.add.sha256, false, "SHA1");
                        ui.selectable_value(&mut self.ftotp.add.sha256, true, "SHA256");
                    });
                    ui.end_row();

                    ui.label("Digits");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.ftotp.add.digits, 6, "6");
                        ui.selectable_value(&mut self.ftotp.add.digits, 8, "8");
                    });
                    ui.end_row();

                    if self.ftotp.add.totp {
                        ui.label("Period");
                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut self.ftotp.add.period, 30, "30 s");
                            ui.selectable_value(&mut self.ftotp.add.period, 60, "60 s");
                        });
                        ui.end_row();
                    }
                });
            ui.add_space(6.0);
            ui.label(
                egui::RichText::new("The key saves the account once you touch it.")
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
            self.provision_ftotp();
        } else if cancel {
            self.ftotp.add = FtotpAddDialog::default();
        }
    }

    /// The delete confirmation, shown inline while one is pending.
    fn render_ftotp_delete_confirm(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        let Some((slot, stored)) = self.ftotp.confirm_delete.clone() else {
            return;
        };
        // Named as its row shows it; the stored name if the row is gone.
        let label = self
            .ftotp
            .rows
            .iter()
            .find(|r| r.slot == slot && r.stored == stored)
            .map_or_else(|| stored.clone(), FtotpRow::label);
        let mut confirm = false;
        let mut cancel = false;
        theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.colored_label(p.err, format!("Delete OTP account \"{label}\"?"));
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "This cannot be undone. After you confirm, touch the key: it deletes \
                     the account once it is touched.",
                )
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
            self.ftotp.confirm_delete = None;
            self.delete_ftotp_account(slot, stored);
        } else if cancel {
            self.ftotp.confirm_delete = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list_filter::test_support::{
        click_at, ctx, has, palette, settle, x_icon_beside, PAGE,
    };

    fn cred(name: &str, oath_type: fotp::OathType, algorithm: fotp::Algorithm) -> fotp::Credential {
        fotp::Credential {
            slot: fotp::Slot::Default,
            name: name.into(),
            oath_type,
            algorithm,
        }
    }

    fn form(issuer: &str, account: &str, secret: &str) -> FtotpAddDialog {
        let mut d = FtotpAddDialog::default();
        d.issuer = issuer.into();
        d.account = account.into();
        d.secret = secret.into();
        d
    }

    #[test]
    fn a_row_reads_period_issuer_and_account_from_the_stored_name() {
        let row = FtotpRow::from_credential(&cred(
            "60:Example_#_alice",
            fotp::OathType::Totp,
            fotp::Algorithm::Sha256,
        ));
        assert_eq!(row.label(), "Example:alice");
        assert_eq!(row.stored, "60:Example_#_alice");
        assert_eq!((row.hotp, row.sha256, row.period), (false, true, 60));
        assert_eq!(row.meta(), "TOTP/SHA256  \u{00b7} 60s");

        // HOTP names carry no period prefix; no issuer shows the account alone.
        let row =
            FtotpRow::from_credential(&cred("alice", fotp::OathType::Hotp, fotp::Algorithm::Sha1));
        assert_eq!(row.label(), "alice");
        assert_eq!((row.hotp, row.period), (true, 0));
        assert_eq!(row.meta(), "HOTP/SHA1");
    }

    #[test]
    fn a_keyboard_slot_row_says_its_slot() {
        let mut c = cred("30:a", fotp::OathType::Totp, fotp::Algorithm::Sha1);
        c.slot = fotp::Slot::Keyboard2;
        assert_eq!(
            FtotpRow::from_credential(&c).meta(),
            "TOTP/SHA1  \u{00b7} 30s  \u{00b7} slot 2"
        );
    }

    #[test]
    fn a_totp_code_expires_with_its_window_and_an_hotp_code_does_not() {
        let mut totp =
            FtotpRow::from_credential(&cred("30:a", fotp::OathType::Totp, fotp::Algorithm::Sha1));
        assert!(!totp.code_expired(1_000), "no code, nothing to expire");
        totp.code = Some("123456".into());
        totp.window = Some(CodeWindow::touch_read(1_000, 30).1); // 990 to 1020
        assert!(!totp.code_expired(1_000));
        assert!(!totp.code_expired(1_019), "last second of the window");
        assert!(totp.code_expired(1_020), "the next window");

        let mut hotp =
            FtotpRow::from_credential(&cred("a", fotp::OathType::Hotp, fotp::Algorithm::Sha1));
        hotp.code = Some("123456".into());
        assert!(!hotp.code_expired(u64::MAX));
    }

    /// A code read for an earlier window is gone before the list is drawn;
    /// one for the current window stays, and so does an HOTP code.
    #[test]
    fn a_code_from_an_earlier_window_is_not_shown() {
        let row = |name: &str, oath_type, read_at: Option<u64>| {
            let mut r = FtotpRow::from_credential(&cred(name, oath_type, fotp::Algorithm::Sha1));
            r.code = Some("123456".into());
            r.window = read_at.map(|t| CodeWindow::touch_read(t, 30).1);
            r
        };
        let mut app = App::default();
        app.ftotp.rows = vec![
            row("30:old", fotp::OathType::Totp, Some(960)), // 960 to 990
            row("30:now", fotp::OathType::Totp, Some(1_000)), // 990 to 1020
            row("count", fotp::OathType::Hotp, None),
        ];
        app.ftotp_expire_codes(1_000);
        let codes: Vec<_> = app.ftotp.rows.iter().map(|r| r.code.is_some()).collect();
        assert_eq!(codes, [false, true, true]);
        assert_eq!(app.ftotp.rows[0].window, None);
    }

    /// Feitian OTP tab: a touch read at :05 gets this window's code,
    /// counting down 25 s and gone at :30; one at :25 asks the key for the
    /// next window's code, which says wait 5 s and lasts until :60.
    #[test]
    fn ftotp_touch_code_expires_at_its_window_end_and_waits_when_read_ahead() {
        let p = Palette::new(theme::Mode::Dark, Palette::ACCENTS[0], false);
        let start = 33_334 * 30; // the start of a 30 s window
        let mut app = App::default();
        let read = |app: &mut App, now: u64| {
            let mut row = FtotpRow::from_credential(&cred(
                "30:a",
                fotp::OathType::Totp,
                fotp::Algorithm::Sha1,
            ));
            let (at, window) = CodeWindow::touch_read(now, u64::from(row.period));
            row.code = Some("123456".into());
            row.window = Some(window);
            app.ftotp.rows = vec![row];
            at
        };
        let countdown =
            |app: &App, now| crate::totp_countdown(&p, now, &app.ftotp.rows[0].window.unwrap());

        read(&mut app, start + 5);
        assert_eq!(countdown(&app, start + 5).text, "25s");
        app.ftotp_expire_codes(start + 29);
        assert!(app.ftotp.has_codes());
        app.ftotp_expire_codes(start + 30);
        assert!(!app.ftotp.has_codes(), "back to Read code");

        let at = read(&mut app, start + 25);
        assert_eq!(
            fotp::totp_challenge(at, 30),
            fotp::totp_challenge(start + 30, 30),
            "the next window's challenge"
        );
        let c = countdown(&app, start + 25);
        assert_eq!((c.text.as_str(), c.waiting), ("wait 5s", true));
        app.ftotp_expire_codes(start + 59);
        assert!(app.ftotp.has_codes());
        app.ftotp_expire_codes(start + 60);
        assert!(!app.ftotp.has_codes());
    }

    #[test]
    fn forgetting_codes_clears_every_row() {
        let mut state = FtotpState::default();
        for name in ["30:a", "30:b"] {
            let mut row =
                FtotpRow::from_credential(&cred(name, fotp::OathType::Totp, fotp::Algorithm::Sha1));
            row.code = Some("123456".into());
            row.window = Some(CodeWindow::touch_read(1, 30).1);
            state.rows.push(row);
        }
        assert!(state.has_codes() && state.shows_totp_code());
        state.forget_codes();
        assert!(!state.has_codes() && !state.shows_totp_code());
        assert!(state.rows.iter().all(|r| r.window.is_none()));
    }

    #[test]
    fn the_add_form_builds_the_stored_name_and_decodes_the_secret() {
        let mut d = form(" Example ", " alice ", "JBSWY3DPEHPK3PXP");
        d.period = 60;
        d.sha256 = true;
        d.digits = 8;
        let new = d.validate().unwrap();
        assert_eq!(new.stored, "60:Example_#_alice");
        assert_eq!(new.secret.as_slice(), b"Hello!\xDE\xAD\xBE\xEF");
        assert_eq!(new.oath_type, fotp::OathType::Totp);
        assert_eq!(new.algorithm, fotp::Algorithm::Sha256);
        assert_eq!(new.digits, 8);

        // HOTP: no period prefix; no issuer: the account alone.
        let mut d = form("", "alice", "JBSWY3DPEHPK3PXP");
        d.totp = false;
        assert_eq!(d.validate().unwrap().stored, "alice");
    }

    #[test]
    fn the_add_form_refuses_what_the_key_would_not_read_back() {
        let err = |d: &FtotpAddDialog| d.validate().err().unwrap();
        assert_eq!(
            err(&form("x", "  ", "JBSWY3DPEHPK3PXP")),
            "account name is required"
        );
        // The separator inside a name would split it differently.
        assert!(err(&form("a_#_b", "c", "JBSWY3DPEHPK3PXP")).contains("_#_"));
        assert!(err(&form("", "a_#_b", "JBSWY3DPEHPK3PXP")).contains("_#_"));
        assert_eq!(
            err(&form("x", "alice", "  ")),
            "Enter a Base32 secret for this account."
        );
        assert!(err(&form("x", "alice", "not base32!")).starts_with("invalid Base32 secret"));
        // Past the stored-name limit (64 bytes, prefix and separator included).
        assert!(err(&form("x", &"a".repeat(64), "JBSWY3DPEHPK3PXP")).contains("64 bytes"));
        let mut d = form("x", "alice", "JBSWY3DPEHPK3PXP");
        d.digits = 7;
        assert_eq!(err(&d), "codes on this key have 6 or 8 digits");
    }

    /// The access-code line uses `keyroostctl feitian info`'s words, default
    /// slot first.
    #[test]
    fn the_access_line_says_each_slot_in_the_cli_words() {
        assert_eq!(
            access_line(&[
                (fotp::Slot::Default, Some(false)),
                (fotp::Slot::Keyboard1, Some(true)),
                (fotp::Slot::Keyboard2, None),
            ]),
            "slot default: no access code  \u{00b7}  slot 1: access code set  \u{00b7}  \
             slot 2: (unavailable)"
        );
    }

    /// The add form never writes a second code for an account the default
    /// slot holds, whatever its type or period, as `feitian add`.
    #[test]
    fn the_add_form_refuses_an_account_already_there() {
        let listing = |entries: Vec<fotp::Credential>| FeitianOtpListing {
            credentials: entries,
            skipped: 0,
            unread: Vec::new(),
            legacy: false,
        };
        for c in [
            cred(
                "60:GitHub_#_alice",
                fotp::OathType::Totp,
                fotp::Algorithm::Sha1,
            ),
            cred(
                "GitHub_#_alice",
                fotp::OathType::Hotp,
                fotp::Algorithm::Sha1,
            ),
        ] {
            assert_eq!(
                add_refusal(&listing(vec![c]), "GitHub", "alice").as_deref(),
                Some(
                    "an account \"GitHub:alice\" is already on the key; nothing was added \
                     (delete it first with its Delete button)"
                )
            );
        }
        let other = cred(
            "30:GitHub_#_alicia",
            fotp::OathType::Totp,
            fotp::Algorithm::Sha1,
        );
        assert_eq!(add_refusal(&listing(vec![other]), "GitHub", "alice"), None);
    }

    /// The applet is reached through the picked key's own reader, through
    /// its FIDO HID interface where it has no reader, and through the reader
    /// first where it has both. A key with neither gets no target at all.
    #[test]
    fn the_target_is_the_picked_keys_reader_or_its_hid_interface() {
        let hid = Path::new("/dev/hidraw3");
        assert_eq!(
            FtotpTarget::of(Some("FS CCID 0"), None),
            Some(FtotpTarget::Reader("FS CCID 0".into()))
        );
        assert_eq!(
            FtotpTarget::of(None, Some(hid)),
            Some(FtotpTarget::Hid(hid.to_owned()))
        );
        assert_eq!(
            FtotpTarget::of(Some("FS CCID 0"), Some(hid)),
            Some(FtotpTarget::ReaderThenHid(
                "FS CCID 0".into(),
                hid.to_owned()
            ))
        );
        assert_eq!(FtotpTarget::of(None, None), None);
    }

    #[test]
    fn a_partial_listing_says_what_is_missing() {
        let mut listing = FeitianOtpListing {
            credentials: Vec::new(),
            skipped: 0,
            unread: Vec::new(),
            legacy: false,
        };
        assert_eq!(partial_note(&listing), None);
        listing.skipped = 1;
        listing.unread.push((fotp::Slot::Keyboard1, 0x6982));
        assert_eq!(
            partial_note(&listing).as_deref(),
            Some(
                "1 entry on the key is not shown (not a TOTP or HOTP account, or not \
                 readable). Slot 1 did not answer (status 6982); any accounts in it are not \
                 listed."
            )
        );
    }

    /// A job's outcome shows in the pane and in the activity log; a failure
    /// is logged as one.
    #[test]
    fn ftotp_results_are_logged() {
        let mut app = App::default();
        app.ftotp_done("Account deleted.".into());
        assert_eq!(app.ftotp.info.as_deref(), Some("Account deleted."));
        app.ftotp_failed("the key was not touched".into());
        assert_eq!(app.ftotp.error.as_deref(), Some("the key was not touched"));
        let texts: Vec<(&str, bool)> = app
            .log
            .iter()
            .map(|l| (l.text.as_str(), matches!(l.severity, Severity::Err)))
            .collect();
        assert_eq!(
            texts,
            vec![
                ("Account deleted", false),
                ("Feitian OTP: the key was not touched", true)
            ]
        );
    }

    /// With no key selected nothing is opened: the pane shows why.
    #[test]
    fn nothing_is_read_without_a_selected_key() {
        let mut app = App::default();
        app.load_ftotp_accounts();
        assert_eq!(app.ftotp.error.as_deref(), Some("no key selected"));
        assert!(app.ftotp.loaded, "the error shows, not a stuck read");
    }

    /// A TOTP row stored as `30:issuer_#_account`.
    fn ft_row(issuer: &str, account: &str) -> FtotpRow {
        FtotpRow::from_credential(&cred(
            &format!("30:{issuer}_#_{account}"),
            fotp::OathType::Totp,
            fotp::Algorithm::Sha1,
        ))
    }

    /// The Feitian OTP tab of a key listing `rows`, already read.
    fn ftotp_app(rows: Vec<FtotpRow>) -> App {
        let mut app = App {
            ftotp_tried: true,
            cap_tab: crate::ui::device::CapTab::Ftotp,
            ..Default::default()
        };
        app.ftotp.loaded = true;
        app.ftotp.rows = rows;
        app
    }

    fn ftotp(app: &mut App) -> impl FnMut(&mut egui::Ui) + '_ {
        let p = palette();
        move |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.cap_ftotp(ui, &p));
        }
    }

    /// A delete clicked on a filtered list asks about the account it was
    /// drawn beside, slot and stored name, not the list's first.
    #[test]
    fn delete_on_a_filtered_feitian_list_asks_for_that_account() {
        let pairs = [
            ("GitHub", "alice"),
            ("Example", "bob"),
            ("Mail", "dan"),
            ("Shop", "erin"),
            ("Cloud", "frank"),
            ("Chat", "gina"),
            ("Bank", "carol"),
            ("News", "hank"),
            ("Forum", "ivan"),
            ("Games", "judy"),
        ];
        let mut rows: Vec<FtotpRow> = pairs.iter().map(|(i, a)| ft_row(i, a)).collect();
        rows[6].slot = fotp::Slot::Keyboard1;
        let ctx = ctx();
        let mut app = ftotp_app(rows);
        // What the row shows, `Issuer:account`, finds it.
        app.list_filters.ftotp = "bank:c".into();
        let (texts, _) = settle(&ctx, PAGE, ftotp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(has(&texts, "Bank:carol"), "{texts:?}");
        app.list_filters.ftotp = "carol".into();
        let (texts, shapes) = settle(&ctx, PAGE, ftotp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(!has(&texts, "GitHub:alice"), "{texts:?}");
        let x = x_icon_beside(&texts, &shapes, "Bank:carol");
        click_at(&ctx, PAGE, x, ftotp(&mut app));
        assert_eq!(
            app.ftotp.confirm_delete,
            Some((fotp::Slot::Keyboard1, "30:Bank_#_carol".into()))
        );
        assert!(!app.busy());
    }

    /// A code on a row the filter hides still runs out with its window,
    /// and a live one is there, counting down, when the filter clears.
    #[test]
    fn hidden_feitian_codes_still_expire() {
        let now = unix_now();
        let ctx = ctx();
        let mut ended = ft_row("Mail", "dan");
        ended.code = Some("999999".into());
        ended.window = Some(CodeWindow::for_time(0, 30));
        let mut live = ft_row("Bank", "carol");
        live.code = Some("424242".into());
        // Read ahead two windows: its window begins at least 31 s from now,
        // so it is drawn, waiting, however the test is timed.
        live.window = Some(CodeWindow::for_time(now + 60, 30));
        let mut app = ftotp_app(vec![ft_row("GitHub", "alice"), ended, live]);
        app.list_filters.ftotp = "zzz".into();
        let (texts, _) = settle(&ctx, PAGE, ftotp(&mut app));
        assert!(has(&texts, crate::list_filter::NO_MATCHES), "{texts:?}");
        assert!(!has(&texts, "424242"), "{texts:?}");
        assert_eq!(app.ftotp.rows[1].code, None, "hidden, and still expired");
        assert_eq!(app.ftotp.rows[2].code.as_deref(), Some("424242"));

        app.list_filters.ftotp.clear();
        let (texts, _) = settle(&ctx, PAGE, ftotp(&mut app));
        assert!(has(&texts, "424242"), "{texts:?}");
        assert!(
            texts.iter().any(|(t, _)| t.starts_with("wait ")),
            "{texts:?}"
        );
        assert!(!has(&texts, "999999"), "{texts:?}");
        assert!(!app.busy());
    }
}
