//! Token2 on-device OTP (TOTP/HOTP) pane for the desktop GUI.
//!
//! This mirrors the OATH pane's structure: a per-selection state struct, a set
//! of `spawn_job`-driven operations that do blocking device I/O off the UI
//! thread, and a `cap_otp` render function. It drives [`keyroost_transport::
//! Token2OtpSession`], which auto-selects USB-HID or CCID/NFC (and can be forced
//! to either).
//!
//! Kept in its own file to avoid growing `main.rs`; the `impl App` blocks here
//! extend the same `App` type via Rust's multi-file inherent-impl support.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use keyroost_proto::code_window::{CodeWindow, WINDOW_ENDED_DURING_TOUCH};
use keyroost_transport::{OtpTransportError, Token2OtpSession};

use crate::ui::theme::{self, BtnKind, Palette};
use crate::{wipe, App, Severity, TypedSecrets};

/// Which transport the OTP pane should use. Mirrors the CLI `--transport` flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum OtpTransportSel {
    #[default]
    Auto,
    Hid,
    Ccid,
}

impl OtpTransportSel {
    fn label(self) -> &'static str {
        match self {
            OtpTransportSel::Auto => "Auto",
            OtpTransportSel::Hid => "USB-HID",
            OtpTransportSel::Ccid => "CCID/NFC",
        }
    }
}

/// The concrete endpoint the OTP pane opens, resolved from the user's transport
/// choice and the *selected* device's actual interfaces. Binding to a specific
/// HID path / reader name (never "first match") keeps every OTP op on the key
/// the user picked when several are plugged in. GUI-local; see the assembler
/// note if Section E exposes an identical `keyroost_transport::OtpTarget`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtpTarget {
    HidPath(PathBuf),
    Reader(String),
    /// An `Auto` pick on a key exposing both interfaces: open USB-HID first
    /// and fall back to the SAME device's PC/SC reader when the HID open (or
    /// its applet probe) fails. Restores the pre-KEY-003 resilience — some
    /// firmware answers the HID GET_INFO probe with a malformed status word
    /// while its CCID side works (#82) — without reopening the first-match
    /// hole: both endpoints came from the one resolved, selected device.
    HidThenReader(PathBuf, String),
}

impl OtpTarget {
    /// Open a Token2 OTP session bound to exactly this endpoint (or endpoint
    /// pair — see [`OtpTarget::HidThenReader`]).
    pub(crate) fn open(&self) -> Result<Token2OtpSession, OtpTransportError> {
        // Honor KEYROOST_OTP_DEBUG so a stuck/empty list can be traced from the
        // GUI (matches the KEYROOST_CTAP_DEBUG convention; the CLI has --debug).
        let debug = std::env::var_os("KEYROOST_OTP_DEBUG").is_some();
        let mut session = match self {
            OtpTarget::HidPath(p) => Token2OtpSession::open_hid_path(p, debug),
            OtpTarget::Reader(r) => Token2OtpSession::open_pcsc_reader(r, debug),
            OtpTarget::HidThenReader(p, r) => match Token2OtpSession::open_hid_path(p, debug) {
                Ok(s) => Ok(s),
                Err(hid_err) => Token2OtpSession::open_pcsc_reader(r, debug).map_err(|ccid_err| {
                    OtpTransportError::TransportUnavailable(format!(
                        "USB-HID failed ({hid_err}); the same key's smart-card \
                         fallback also failed ({ccid_err})"
                    ))
                }),
            },
        }?;
        crate::signal_otp_touch(&mut session);
        Ok(session)
    }
}

/// Decide which endpoint to open for `sel`, given the selected device's resolved
/// USB-HID path and PC/SC reader name. Fails closed (`Err`) when the choice is
/// unsatisfiable — an explicit HID/CCID pick with no matching interface, or an
/// `Auto` pick on a device that resolved to neither — so the pane surfaces an
/// error instead of silently opening the first key on the bus. Pure + testable.
pub(crate) fn otp_target_for(
    sel: OtpTransportSel,
    hid_path: Option<&Path>,
    reader: Option<&str>,
) -> Result<OtpTarget, String> {
    match sel {
        OtpTransportSel::Hid => hid_path
            .map(|p| OtpTarget::HidPath(p.to_path_buf()))
            .ok_or_else(|| {
                "the selected key has no USB-HID interface; switch the transport to CCID/NFC"
                    .to_string()
            }),
        OtpTransportSel::Ccid => {
            reader
                .map(|r| OtpTarget::Reader(r.to_string()))
                .ok_or_else(|| {
                    "the selected key has no PC/SC reader; switch the transport to USB-HID"
                        .to_string()
                })
        }
        // Auto prefers USB-HID (the old detect_debug probe order tried HID
        // first) but keeps the same device's reader as an open-time fallback
        // when both exist — some firmware botches the HID applet probe while
        // its CCID side works (#82). A key with only a reader naturally
        // resolves to CCID/NFC.
        OtpTransportSel::Auto => match (hid_path, reader) {
            (Some(p), Some(r)) => Ok(OtpTarget::HidThenReader(p.to_path_buf(), r.to_string())),
            (Some(p), None) => Ok(OtpTarget::HidPath(p.to_path_buf())),
            (None, Some(r)) => Ok(OtpTarget::Reader(r.to_string())),
            (None, None) => Err("the selected key exposes no OTP-capable interface".to_string()),
        },
    }
}

/// One row in the OTP list: the stored entry plus the live code (when the
/// device returned one — TOTP without a button requirement).
pub struct OtpRow {
    pub app_name: String,
    pub account_name: String,
    pub type_str: &'static str,
    pub algo_str: &'static str,
    pub button_required: bool,
    pub code: Option<String>,
    /// TOTP time-step in seconds (e.g. 30 or 60), straight from the entry
    /// record's `timestep` field. Meaningful only for TOTP entries.
    pub period: u16,
    /// The time (Unix seconds) the listing computed `code` for.
    pub read_at: u64,
}

impl OtpRow {
    /// Whether this is a TOTP entry (the rest are HOTP).
    pub(crate) fn is_totp(&self) -> bool {
        self.type_str.eq_ignore_ascii_case("TOTP")
    }

    /// The window of the listed `code`; `None` for an HOTP entry. After it
    /// ends the code is out of date until the list is read again, which a
    /// running job (a read waiting for its touch) can hold back.
    fn code_window(&self) -> Option<CodeWindow> {
        self.is_totp()
            .then(|| CodeWindow::for_time(self.read_at, self.period_secs()))
    }

    /// The TOTP period in seconds: the entry's own time-step, 30 when the
    /// record says 0.
    pub(crate) fn period_secs(&self) -> u64 {
        keyroost_token2otp::entry::totp_period_secs(self.period)
    }

    /// Display label `app:account`, or just `account` when the app name is empty.
    fn label(&self) -> String {
        if self.app_name.is_empty() {
            self.account_name.clone()
        } else {
            format!("{}:{}", self.app_name, self.account_name)
        }
    }
}

/// A code read on request for a touch-required entry.
pub struct OtpTouchCode {
    pub code: String,
    /// For a TOTP code: the time window it was computed for. It shows, and
    /// counts down, until that ends, refreshes of the list included. `None`
    /// for an HOTP code, which has no window.
    pub window: Option<CodeWindow>,
}

impl OtpTouchCode {
    /// Whether the code still shows at `now`.
    pub(crate) fn shown_at(&self, now: u64) -> bool {
        self.window.is_none_or(|w| w.shown_at(now))
    }
}

// A code dropped from the map (expired, replaced, or with the pane) is wiped.
impl Drop for OtpTouchCode {
    fn drop(&mut self) {
        wipe(&mut self.code);
    }
}

/// "Add OTP entry" dialog state.
pub struct OtpAddDialog {
    pub open: bool,
    pub app_name: String,
    pub account_name: String,
    /// Base32 secret, entered masked.
    pub secret: String,
    /// True = TOTP, false = HOTP.
    pub totp: bool,
    /// True = SHA256, false = SHA1.
    pub sha256: bool,
    pub digits: u8,
    pub period: u16,
    pub require_touch: bool,
}

impl Default for OtpAddDialog {
    fn default() -> Self {
        OtpAddDialog {
            open: false,
            app_name: String::new(),
            account_name: String::new(),
            secret: String::new(),
            totp: true,
            sha256: false,
            digits: 6,
            period: 30,
            require_touch: false,
        }
    }
}

impl TypedSecrets for OtpAddDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let Self {
            open: _,
            app_name: _,
            account_name: _,
            secret,
            totp: _,
            sha256: _,
            digits: _,
            period: _,
            require_touch: _,
        } = self;
        vec![secret]
    }
}

// Wipe the typed seed on drop (the form is replaced wholesale after submit).
impl Drop for OtpAddDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// Dialog state for configuring the HOTP-on-touch keystroke slot: the key types
/// a fresh HOTP code as keyboard input when touched outside any session.
pub struct ButtonHotpDialog {
    pub open: bool,
    /// Base32 secret, entered masked.
    pub secret: String,
    /// 6 or 8.
    pub digits: u8,
    /// Append an Enter keystroke after the code.
    pub send_enter: bool,
    /// Require a 2-second long touch (else a short tap triggers it).
    pub long_touch: bool,
    /// Type digits using the numeric-keypad scancodes.
    pub numpad: bool,
}

impl Default for ButtonHotpDialog {
    fn default() -> Self {
        ButtonHotpDialog {
            open: false,
            secret: String::new(),
            digits: 6,
            send_enter: true,
            long_touch: false,
            numpad: false,
        }
    }
}

impl TypedSecrets for ButtonHotpDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let Self {
            open: _,
            secret,
            digits: _,
            send_enter: _,
            long_touch: _,
            numpad: _,
        } = self;
        vec![secret]
    }
}

impl Drop for ButtonHotpDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// Current enabled-state of the key's three USB interfaces, read from the device
/// config. Used to show the keyboard-HID toggle and to keep at least two
/// interfaces enabled when changing one.
#[derive(Clone, Copy)]
pub struct IfaceState {
    pub fido: bool,
    pub keyboard: bool,
    pub ccid: bool,
}

/// Current state of the HOTP-on-button keystroke slot, read from the device
/// config. Lets the UI show whether a seed is provisioned and edit the typing
/// options without re-entering the seed.
#[derive(Clone, Copy)]
pub struct ButtonHotpStatus {
    /// A seed is provisioned in the button-HOTP slot (config bit 8).
    pub configured: bool,
    /// The slot types Enter after the code.
    pub send_enter: bool,
    /// Long-press is required to emit the code.
    pub long_touch: bool,
    /// Codes are typed using the numeric keypad layout.
    pub numpad: bool,
}

impl IfaceState {
    fn enabled_count(&self) -> usize {
        [self.fido, self.keyboard, self.ccid]
            .iter()
            .filter(|x| **x)
            .count()
    }
}

/// Pending keyboard-HID toggle awaiting a typed-phrase confirmation.
pub struct KbdToggle {
    /// The state keyboard-HID will be set to.
    pub enable: bool,
    /// What the user has typed; must match the required phrase to proceed.
    pub typed: String,
}

/// Which OTP-PIN management action a [`PinDialog`] performs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PinDialogKind {
    /// Set a PIN on a currently-unprotected key.
    Set,
    /// Change the PIN (needs the current PIN + a new one).
    Change,
    /// Remove the PIN (needs the current PIN).
    Remove,
}

/// A modal for setting / changing / removing the OTP PIN. `current`/`new` are
/// masked inputs; which are shown depends on `kind`. Wiped on drop.
#[derive(Default)]
pub struct PinDialog {
    pub kind_set: bool,
    pub kind_remove: bool,
    pub current: String,
    pub new: String,
    pub confirm: String,
}

impl TypedSecrets for PinDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let Self {
            kind_set: _,
            kind_remove: _,
            current,
            new,
            confirm,
        } = self;
        vec![current, new, confirm]
    }
}

impl Drop for PinDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

impl PinDialog {
    fn for_kind(kind: PinDialogKind) -> Self {
        PinDialog {
            kind_set: kind == PinDialogKind::Set,
            kind_remove: kind == PinDialogKind::Remove,
            current: String::new(),
            new: String::new(),
            confirm: String::new(),
        }
    }
    fn kind(&self) -> PinDialogKind {
        if self.kind_set {
            PinDialogKind::Set
        } else if self.kind_remove {
            PinDialogKind::Remove
        } else {
            PinDialogKind::Change
        }
    }
}

/// Result of a successful OTP-pane load: the entry rows plus the device facts the
/// pane shows (transport label, serial, touch-HOTP availability, interface state).
struct OtpLoad {
    rows: Vec<OtpRow>,
    active: &'static str,
    serial: Option<String>,
    touch_ok: Option<bool>,
    touch_why: Option<&'static str>,
    /// Whether the key MODEL supports HOTP-on-touch at all (distinct from the
    /// keyboard interface merely being disabled). `None` if config unreadable.
    hotp_supported: Option<bool>,
    /// Whether the key MODEL has the on-device OTP function. `None` when the
    /// config couldn't be read (or was too short to say); see [`totp_capability`].
    totp_supported: Option<bool>,
    iface: Option<IfaceState>,
    button_hotp_status: Option<ButtonHotpStatus>,
    /// What the key itself said about its OTP PIN during this read: `Some(true)`
    /// a PIN is set, `Some(false)` the feature is present and unset, `None` the
    /// key does not offer the feature at all.
    pin_set: Option<bool>,
    /// Cached FpEnable from the same flag read: fingerprint protection enabled.
    fp_enabled: Option<bool>,
}

/// Per-selection state for the OTP pane.
#[derive(Default)]
pub struct OtpState {
    pub transport: OtpTransportSel,
    pub rows: Vec<OtpRow>,
    pub error: Option<String>,
    pub info: Option<String>,
    pub loaded: bool,
    pub add: OtpAddDialog,
    /// Dialog for the HOTP-on-touch keystroke slot.
    pub button_hotp: ButtonHotpDialog,
    pub confirm_delete: Option<(String, String)>,
    /// PIN entry buffer for a protected (R3.4+) key. Held only while unlocking.
    pub pin_input: String,
    /// Set when the last read reported the key is PIN-protected and no valid PIN
    /// has been entered yet — drives the unlock prompt instead of the list.
    pub pin_required: bool,
    /// A PIN was just submitted, so the next listing's failure is the user's
    /// attempt (a full log line), not an automatic refresh's.
    pub pin_submitted: bool,
    /// The verified PIN for the current selection, reused across refreshes so the
    /// user isn't re-prompted every reload. Cleared when the device changes.
    pub pin: Option<zeroize::Zeroizing<String>>,
    /// Open PIN-management dialog (set / change / remove), if any.
    pub pin_dialog: Option<PinDialog>,
    /// Whether the key currently has an OTP PIN set (R3.4+). `None` until known.
    /// Drives which PIN menu items appear (Set vs Change/Remove/Lock).
    pub pin_set: Option<bool>,
    /// Whether fingerprint protection is enabled on the key (cached FpEnable).
    /// Drives the "Touch fingerprint" option on the unlock prompt and the
    /// enable/disable item in the "..." menu. `None` until known.
    pub fp_enabled: Option<bool>,
    /// Active transport label after a successful open (for the status line).
    pub active: Option<&'static str>,
    /// Device serial number (hex), read alongside the entry list when available.
    pub serial: Option<String>,
    /// Whether the key currently supports HOTP-on-touch (keyboard-HID enabled and
    /// the feature present). `None` until determined. Drives the Touch HOTP button.
    pub touch_hotp_ok: Option<bool>,
    /// Why touch-HOTP is unavailable, for the disabled-button tooltip.
    pub touch_hotp_why: Option<&'static str>,
    /// Whether the key MODEL supports HOTP-on-touch at all (distinct from the
    /// keyboard interface being toggled off). Gates the "Enable HID-HOTP" item.
    /// `None` until known.
    pub hotp_supported: Option<bool>,
    /// Whether the key was supplied WITH the on-device OTP function. `Some(false)`
    /// replaces the entry list and the add control with a plain explanation.
    /// `None` (unknown) leaves the pane exactly as it behaves today.
    pub totp_supported: Option<bool>,
    /// Current interface enabled-states (fido, keyboard-HID, ccid), read from the
    /// device config on load. `None` until known.
    pub iface: Option<IfaceState>,
    /// Pending keyboard-HID toggle confirmation: the target state and the typed
    /// confirmation phrase. `Some` while the confirm dialog is open.
    pub kbd_confirm: Option<KbdToggle>,
    /// Codes read on-demand for touch-required entries, keyed by
    /// `(app_name, account_name)`. Populated when the user presses "Read code"
    /// and touches the key. A TOTP code shows until its time window ends,
    /// across list reloads; an HOTP code until the list reloads.
    pub touch_codes: std::collections::HashMap<(String, String), OtpTouchCode>,
    /// Cached button-HOTP slot status from the device config: whether a seed is
    /// configured, and the current send-Enter / long-touch / numpad settings.
    /// `None` until read. Drives the "seed configured" indicator and the
    /// settings-only editor.
    pub button_hotp_status: Option<ButtonHotpStatus>,
}

impl TypedSecrets for OtpState {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        let mut out = vec![&mut self.pin_input];
        out.extend(self.add.secrets_mut());
        out.extend(self.button_hotp.secrets_mut());
        if let Some(d) = self.pin_dialog.as_mut() {
            out.extend(d.secrets_mut());
        }
        out
    }
}

impl Drop for OtpState {
    /// Scrub the PIN entry buffer when the pane state is torn down — which is
    /// what a device switch does (`self.otp = OtpState::default()`), so a PIN
    /// typed for one key must not survive into the next selection's memory.
    /// The `pin` field is `Zeroizing` and wipes itself; `pin_input` is a plain
    /// `String` because egui edits it in place, so it needs this.
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

impl OtpState {
    /// Whether a TOTP code is showing: its countdown, and its removal when
    /// its window ends, need a repaint.
    pub(crate) fn shows_totp_code(&self) -> bool {
        self.rows.iter().any(|r| r.is_totp() && r.code.is_some())
            || self.touch_codes.values().any(|c| c.window.is_some())
    }

    /// Drop (wiping) the touch codes whose window has ended at `now`.
    pub(crate) fn expire_touch_codes(&mut self, now: u64) {
        self.touch_codes.retain(|_, c| c.shown_at(now));
    }

    /// After the list was read again at `now`: keep each touch TOTP code
    /// still in its window whose entry is still listed as one, and drop
    /// (wiping) the rest. An HOTP code goes with the reload, as before.
    fn keep_touch_codes(&mut self, now: u64) {
        let rows = &self.rows;
        self.touch_codes.retain(|(app, account), c| {
            c.window.is_some()
                && c.shown_at(now)
                && rows.iter().any(|r| {
                    r.button_required
                        && r.is_totp()
                        && &r.app_name == app
                        && &r.account_name == account
                })
        });
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// What the key's own config block says about the on-device OTP (TOTP) function.
///
/// Token2 keys are supplied in configurations that differ by which functions are
/// enabled, and the set is fixed at manufacture — a key made without on-device
/// OTP can't gain it later. The device advertises the function in the capability
/// bits of its config block, so the pane can say "this key doesn't have it"
/// instead of offering controls whose first command comes back as a protocol
/// error.
///
/// * `Some(true)`  — the key advertises the function.
/// * `Some(false)` — the key answered with a full config block and the bit is
///   clear: it was supplied without the on-device OTP function.
/// * `None` — we can't tell. Either no config was read, or the key answered with
///   a block too short to reach the capability byte. Callers must treat `None` as
///   "offer the feature anyway": hiding it because a read failed would be worse
///   than letting the attempt report its own error.
///
/// This only helps when the config read SUCCEEDS. A key whose config exchange
/// itself fails never yields a capability byte, and that failure is reported
/// unchanged.
pub(crate) fn totp_capability(info: Option<&keyroost_token2otp::DeviceInfo>) -> Option<bool> {
    let info = info?;
    // The capability bits live in byte 9. Some firmware answers READ_CONFIG with
    // only the leading interface-state byte(s); the parser zero-fills the rest,
    // which would read back as a confident "unsupported". Require a block long
    // enough to actually contain byte 9 before believing a clear bit.
    if info.raw_len < 10 {
        return None;
    }
    Some(info.totp_supported())
}

impl App {
    /// An OTP job's success: shown in the pane and written to the activity
    /// log.
    fn otp_done(&mut self, msg: String) {
        self.log(Severity::Ok, msg.trim_end_matches('.').to_string());
        self.otp.info = Some(msg);
    }

    /// The OTP list read's failure: shown in the pane, and logged once in
    /// the background, since the tab reads again on its own every 30 seconds.
    fn otp_read_failed(&mut self, err: String) {
        self.log_bg_once(Severity::Err, format!("OTP: {err}"));
        self.otp.error = Some(err);
    }

    /// An OTP job's failure: shown in the pane and written to the activity
    /// log.
    fn otp_failed(&mut self, err: String) {
        self.log(Severity::Err, format!("OTP: {err}"));
        self.otp.error = Some(err);
    }

    /// Resolve the OTP endpoint for the current selection + transport choice.
    /// `Err` when nothing is selected or the selection can't satisfy the pick.
    fn otp_target(&self) -> Result<OtpTarget, String> {
        let dev = self
            .selected_device()
            .ok_or_else(|| "no key selected".to_string())?;
        otp_target_for(
            self.otp.transport,
            dev.hid_path.as_deref(),
            dev.reader.as_deref(),
        )
    }

    /// Unlock the codes by a fingerprint touch (from the unlock prompt). Spawns a
    /// job that establishes the session, waits for the sensor touch, and reads
    /// the entries; on failure the prompt stays up with the error so the user can
    /// retry or use the PIN instead.
    pub(crate) fn unlock_otp_fingerprint(&mut self) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Touch the fingerprint sensor\u{2026}", move || {
            let result = (|| -> Result<Vec<OtpRow>, OtpTransportError> {
                let mut session = target.open()?;
                session.verify_fingerprint()?;
                let now = unix_now();
                let entries = session.enumerate(now)?;
                Ok(entries
                    .into_iter()
                    .map(|e| OtpRow {
                        app_name: e.app_name,
                        account_name: e.account_name,
                        type_str: keyroost_transport::otp_type_str(e.otp_type),
                        algo_str: otp_algo_str(e.algorithm),
                        button_required: e.button_required,
                        code: e.code,
                        period: e.timestep,
                        read_at: now,
                    })
                    .collect())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    return;
                }
                match result {
                    Ok(rows) => {
                        app.otp.rows = rows;
                        app.otp.pin_required = false;
                        app.otp.loaded = true;
                        app.otp.error = None;
                        app.note_otp_listed(for_device.as_ref(), app.otp.totp_supported);
                    }
                    // Touch failed / wrong finger: keep the prompt up with the
                    // message; the user can retry the sensor or type the PIN.
                    Err(e) => {
                        app.otp_failed(e.to_string());
                        app.otp.pin_required = true;
                        app.otp.loaded = true;
                    }
                }
            })
        });
    }

    /// The OTP tab listed the entries on `id`: from now on this session its
    /// OTP capability reads as verified, in the tab and the sidebar pill.
    /// Not when the key answered that it has no on-device OTP
    /// (`totp_supported` is `Some(false)`): the "?" stays.
    pub(crate) fn note_otp_listed(
        &mut self,
        id: Option<&crate::DeviceId>,
        totp_supported: Option<bool>,
    ) {
        if totp_supported == Some(false) {
            return;
        }
        if let Some(id) = id {
            self.otp_verified.insert(id.clone());
            crate::mark_otp_verified(&mut self.devices, &self.otp_verified);
        }
    }

    /// Read the pane again from scratch: forget the transport and serial the
    /// last read settled on, then list. The pane's part of a Refresh.
    pub(crate) fn refresh_otp(&mut self) {
        self.otp.active = None;
        self.otp.serial = None;
        self.load_otp_entries();
    }

    /// List entries on the selected key over the chosen transport.
    pub(crate) fn load_otp_entries(&mut self) {
        self.otp.error = None;
        // Bind I/O to the *selected* device (KEY-003). Auto prefers this key's
        // USB-HID interface and falls back to its reader; an unresolved or
        // ambiguous selection fails closed here rather than opening another key.
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                self.otp.loaded = true; // show the error, not a stuck "Reading…"
                return;
            }
        };
        if std::env::var_os("KEYROOST_OTP_DEBUG").is_some() {
            eprintln!(
                "[otp gui] target={target:?} (user_sel={})",
                self.otp.transport.label()
            );
        }
        let for_device = self.selected_device.clone();
        // Move the (already-verified) PIN, if any, into the read job so a
        // protected key's codes decrypt. `None` means "unprotected, or not yet
        // unlocked" — enumerate_pinned then reports PinRequired for a protected
        // key, which the completion handler turns into the unlock prompt.
        // Clone as `Zeroizing`, not `String`: this copy travels into a worker
        // thread and is dropped there, so a plain clone would leave the PIN in
        // that thread's heap with nothing left to wipe it.
        let pin: Option<zeroize::Zeroizing<String>> = self.otp.pin.clone();
        let submitted = std::mem::take(&mut self.otp.pin_submitted);
        self.spawn_job("Reading OTP entries\u{2026}", move || {
            let result =
                (|| -> Result<OtpLoad, OtpTransportError> {
                    let mut session = target.open()?;
                    let active = if session.is_pcsc() {
                        "CCID/NFC"
                    } else {
                        "USB-HID"
                    };
                    // Over a PC/SC reader (NFC/contact) we still skip the
                    // best-effort serial read: `read_serial` selects the FIDO
                    // applet, a detour only needed for display, and a missing
                    // serial string degrades gracefully. The device-config read
                    // is no longer skipped — it drives the keyboard-HID toggle —
                    // but it runs only after enumeration; see below.
                    let pcsc = session.is_pcsc();
                    let serial = if pcsc {
                        None
                    } else {
                        session
                            .read_serial()
                            .ok()
                            .map(|sn| sn.iter().map(|b| format!("{b:02x}")).collect::<String>())
                    };
                    // Enumerate the codes FIRST. The list is the primary result
                    // and must never be held hostage by the config read below —
                    // some contact (T=0) readers stall on the Case-2 READ_CONFIG
                    // APDU, and the PC/SC transport sets no deadline of its own,
                    // so a stall lasts as long as the reader driver allows.
                    // Reading codes first means any config trouble can only cost
                    // the (secondary) interface toggle, never the codes.
                    let now = unix_now();
                    // Carries the config read across both arms below so a failed
                    // enumerate doesn't cost a second READ_CONFIG.
                    let mut dev_info: Option<keyroost_token2otp::DeviceInfo> = None;
                    let rows: Vec<OtpRow> = match session.enumerate_pinned(now, pin.as_ref().map(|p| p.as_str())) {
                        Ok(entries) => entries
                            .into_iter()
                            .map(|e| OtpRow {
                                app_name: e.app_name,
                                account_name: e.account_name,
                                type_str: keyroost_transport::otp_type_str(e.otp_type),
                                algo_str: otp_algo_str(e.algorithm),
                                button_required: e.button_required,
                                code: e.code,
                                period: e.timestep,
                                read_at: now,
                            })
                            .collect(),
                        Err(e) => {
                            // Enumeration failed. Before showing a raw protocol
                            // error, ask the key whether it has the on-device OTP
                            // function at all: keys supplied without it answer the
                            // config read fine and simply advertise the function as
                            // absent, which deserves a plain explanation rather than
                            // a status word. Anything else (including a config read
                            // that fails in its own right) keeps the original error.
                            dev_info = session.read_device_info().ok();
                            if totp_capability(dev_info.as_ref()) != Some(false) {
                                return Err(e);
                            }
                            Vec::new()
                        }
                    };

                    // Now read the device config for the interface states (which
                    // drive the keyboard-HID / HID-HOTP toggle) and touch-HOTP
                    // hints. Best-effort: `.ok()` swallows a failure so a reader
                    // that can't answer leaves `dev_info` = None (toggle hidden),
                    // exactly as before — and because it runs AFTER enumerate, a
                    // stall or error here cannot affect the code list. (The load
                    // is delivered in one piece, so a stall still costs wall-clock
                    // time before anything renders — but the list arrives
                    // complete rather than empty.)
                    //
                    // Over the key's own CCID/NFC this returns the full 64-byte
                    // block (verified on hardware), so the toggle appears. Over a
                    // genuine T=0 contact reader it may stall; that costs the
                    // toggle and the wait, not the codes.
                    if dev_info.is_none() {
                        dev_info = session.read_device_info().ok();
                    }
                    let (touch_ok, touch_why): (Option<bool>, Option<&'static str>) =
                        match &dev_info {
                            Some(info) => {
                                if !info.button_hotp_supported() {
                                    (Some(false), Some("this key was supplied without the HOTP-on-touch function; keys aren't upgradable after purchase, so it can't be enabled here"))
                                } else if info.hotp_keystroke_disabled() {
                                    (Some(false), Some("the keyboard-HID interface is disabled on this key; enable it to use HOTP-on-touch"))
                                } else {
                                    (Some(true), None)
                                }
                            }
                            // Couldn't read config (older model / reader quirk):
                            // leave it permitted rather than wrongly blocking.
                            None => (None, None),
                        };
                    let iface = dev_info.as_ref().map(|info| IfaceState {
                        fido: !info.fido_disabled(),
                        keyboard: !info.hotp_keystroke_disabled(),
                        ccid: !info.ccid_disabled(),
                    });
                    // Model-level support, separate from the interface toggle so
                    // the UI can disable "Enable HID-HOTP" on keys that lack the
                    // feature entirely (vs merely having the interface off).
                    let hotp_supported = dev_info.as_ref().map(|i| i.button_hotp_supported());
                    let totp_supported = totp_capability(dev_info.as_ref());
                    let button_hotp_status = dev_info.as_ref().and_then(|info| {
                        // The seed bit lives in byte 1; over a short CCID stub
                        // (byte 0 only) we can't tell, so report unknown rather
                        // than a misleading "no seed configured".
                        if !info.has_config_byte() {
                            return None;
                        }
                        Some(ButtonHotpStatus {
                            configured: info.button_hotp_configured(),
                            send_enter: !info.hotp_suppresses_enter(),
                            long_touch: info.hotp_long_press(),
                            numpad: info.hotp_uses_numpad(),
                        })
                    });
                    // The flag read that `enumerate_pinned` already performed,
                    // read back off the same connection — no extra round trip,
                    // and it is the key's answer rather than an inference from
                    // whether we happened to hold a PIN.
                    let pin_set = session.pin_set_cached();
                    let fp_enabled = session.fp_enabled_cached();
                    Ok(OtpLoad {
                        rows,
                        active,
                        pin_set,
                        fp_enabled,
                        serial,
                        touch_ok,
                        touch_why,
                        hotp_supported,
                        totp_supported,
                        iface,
                        button_hotp_status,
                    })
                })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    return; // user switched keys mid-read
                }
                match result {
                    Ok(load) => {
                        app.note_otp_listed(for_device.as_ref(), load.totp_supported);
                        app.otp.rows = load.rows;
                        app.otp.loaded = true;
                        app.otp.active = Some(load.active);
                        app.otp.serial = load.serial;
                        app.otp.touch_hotp_ok = load.touch_ok;
                        app.otp.touch_hotp_why = load.touch_why;
                        app.otp.hotp_supported = load.hotp_supported;
                        app.otp.totp_supported = load.totp_supported;
                        app.otp.iface = load.iface;
                        app.otp.button_hotp_status = load.button_hotp_status;
                        // A code read on touch stays for its own time window;
                        // the rest go with the old list.
                        app.otp.keep_touch_codes(unix_now());
                        app.otp.error = None;
                        // A successful read means either the key isn't protected
                        // or the stored PIN worked — leave the prompt state off.
                        app.otp.pin_required = false;
                        // Straight from the device's flag read. Inferring it
                        // from `app.otp.pin.is_some()` got this wrong whenever
                        // the key's own window was already open: the read
                        // succeeded without a PIN, so the pane reported "no PIN"
                        // and hid Change / Remove / Lock on a protected key.
                        app.otp.pin_set = load.pin_set;
                        app.otp.fp_enabled = load.fp_enabled;
                    }
                    Err(e) => {
                        if std::env::var_os("KEYROOST_OTP_DEBUG").is_some() {
                            eprintln!("[otp gui] load error variant: {e:?}");
                        }
                        // A protected key with no (or a wrong) PIN: flip the pane
                        // into its unlock prompt rather than showing a raw error.
                        if matches!(e, keyroost_transport::OtpTransportError::PinRequired) {
                            app.otp.pin_required = true;
                            app.otp.pin_set = Some(true);
                            app.otp.rows.clear();
                            app.otp.loaded = true;
                            app.otp.error = None;
                        } else {
                            // A wrong PIN invalidates the stored one so the prompt
                            // reappears instead of silently failing every refresh.
                            if matches!(
                                e,
                                keyroost_transport::OtpTransportError::Applet(
                                    keyroost_token2otp::OtpError::PinInvalid
                                ) | keyroost_transport::OtpTransportError::Applet(
                                    keyroost_token2otp::OtpError::PinInvalidRetries(_)
                                )
                            ) {
                                app.otp.pin = None;
                                app.otp.pin_required = true;
                            }
                            if submitted {
                                app.otp_failed(e.to_string());
                            } else {
                                app.otp_read_failed(e.to_string());
                            }
                            app.otp.loaded = true;
                        }
                    }
                }
            })
        });
    }

    /// Provision the entry described by the add-dialog fields.
    pub(crate) fn provision_otp(&mut self) {
        self.otp.error = None;
        let app_name = self.otp.add.app_name.trim().to_owned();
        let account_name = self.otp.add.account_name.trim().to_owned();
        if account_name.is_empty() {
            self.otp.error = Some("account name is required".into());
            return;
        }
        if self.otp.add.secret.trim().is_empty() {
            self.otp.error = Some("Enter a Base32 secret for this entry.".into());
            return;
        }
        let secret = zeroize::Zeroizing::new(self.otp.add.secret.clone());
        let totp = self.otp.add.totp;
        let sha256 = self.otp.add.sha256;
        let digits = self.otp.add.digits;
        let period = self.otp.add.period;
        let touch = self.otp.add.require_touch;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        // Carry the verified PIN (if the key is protected and already unlocked)
        // so the write takes the session-key path the device requires.
        // Clone as `Zeroizing`, not `String`: this copy travels into a worker
        // thread and is dropped there, so a plain clone would leave the PIN in
        // that thread's heap with nothing left to wipe it.
        let pin: Option<zeroize::Zeroizing<String>> = self.otp.pin.clone();

        self.spawn_job("Adding OTP entry\u{2026}", move || {
            let result = (|| -> Result<(), String> {
                let seed = keyroost_token2otp::decode_base32_seed(secret.trim())
                    .map_err(|m| format!("invalid Base32 secret: {m}"))?;
                let mut session = target.open().map_err(|e| e.to_string())?;
                let entry = keyroost_token2otp::WriteEntry {
                    otp_type: if totp {
                        keyroost_token2otp::OtpType::Totp
                    } else {
                        keyroost_token2otp::OtpType::Hotp
                    },
                    algorithm: if sha256 {
                        keyroost_token2otp::Algorithm::Sha256
                    } else {
                        keyroost_token2otp::Algorithm::Sha1
                    },
                    timestep: period,
                    code_length: digits,
                    button_required: touch,
                    app_name: &app_name,
                    account_name: &account_name,
                    seed: &seed,
                };
                session
                    .write_entry_pinned(&entry, pin.as_ref().map(|p| p.as_str()))
                    .map_err(|e| e.to_string())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "adding an OTP entry", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp.add = OtpAddDialog::default();
                        app.otp_done("OTP entry added.".into());
                        app.load_otp_entries();
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Configure the HOTP-on-touch keystroke slot from the dialog fields.
    pub(crate) fn provision_button_hotp(&mut self) {
        self.otp.error = None;
        let digits = self.otp.button_hotp.digits;
        if digits != 6 && digits != 8 {
            self.otp.error = Some("button HOTP digits must be 6 or 8".into());
            return;
        }
        // An empty secret field means "don't change the seed" — just apply the
        // typing options (Send Enter / long touch / numeric keypad). This works
        // whether or not a seed is already configured: with a seed it edits the
        // options in place; without one it sets the options the device will use
        // once a seed is written. Either way the seed slot is left untouched.
        if self.otp.button_hotp.secret.trim().is_empty() {
            let send_enter = self.otp.button_hotp.send_enter;
            let long_touch = self.otp.button_hotp.long_touch;
            let numpad = self.otp.button_hotp.numpad;
            self.otp.button_hotp.open = false;
            self.apply_button_hotp_options(send_enter, long_touch, numpad);
            return;
        }
        let secret = zeroize::Zeroizing::new(self.otp.button_hotp.secret.clone());
        let send_enter = self.otp.button_hotp.send_enter;
        let long_touch = self.otp.button_hotp.long_touch;
        let numpad = self.otp.button_hotp.numpad;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();

        self.spawn_job("Setting touch HOTP\u{2026}", move || {
            let result = (|| -> Result<(), String> {
                let seed = keyroost_token2otp::decode_base32_seed(secret.trim())
                    .map_err(|m| format!("invalid Base32 secret: {m}"))?;
                let mut session = target.open().map_err(|e| e.to_string())?;
                session
                    .set_button_hotp(digits, &seed, send_enter, long_touch, numpad)
                    .map_err(|e| e.to_string())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "setting touch HOTP", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp.button_hotp = ButtonHotpDialog::default();
                        app.otp_done("Touch HOTP configured.".into());
                        // Re-read the config so the "seed configured" status and
                        // the settings-only editor reflect the new slot.
                        app.load_otp_entries();
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Apply a keyboard-HID enable/disable, preserving the other two interfaces
    /// and never dropping below two enabled. Built from the cached `iface` state.
    pub(crate) fn apply_keyboard_toggle(&mut self, enable: bool) {
        self.otp.error = None;
        let Some(cur) = self.otp.iface else {
            self.otp.error = Some("interface state unknown; refresh first".into());
            return;
        };
        // Compute the resulting state and enforce the two-interface minimum.
        let next = IfaceState {
            fido: cur.fido,
            keyboard: enable,
            ccid: cur.ccid,
        };
        if next.enabled_count() < 2 {
            self.otp.error = Some(
                "at least two interfaces must stay enabled; enable another interface first".into(),
            );
            return;
        }
        // Build the SET_DEVICE_TYPE *disable* mask (set bit = disable).
        use keyroost_token2otp::{DEV_CCID, DEV_FIDO, DEV_KEYBOARD};
        let mut disable: u8 = 0;
        if !next.fido {
            disable |= DEV_FIDO;
        }
        if !next.keyboard {
            disable |= DEV_KEYBOARD;
        }
        if !next.ccid {
            disable |= DEV_CCID;
        }
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Updating interfaces\u{2026}", move || {
            let result = (|| -> Result<(), String> {
                let mut session = target.open().map_err(|e| e.to_string())?;
                session.set_device_type(disable).map_err(|e| e.to_string())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "updating interfaces", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp_done(
                            "Interface updated. Re-plug the key for the change to take effect."
                                .into(),
                        );
                        // Reflect the change locally; a refresh re-reads from hardware.
                        app.otp.iface = Some(next);
                    }
                    Err(e) => app.otp_failed(e),
                }
            })
        });
    }

    /// Clear the HOTP-on-touch keystroke slot.
    pub(crate) fn delete_button_hotp_slot(&mut self) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Clearing touch HOTP\u{2026}", move || {
            let result = (|| -> Result<(), String> {
                let mut session = target.open().map_err(|e| e.to_string())?;
                session.delete_button_hotp().map_err(|e| e.to_string())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "clearing touch HOTP", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp_done("Touch HOTP cleared.".into());
                        app.load_otp_entries();
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Delete the entry identified by `(app, account)`.
    pub(crate) fn delete_otp_entry(&mut self, app_name: String, account_name: String) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        // Clone as `Zeroizing`, not `String`: this copy travels into a worker
        // thread and is dropped there, so a plain clone would leave the PIN in
        // that thread's heap with nothing left to wipe it.
        let pin: Option<zeroize::Zeroizing<String>> = self.otp.pin.clone();
        self.spawn_job("Deleting OTP entry\u{2026}", move || {
            let result = (|| -> Result<(), OtpTransportError> {
                let mut session = target.open()?;
                session.delete_entry_pinned(
                    &app_name,
                    &account_name,
                    pin.as_ref().map(|p| p.as_str()),
                )
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "deleting an OTP entry", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp_done("OTP entry deleted.".into());
                        app.load_otp_entries();
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Lock the OTP PIN window now, clearing the cached PIN so the next read
    /// re-prompts.
    pub(crate) fn lock_otp_pin(&mut self) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        // Clone as `Zeroizing`, not `String`: this copy travels into a worker
        // thread and is dropped there, so a plain clone would leave the PIN in
        // that thread's heap with nothing left to wipe it.
        let pin: Option<zeroize::Zeroizing<String>> = self.otp.pin.clone();
        self.spawn_job("Locking OTP PIN\u{2026}", move || {
            let result = (|| -> Result<(), OtpTransportError> {
                let mut session = target.open()?;
                // Ask to close the window first. The window is device-side
                // state, and the lock form of VERIFY carries no PIN, so on a
                // key that accepts it bare this costs nothing. Verifying first
                // — as this did — spends one of a finite number of retries
                // every time the user presses Lock, and spends it on a cached
                // PIN that may since have been changed on another host.
                match session.lock_pin() {
                    // The one answer that means "there was no session to close
                    // this way": open one with the PIN we hold and lock again.
                    Err(OtpTransportError::Applet(
                        keyroost_token2otp::OtpError::PinConditionsNotSatisfied,
                    )) => {
                        if let Some(p) = pin.as_deref() {
                            session.verify_pin(p)?;
                            session.lock_pin()
                        } else {
                            Ok(())
                        }
                    }
                    other => other,
                }
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "locking the OTP PIN", &result);
                    return;
                }
                app.otp.pin = None;
                app.otp.pin_required = true;
                app.otp.rows.clear();
                match result {
                    Ok(()) => app.otp_done("OTP PIN locked.".into()),
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Enable or disable fingerprint protection for OTP. Uses the PIN already
    /// cached this session; if none is cached, routes through the unlock prompt
    /// first (the user enters the PIN, then retries the toggle).
    pub(crate) fn set_otp_fp_protection(&mut self, enable: bool) {
        let pin = match &self.otp.pin {
            Some(p) => p.to_string(),
            None => {
                self.otp.pin_required = true;
                self.otp.error =
                    Some("Enter the OTP PIN first, then use the Fingerprint menu.".into());
                return;
            }
        };
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Updating fingerprint protection\u{2026}", move || {
            let result = (|| -> Result<(), OtpTransportError> {
                let mut session = target.open()?;
                session.set_fp_protection(&pin, enable)
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(
                        for_device.as_ref(),
                        "updating fingerprint protection",
                        &result,
                    );
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp.fp_enabled = Some(enable);
                        app.otp_done(if enable {
                            "Fingerprint unlock enabled.".into()
                        } else {
                            "Fingerprint unlock disabled.".into()
                        });
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Apply a set / change / remove PIN action from the [`PinDialog`].
    pub(crate) fn apply_pin_dialog(&mut self, kind: PinDialogKind) {
        self.otp.error = None;
        let dlg = match &self.otp.pin_dialog {
            Some(d) => d,
            None => return,
        };
        // The dialog wipes its own fields on drop; these copies must too, or
        // the PIN outlives the modal in the worker thread's heap.
        let current = zeroize::Zeroizing::new(dlg.current.clone());
        let newpin = zeroize::Zeroizing::new(dlg.new.clone());
        let confirm = zeroize::Zeroizing::new(dlg.confirm.clone());

        // The only host-side gate is the one the host owns: the two typed
        // fields must agree, because only this dialog knows they were meant to.
        // Whether the key accepts the PIN is the key's call — it answers with a
        // status word, and that answer is what the user is shown.
        match kind {
            PinDialogKind::Set | PinDialogKind::Change => {
                if newpin != confirm {
                    self.otp.error = Some("New PIN and confirmation do not match.".into());
                    return;
                }
            }
            PinDialogKind::Remove => {}
        }

        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Updating OTP PIN\u{2026}", move || {
            let result = (|| -> Result<Option<zeroize::Zeroizing<String>>, OtpTransportError> {
                let mut session = target.open()?;
                match kind {
                    PinDialogKind::Set => {
                        session.set_pin(&newpin)?;
                        Ok(Some(newpin.clone()))
                    }
                    PinDialogKind::Change => {
                        session.change_pin(&current, &newpin)?;
                        Ok(Some(newpin.clone()))
                    }
                    PinDialogKind::Remove => {
                        session.remove_pin(&current)?;
                        Ok(None)
                    }
                }
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "updating the OTP PIN", &result);
                    return;
                }
                match result {
                    Ok(new_pin) => {
                        app.otp.pin_dialog = None;
                        match kind {
                            PinDialogKind::Set => {
                                app.otp.pin = new_pin.clone();
                                app.otp.pin_set = Some(true);
                                app.otp_done("OTP PIN set.".into());
                            }
                            PinDialogKind::Change => {
                                app.otp.pin = new_pin.clone();
                                app.otp.pin_set = Some(true);
                                app.otp_done("OTP PIN changed.".into());
                            }
                            PinDialogKind::Remove => {
                                app.otp.pin = None;
                                app.otp.pin_set = Some(false);
                                app.otp.pin_required = false;
                                app.otp_done("OTP PIN removed.".into());
                            }
                        }
                        app.load_otp_entries();
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Render the set / change / remove PIN modal when open.
    fn render_pin_dialog(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        let kind = match &self.otp.pin_dialog {
            Some(d) => d.kind(),
            None => return,
        };
        let mut submit = false;
        let mut cancel = false;
        let card = theme::card_frame(p).show(ui, |ui| {
            // Span the pane like the entry list below it.
            ui.set_min_width(ui.available_width());
            let title = match kind {
                PinDialogKind::Set => "Set OTP PIN",
                PinDialogKind::Change => "Change OTP PIN",
                PinDialogKind::Remove => "Remove OTP PIN",
            };
            ui.label(
                egui::RichText::new(title)
                    .font(theme::f_sb(14.0))
                    .color(p.txt),
            );
            ui.add_space(8.0);
            if let Some(dlg) = &mut self.otp.pin_dialog {
                if matches!(kind, PinDialogKind::Change | PinDialogKind::Remove) {
                    ui.label(
                        egui::RichText::new("Current PIN")
                            .font(theme::f_reg(12.0))
                            .color(p.txt2),
                    );
                    let _ = crate::SecretEdit::singleline(
                        &mut dlg.current,
                        crate::secret_id("otp-pin-current"),
                    )
                    .style(|e| e.margin(theme::TEXT_EDIT_MARGIN).desired_width(220.0))
                    .show_with_eye(ui, p);
                    ui.add_space(6.0);
                }
                if matches!(kind, PinDialogKind::Set | PinDialogKind::Change) {
                    ui.label(
                        egui::RichText::new("New PIN")
                            .font(theme::f_reg(12.0))
                            .color(p.txt2),
                    );
                    let _ = crate::SecretEdit::singleline(
                        &mut dlg.new,
                        crate::secret_id("otp-pin-new"),
                    )
                    .style(|e| e.margin(theme::TEXT_EDIT_MARGIN).desired_width(220.0))
                    .show_with_eye(ui, p);
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new("Confirm new PIN")
                            .font(theme::f_reg(12.0))
                            .color(p.txt2),
                    );
                    let _ = crate::SecretEdit::singleline(
                        &mut dlg.confirm,
                        crate::secret_id("otp-pin-confirm"),
                    )
                    .style(|e| e.margin(theme::TEXT_EDIT_MARGIN).desired_width(220.0))
                    .show_with_eye(ui, p);
                }
            }
            ui.add_space(6.0);
            if matches!(kind, PinDialogKind::Set | PinDialogKind::Change) {
                // Advice for choosing one, not a rule: the key decides what it
                // accepts and says so. Nothing is chosen when removing it.
                ui.label(
                    egui::RichText::new(
                        "Keys typically want 6+ digits (no trivial sequences), or \
                         10+ characters if the PIN isn't all digits.",
                    )
                    .font(theme::f_reg(11.0))
                    .color(p.txt3),
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "There is no PIN reset. Wrong attempts count down a retry \
                         counter, and once it reaches zero the only way back is to \
                         erase every OTP entry on this key.",
                    )
                    .font(theme::f_reg(11.0))
                    .color(p.warn),
                );
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let action = match kind {
                    PinDialogKind::Set => "Set PIN",
                    PinDialogKind::Change => "Change PIN",
                    PinDialogKind::Remove => "Remove PIN",
                };
                if theme::key_button(ui, p, BtnKind::Primary, action, waiting.as_deref()).clicked()
                {
                    submit = true;
                }
                if theme::button(ui, p, BtnKind::Default, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= self.esc_closes_form(ui.ctx(), card.response.rect);
        if cancel {
            self.otp.pin_dialog = None;
        } else if submit {
            self.apply_pin_dialog(kind);
        }
    }

    /// the button-prompt). The returned code is stashed in `touch_codes` and
    /// shown in place of "Read code": a TOTP code until its time window ends,
    /// an HOTP code until the next list reload.
    pub(crate) fn read_touch_otp_entry(&mut self, app_name: String, account_name: String) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        // A TOTP code is read a few seconds ahead, as the Authenticator tab
        // reads a touch code (the read sends the key the time to compute the
        // code for), so it doesn't run out right after the touch. `None` for
        // HOTP.
        let totp_period = self
            .otp
            .rows
            .iter()
            .find(|r| r.app_name == app_name && r.account_name == account_name)
            .filter(|r| r.is_totp())
            .map(OtpRow::period_secs);
        let for_device = self.selected_device.clone();
        let key = (app_name.clone(), account_name.clone());
        // A protected key answers a code read only on the connection that
        // verified its PIN (#261), so this read verifies the PIN the pane
        // holds, as a list refresh does. Clone as `Zeroizing`: the copy is
        // dropped in the worker thread.
        let pin: Option<zeroize::Zeroizing<String>> = self.otp.pin.clone();
        self.spawn_job("Reading code \u{2014} touch your key\u{2026}", move || {
            let result = (|| -> Result<Option<OtpTouchCode>, OtpTransportError> {
                let mut session = target.open()?;
                let now = unix_now();
                let (at, window) = match totp_period {
                    Some(period) => {
                        let (at, window) = CodeWindow::touch_read(now, period);
                        (at, Some(window))
                    }
                    None => (now, None),
                };
                let entry = session.read_entry_pinned(
                    at,
                    &app_name,
                    &account_name,
                    pin.as_ref().map(|p| p.as_str()),
                )?;
                Ok(entry.code.map(|code| OtpTouchCode { code, window }))
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    return;
                }
                match result {
                    // The touch came after the code's window ended: say so,
                    // as the Feitian OTP tab does, rather than drop it unseen
                    // (it wipes itself as it goes).
                    Ok(Some(code)) if !code.shown_at(unix_now()) => {
                        app.otp_failed(WINDOW_ENDED_DURING_TOUCH.into());
                    }
                    Ok(Some(code)) => {
                        app.otp.touch_codes.insert(key, code);
                    }
                    Ok(None) => {
                        app.otp_failed("the key did not return a code".into());
                    }
                    // No PIN held (or it was unlocked by fingerprint, which
                    // leaves none): back to the unlock prompt, as a refresh does.
                    Err(OtpTransportError::PinRequired) => {
                        app.otp.pin_required = true;
                        app.otp.pin_set = Some(true);
                        app.otp.rows.clear();
                        app.otp.loaded = true;
                        app.otp.error = None;
                    }
                    Err(e) => app.otp_failed(e.to_string()),
                }
            })
        });
    }

    /// Apply the HOTP-on-button typing options (send-Enter, long-touch, numpad)
    /// to the already-provisioned slot, without re-sending the seed.
    pub(crate) fn apply_button_hotp_options(
        &mut self,
        send_enter: bool,
        long_touch: bool,
        numpad: bool,
    ) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job("Updating touch HOTP options\u{2026}", move || {
            let result = (|| -> Result<(), String> {
                let mut session = target.open().map_err(|e| e.to_string())?;
                session
                    .set_button_hotp_options(send_enter, long_touch, numpad)
                    .map_err(|e| e.to_string())
            })();
            Box::new(move |app: &mut App| {
                if app.selected_device != for_device {
                    app.log_moved_on(for_device.as_ref(), "updating touch HOTP options", &result);
                    return;
                }
                match result {
                    Ok(()) => {
                        app.otp_done("Touch HOTP options updated.".into());
                        if let Some(st) = app.otp.button_hotp_status.as_mut() {
                            st.send_enter = send_enter;
                            st.long_touch = long_touch;
                            st.numpad = numpad;
                        }
                    }
                    Err(e) => app.otp_failed(e),
                }
            })
        });
    }

    /// Erase every entry on the key.
    pub(crate) fn erase_all_otp(&mut self) {
        self.otp.error = None;
        let target = match self.otp_target() {
            Ok(t) => t,
            Err(e) => {
                self.otp.error = Some(e);
                return;
            }
        };
        let for_device = self.selected_device.clone();
        self.spawn_job(
            "Erasing all OTP entries \u{2014} touch your key\u{2026}",
            move || {
                let result = (|| -> Result<(), OtpTransportError> {
                    let mut session = target.open()?;
                    session.erase_all()
                })();
                Box::new(move |app: &mut App| {
                    if app.selected_device != for_device {
                        app.log_moved_on(for_device.as_ref(), "erasing all OTP entries", &result);
                        return;
                    }
                    match result {
                        Ok(()) => {
                            app.otp_done("All OTP entries erased.".into());
                            app.load_otp_entries();
                        }
                        Err(e) => app.otp_failed(e.to_string()),
                    }
                })
            },
        );
    }

    /// Render the OTP tab.
    pub(crate) fn cap_otp(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        // Auto-read once per selection (a hard error won't auto-retry).
        if !self.otp_tried && !self.busy() && self.otp.error.is_none() {
            self.otp_tried = true;
            self.load_otp_entries();
        }
        let now = unix_now();
        self.otp.expire_touch_codes(now);

        // Same header as the Authenticator tab: title and help dot, then
        // "+ Add entry", "Import file…" and the "…" menu. When the row runs
        // short "Import file…" moves into the menu, so the row stays one
        // line and the transport line below stays under the title.
        // "+ Add entry" and "Import file…" are dropped entirely on a key that
        // told us it has no on-device OTP function: there is nothing to add
        // to. Refresh stays, so the read can be retried.
        let buttons: &[crate::HeadButton<'_>] = if self.otp.totp_supported != Some(false) {
            &[
                crate::HeadButton::new("+ Add entry", BtnKind::Primary),
                crate::HeadButton::new("Import file\u{2026}", BtnKind::Default),
            ]
        } else {
            &[]
        };
        // The "…" menu's own items: HID-HOTP configure, the interface toggle,
        // the transport selector, the OTP PIN and fingerprint. Choices are
        // accumulated as locals and applied after the header, to keep `self`
        // borrows simple.
        let mut open_touch = false;
        let mut kbd_target: Option<bool> = None;
        let mut new_transport: Option<OtpTransportSel> = None;
        let mut pin_dialog_open: Option<PinDialogKind> = None;
        let mut pin_lock = false;
        let mut fp_toggle: Option<bool> = None;
        let help_active = self.help_open == Some("otp");
        let (dot, chosen) = {
            let otp = &self.otp;
            let mut menu = |ui: &mut egui::Ui| {
                ui.set_min_width(180.0);

                // Transport selector.
                ui.label(
                    egui::RichText::new("Transport")
                        .font(theme::f_reg(11.0))
                        .color(p.txt3),
                );
                for sel in [
                    OtpTransportSel::Auto,
                    OtpTransportSel::Hid,
                    OtpTransportSel::Ccid,
                ] {
                    if ui
                        .selectable_label(otp.transport == sel, sel.label())
                        .clicked()
                    {
                        new_transport = Some(sel);
                    }
                }
                ui.separator();

                // Configure HID-HOTP — disabled (with reason) when the
                // keyboard interface is off or unsupported.
                let touch_blocked = otp.touch_hotp_ok == Some(false);
                ui.add_enabled_ui(!touch_blocked, |ui| {
                    let r = ui.selectable_label(false, "Configure HID-HOTP\u{2026}");
                    let r = match otp.touch_hotp_why {
                        Some(why) if touch_blocked => r.on_disabled_hover_text(why),
                        _ => r,
                    };
                    if r.clicked() {
                        open_touch = true;
                    }
                });

                // Enable/Disable the keyboard-HID interface.
                if let Some(iface) = otp.iface {
                    let (label, target) = if iface.keyboard {
                        ("Disable HID-HOTP", false)
                    } else {
                        ("Enable HID-HOTP", true)
                    };
                    let would_underflow = !target && {
                        let after = IfaceState {
                            keyboard: false,
                            ..iface
                        };
                        after.enabled_count() < 2
                    };
                    // Enabling the keyboard interface is pointless on a
                    // model that doesn't have the HOTP-on-touch feature,
                    // so block it (the interface toggle only makes sense
                    // for keys that actually support it).
                    let unsupported = target && otp.hotp_supported == Some(false);
                    let blocked = would_underflow || unsupported;
                    ui.add_enabled_ui(!blocked, |ui| {
                        let r = ui.selectable_label(false, label);
                        let r = if unsupported {
                            r.on_disabled_hover_text(
                                "this key was supplied without the HOTP-on-touch \
                             function; keys aren't upgradable after purchase, so \
                             it can't be enabled here",
                            )
                        } else if would_underflow {
                            r.on_disabled_hover_text("at least two interfaces must stay enabled")
                        } else {
                            r
                        };
                        if r.clicked() {
                            kbd_target = Some(target);
                        }
                    });
                }

                // --- OTP PIN (R3.4+ privacy protection) ---
                ui.separator();
                ui.label(
                    egui::RichText::new("OTP PIN")
                        .font(theme::f_reg(11.0))
                        .color(p.txt3),
                );
                match otp.pin_set {
                    Some(false) => {
                        if ui.selectable_label(false, "Set PIN\u{2026}").clicked() {
                            pin_dialog_open = Some(PinDialogKind::Set);
                        }
                    }
                    Some(true) => {
                        if ui.selectable_label(false, "Change PIN\u{2026}").clicked() {
                            pin_dialog_open = Some(PinDialogKind::Change);
                        }
                        if ui.selectable_label(false, "Remove PIN\u{2026}").clicked() {
                            pin_dialog_open = Some(PinDialogKind::Remove);
                        }
                        // Lock is only meaningful once unlocked this session.
                        ui.add_enabled_ui(otp.pin.is_some(), |ui| {
                            if ui.selectable_label(false, "Lock now").clicked() {
                                pin_lock = true;
                            }
                        });
                    }
                    None => {
                        ui.add_enabled_ui(false, |ui| {
                            let _ = ui.selectable_label(false, "No PIN feature reported");
                        });
                    }
                }

                // Fingerprint protection (only meaningful once a PIN is
                // set, since enabling/disabling it authenticates with the
                // PIN). Requires an enrolled fingerprint on the key; the
                // device rejects enabling otherwise, surfaced as an error.
                if otp.pin_set == Some(true) {
                    ui.separator();
                    ui.label(
                        egui::RichText::new("Fingerprint")
                            .font(theme::f_reg(11.0))
                            .color(p.txt3),
                    );
                    // Some(false) -> offer Enable; Some(true) -> offer
                    // Disable; None (unknown) -> no toggle item.
                    let toggle = match otp.fp_enabled {
                        Some(false) => Some((true, "Enable fingerprint unlock\u{2026}")),
                        Some(true) => Some((false, "Disable fingerprint unlock\u{2026}")),
                        None => None,
                    };
                    if let Some((target, label)) = toggle {
                        if ui.selectable_label(false, label).clicked() {
                            fp_toggle = Some(target);
                        }
                    }
                }
            };
            crate::pane_head(
                ui,
                p,
                "On-device OTP",
                help_active,
                buttons,
                "otp_more_menu",
                Some(&mut menu),
            )
        };
        if let Some(r) = dot {
            self.on_help_dot(ui, &r, "otp");
        }
        match chosen {
            Some(0) => {
                // OtpAddDialog has a Drop impl (wipes the typed seed), so
                // `..Default` struct-update isn't allowed; build via default()
                // then flip `open`.
                let mut dlg = OtpAddDialog::default();
                dlg.open = true;
                self.otp.add = dlg;
                // A reopened dialog must default to masked, regardless of a
                // reveal toggle left set from a prior entry.
                self.secret_reveal.insert("otp-add-secret", false);
            }
            Some(1) => {
                if let Some(id) = self.selected_device.clone() {
                    self.import_pick_file(crate::import_flow::Origin::View(
                        crate::import_flow::DestKey {
                            device: id,
                            store: crate::import_flow::StoreKind::Token2Otp,
                        },
                    ));
                }
            }
            _ => {}
        }

        // Apply menu selections after the header.
        if let Some(sel) = new_transport {
            self.otp.transport = sel;
            self.otp.active = None;
            self.otp.serial = None;
            self.load_otp_entries();
        }
        if open_touch {
            let mut dlg = ButtonHotpDialog::default();
            dlg.open = true;
            if let Some(st) = self.otp.button_hotp_status {
                dlg.send_enter = st.send_enter;
                dlg.long_touch = st.long_touch;
                dlg.numpad = st.numpad;
            }
            self.otp.button_hotp = dlg;
            // A reopened dialog must default to masked, regardless of a
            // reveal toggle left set from a prior entry.
            self.secret_reveal.insert("otp-buttonhotp-secret", false);
        }
        if let Some(target) = kbd_target {
            self.otp.kbd_confirm = Some(KbdToggle {
                enable: target,
                typed: String::new(),
            });
        }
        if let Some(kind) = pin_dialog_open {
            self.otp.pin_dialog = Some(PinDialog::for_kind(kind));
        }
        if pin_lock {
            self.lock_otp_pin();
        }
        if let Some(enable) = fp_toggle {
            self.set_otp_fp_protection(enable);
        }
        // Transport + serial on their own line, so neither collides with the
        // controls on the header row.
        if self.otp.active.is_some() || self.otp.serial.is_some() {
            let mut bits: Vec<String> = Vec::new();
            if let Some(active) = self.otp.active {
                bits.push(format!("via {active}"));
            }
            if let Some(serial) = &self.otp.serial {
                bits.push(format!("S/N {serial}"));
            }
            ui.label(
                egui::RichText::new(bits.join("  \u{00b7}  "))
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
            );
        }
        ui.add_space(12.0);

        if let Some(info) = &self.otp.info {
            ui.colored_label(p.ok, info);
            ui.add_space(6.0);
        }
        if let Some(err) = &self.otp.error {
            ui.colored_label(p.err, err);
            ui.add_space(6.0);
        }

        self.render_otp_add_form(ui, p);
        self.render_pin_dialog(ui, p);
        self.render_button_hotp_form(ui, p);
        self.render_keyboard_confirm(ui, p);
        self.render_otp_delete_confirm(ui, p);

        if !self.otp.loaded {
            ui.label(
                egui::RichText::new("Reading entries\u{2026}")
                    .font(theme::f_reg(13.0))
                    .color(p.txt3),
            );
            return;
        }
        // The key answered the config read and reported no on-device OTP
        // function. Say so plainly, in place of a list and an "Erase all" button
        // that could only produce a protocol error. This is the quiet case where
        // the key talks to us correctly and simply lacks the feature; a key whose
        // config exchange itself fails leaves this `None` and still shows the
        // transport error above.
        if self.otp.totp_supported == Some(false) {
            theme::card_frame(p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new("This key does not have on-device OTP.")
                        .font(theme::f_sb(13.5))
                        .color(p.txt),
                );
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "The key reports that it was supplied without the on-device OTP \
                         function, so it can't store TOTP or HOTP entries. Token2 keys \
                         aren't upgradable after purchase \u{2014} the functions a key has \
                         are fixed when it is made, and OTP is a separate product \
                         configuration. Your other features on this key are unaffected.",
                    )
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
                );
            });
            return;
        }
        // Protected (R3.4+) key with no valid PIN yet: show the unlock prompt
        // instead of the (empty) list. Entering the PIN and unlocking reloads
        // the entries via the stored PIN.
        if self.otp.pin_required {
            let mut do_unlock = false;
            let mut do_fp = false;
            let fp_on = self.otp.fp_enabled == Some(true);
            theme::card_frame(p).show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    egui::RichText::new("This key's OTP codes are protected")
                        .font(theme::f_sb(13.5))
                        .color(p.txt),
                );
                ui.add_space(6.0);
                ui.label(
                    egui::RichText::new(if fp_on {
                        "Touch the fingerprint sensor, or enter the OTP PIN, to view codes."
                    } else {
                        "Enter the OTP PIN to view and manage codes."
                    })
                    .font(theme::f_reg(12.5))
                    .color(p.txt2),
                );
                ui.add_space(8.0);
                let resp = crate::SecretEdit::singleline(
                    &mut self.otp.pin_input,
                    crate::secret_id("otp-unlock-pin"),
                )
                .style(|e| {
                    e.margin(theme::TEXT_EDIT_MARGIN)
                        .hint_text("OTP PIN")
                        .desired_width(220.0)
                })
                .show_with_eye(ui, p);
                let entered = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if theme::key_button(ui, p, BtnKind::Primary, "Unlock", waiting.as_deref())
                        .clicked()
                        || entered
                    {
                        do_unlock = true;
                    }
                    if fp_on
                        && theme::key_button(
                            ui,
                            p,
                            BtnKind::Default,
                            "Touch fingerprint",
                            waiting.as_deref(),
                        )
                        .clicked()
                    {
                        do_fp = true;
                    }
                });
                if let Some(err) = &self.otp.error {
                    ui.add_space(6.0);
                    ui.label(
                        egui::RichText::new(err)
                            .font(theme::f_reg(12.0))
                            .color(p.err),
                    );
                }
            });
            if do_fp {
                self.unlock_otp_fingerprint();
            } else if do_unlock && !self.otp.pin_input.trim().is_empty() {
                // Refused while a job runs, before the typed PIN is taken: the
                // prompt stays for the next try.
                if self.refuse_if_busy() {
                    return;
                }
                self.otp.pin = Some(zeroize::Zeroizing::new(
                    self.otp.pin_input.trim().to_owned(),
                ));
                // `.clear()` only sets the length to zero — the PIN would stay
                // in the buffer verbatim. `wipe` is the helper the rest of the
                // GUI's secret fields use.
                wipe(&mut self.otp.pin_input);
                self.otp.pin_required = false;
                self.otp.error = None;
                self.otp.pin_submitted = true;
                self.load_otp_entries();
            }
            return;
        }

        if self.otp.rows.is_empty() && self.otp.error.is_none() {
            ui.label(
                egui::RichText::new("No OTP entries on this key.")
                    .font(theme::f_reg(13.0))
                    .color(p.txt3),
            );
            return;
        }

        let mut copy: Option<(String, String)> = None;
        let mut delete: Option<(String, String)> = None;
        let mut read_touch: Option<(String, String)> = None;
        // Which row shows the check after a copy, as the Authenticator rows do.
        let copied = self.copied.as_ref().map(|(k, _)| k.clone());
        let touch_codes = &self.otp.touch_codes;
        let mut wait_help: Option<egui::Response> = None;
        let wait_help_open = self.help_open == Some(crate::CODE_WAIT_HELP);
        // The filter only picks which rows draw: every click below names the
        // row it was drawn for, and the touch codes' expiry (above) and the
        // end-of-window reload keep reading every row.
        let needle = crate::list_filter::Needle::new(&self.list_filters.otp);
        // It matches the label as drawn, `Issuer:account`, so typing what is
        // on screen (`bank:c`) finds the row.
        let visible: Vec<&OtpRow> = self
            .otp
            .rows
            .iter()
            .filter(|row| needle.matches(&[&row.label()]))
            .collect();
        // An errored empty list gets no box, as an empty one does above.
        if !self.otp.rows.is_empty() {
            let id = self.list_filters.box_id("otp");
            crate::list_filter::filter_bar(
                ui,
                p,
                &mut self.list_filters.otp,
                id,
                "Filter entries\u{2026}",
                visible.len(),
                self.otp.rows.len(),
            );
        }
        theme::card_frame(p).show(ui, |ui| {
            // An empty list with an error still draws its (empty) card;
            // "No matches." is for rows the filter hid.
            if visible.is_empty() && !self.otp.rows.is_empty() {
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
                        let mut meta = format!("{}/{}", row.type_str, row.algo_str);
                        if row.button_required {
                            meta.push_str("  · touch");
                        }
                        ui.label(
                            egui::RichText::new(meta)
                                .font(theme::f_reg(12.0))
                                .color(p.txt3),
                        );
                    },
                    |ui| {
                        // Reading order, left to right: the code (or the
                        // way to read it), its countdown, copy, then delete;
                        // the same pieces, sizes and gaps as the
                        // Authenticator rows.
                        let rkey = (row.app_name.clone(), row.account_name.clone());
                        let copy_key = otp_copy_key(row);
                        let is_copied = copied.as_ref().is_some_and(|k| k == &copy_key);
                        // A code the listing read, or one read on touch, each
                        // with the window it was read for.
                        // TOTP codes count down on the entry's own time-step
                        // (30 or 60s, etc.; 30 if the record reported 0);
                        // HOTP codes are counter-based and have no window.
                        let shown =
                            row.code
                                .as_ref()
                                .map(|c| (c, row.code_window()))
                                .or_else(|| {
                                    touch_codes
                                        .get(&rkey)
                                        .filter(|c| c.shown_at(now))
                                        .map(|c| (&c.code, c.window))
                                });
                        match shown {
                            Some((code, window)) => {
                                let countdown = window.map(|w| crate::totp_countdown(p, now, &w));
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
                            }
                            None if row.button_required => {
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
                                    read_touch = Some(rkey);
                                }
                            }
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
                            delete = Some((row.app_name.clone(), row.account_name.clone()));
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

        // Erasing everything: a danger card under the list, shaped like the
        // Authenticator tab's "Reset applet" card.
        ui.add_space(14.0);
        if self.danger_card(
            ui,
            p,
            "otp-erase",
            "Erase all entries",
            "Erase all\u{2026}",
            "Deletes every OTP entry on this key. Cannot be undone.",
        ) {
            self.otp.confirm_delete = Some((String::new(), String::new())); // sentinel = erase-all
        }

        if let Some((key, code)) = copy {
            self.copied = Some((key, crate::now_secs_f64() + 1.2));
            self.copy_secret(ui.ctx(), code);
        }
        if let Some((a, acct)) = delete {
            self.otp.confirm_delete = Some((a, acct));
        }
        if let Some(r) = &wait_help {
            self.on_help_dot(ui, r, crate::CODE_WAIT_HELP);
        }
        if let Some((a, acct)) = read_touch {
            self.read_touch_otp_entry(a, acct);
        }
    }

    /// The add-entry form, shown inline when `add.open`.
    pub(crate) fn render_otp_add_form(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.otp.add.open {
            return;
        }
        let mut submit = false;
        let mut cancel = false;
        let card = theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new("Add OTP entry")
                    .font(theme::f_sb(13.5))
                    .color(p.txt),
            );
            ui.add_space(8.0);
            egui::Grid::new("otp_add_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    // A narrow window must not break a label mid-word
                    // ("Accou/nt"); the fields take the squeeze instead.
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    ui.label("Issuer / app");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.otp.add.app_name)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Account");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.otp.add.account_name)
                            .margin(theme::TEXT_EDIT_MARGIN),
                    );
                    ui.end_row();

                    ui.label("Secret (Base32)");
                    {
                        let mut rev = self
                            .secret_reveal
                            .get("otp-add-secret")
                            .copied()
                            .unwrap_or(false);
                        // Narrower in a narrow window (the eye button takes ~34 px),
                        // so the field stays inside the card.
                        let w = (ui.available_width() - 34.0).clamp(80.0, 260.0);
                        crate::secret_edit(
                            ui,
                            p,
                            &mut self.otp.add.secret,
                            &mut rev,
                            "",
                            w,
                            crate::secret_id("otp-add-secret"),
                        );
                        self.secret_reveal.insert("otp-add-secret", rev);
                    }
                    ui.end_row();

                    #[cfg(feature = "qr")]
                    {
                        ui.label("");
                        if crate::scan_qr_button(ui, p) {
                            self.otp_scan_qr();
                        }
                        ui.end_row();
                    }

                    ui.label("Type");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.otp.add.totp, true, "TOTP");
                        ui.selectable_value(&mut self.otp.add.totp, false, "HOTP");
                    });
                    ui.end_row();

                    ui.label("Algorithm");
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut self.otp.add.sha256, false, "SHA1");
                        ui.selectable_value(&mut self.otp.add.sha256, true, "SHA256");
                    });
                    ui.end_row();

                    ui.label("Digits");
                    ui.add(egui::DragValue::new(&mut self.otp.add.digits).range(4..=10));
                    ui.end_row();

                    if self.otp.add.totp {
                        ui.label("Period (s)");
                        ui.add(egui::DragValue::new(&mut self.otp.add.period).range(1..=120));
                        ui.end_row();
                    }

                    ui.label("Require touch");
                    ui.checkbox(&mut self.otp.add.require_touch, "");
                    ui.end_row();
                });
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
            self.otp.add.open = false;
            self.provision_otp();
        } else if cancel {
            self.otp.add = OtpAddDialog::default();
        }
    }

    /// The touch-HOTP form, shown inline when `button_hotp.open`. Configures the
    /// single HOTP-on-touch keystroke slot.
    fn render_button_hotp_form(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        if !self.otp.button_hotp.open {
            return;
        }
        let mut submit = false;
        let mut clear = false;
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
                self.help_dot(ui, p, "touch-hotp");
            });
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "The key types a fresh HOTP code as keyboard input when you touch it \
                     outside any session. One slot per key.",
                )
                .font(theme::f_reg(11.5))
                .color(p.txt3),
            );
            ui.add_space(8.0);
            // Show whether a seed is already provisioned in the slot, read from
            // the device config on load.
            match self.otp.button_hotp_status {
                Some(st) if st.configured => {
                    theme::pill(ui, "Seed configured", p.ok, p.ok_soft());
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(
                            "A seed is already set. Leave the secret blank and Save \
                             to change only the typing options; enter a new secret to \
                             replace the seed or change the digit length.",
                        )
                        .font(theme::f_reg(11.0))
                        .color(p.txt3),
                    );
                }
                Some(_) => {
                    theme::pill(ui, "No seed configured", p.txt3, p.line);
                }
                None => {
                    // Couldn't read the device config — most often because the
                    // full config block is only served over USB-HID, which
                    // Windows restricts for FIDO-class devices unless elevated.
                    // Don't claim "no seed"; say we can't tell.
                    theme::pill(ui, "Slot status unknown", p.txt3, p.line);
                    ui.add_space(4.0);
                    ui.label(
                        egui::RichText::new(
                            "Couldn't read the slot status from this key's config \
                             block. Provisioning still works; reload to retry.",
                        )
                        .font(theme::f_reg(11.0))
                        .color(p.txt3),
                    );
                }
            }
            ui.add_space(8.0);
            egui::Grid::new("button_hotp_grid")
                .num_columns(2)
                .spacing([10.0, 8.0])
                .show(ui, |ui| {
                    // As in the add-entry form: labels never break mid-word.
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let configured = matches!(
                        self.otp.button_hotp_status,
                        Some(st) if st.configured
                    );
                    ui.label(if configured {
                        "New secret (Base32)"
                    } else {
                        "Secret (Base32)"
                    });
                    let bh_hint = if configured {
                        "leave blank to keep current seed"
                    } else {
                        ""
                    };
                    {
                        let mut rev = self
                            .secret_reveal
                            .get("otp-buttonhotp-secret")
                            .copied()
                            .unwrap_or(false);
                        let w = (ui.available_width() - 34.0).clamp(80.0, 260.0);
                        crate::secret_edit(
                            ui,
                            p,
                            &mut self.otp.button_hotp.secret,
                            &mut rev,
                            bh_hint,
                            w,
                            crate::secret_id("otp-buttonhotp-secret"),
                        );
                        self.secret_reveal.insert("otp-buttonhotp-secret", rev);
                    }
                    ui.end_row();

                    // Digit length is only settable as part of a seed write
                    // (spec §1.7); there's no standalone command for it. So it's
                    // only editable when a secret is being entered — with a blank
                    // secret (options-only Save) the existing length is kept.
                    let seed_present = !self.otp.button_hotp.secret.trim().is_empty();
                    ui.label("Digits");
                    ui.add_enabled_ui(seed_present, |ui| {
                        ui.horizontal(|ui| {
                            ui.selectable_value(&mut self.otp.button_hotp.digits, 6u8, "6");
                            ui.selectable_value(&mut self.otp.button_hotp.digits, 8u8, "8");
                        });
                    })
                    .response
                    .on_disabled_hover_text(
                        "Digit length can only change when you set a new secret \u{2014} \
                         the key has no command to change it on its own.",
                    );
                    ui.end_row();

                    ui.label("Send Enter");
                    ui.checkbox(&mut self.otp.button_hotp.send_enter, "");
                    ui.end_row();

                    ui.label("Long touch (2s)");
                    ui.checkbox(&mut self.otp.button_hotp.long_touch, "");
                    ui.end_row();

                    ui.label("Numeric keypad");
                    ui.checkbox(&mut self.otp.button_hotp.numpad, "");
                    ui.end_row();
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
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::key_button(ui, p, BtnKind::Danger, "Clear slot", waiting.as_deref())
                        .clicked()
                    {
                        clear = true;
                    }
                });
            });
        });
        cancel |= self.esc_closes_form(ui.ctx(), card.response.rect);
        ui.add_space(10.0);
        if submit {
            self.otp.button_hotp.open = false;
            self.provision_button_hotp();
        } else if clear {
            self.otp.button_hotp.open = false;
            self.delete_button_hotp_slot();
        } else if cancel {
            self.otp.button_hotp = ButtonHotpDialog::default();
        }
    }

    /// Typed-phrase confirmation for the keyboard-HID enable/disable toggle.
    /// Mirrors the CLI's `interface` confirmation: this reconfigures the hardware,
    /// so the user must type an exact phrase before it applies.
    fn render_keyboard_confirm(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        let Some(tog) = self.otp.kbd_confirm.as_ref() else {
            return;
        };
        let enable = tog.enable;
        const PHRASE: &str = "change interface";
        let mut apply = false;
        let mut cancel = false;
        let card = theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let title = if enable {
                "Enable HID-HOTP (keyboard interface)?"
            } else {
                "Disable HID-HOTP (keyboard interface)?"
            };
            ui.colored_label(p.err, title);
            ui.add_space(4.0);
            ui.label(
                egui::RichText::new(
                    "This reconfigures the key's USB interfaces. The change takes effect \
                     after you re-plug the key. Disabling an interface removes the matching \
                     features until you re-enable it; if you disable the interface you are \
                     connected over, you may lose access to the key.",
                )
                .font(theme::f_reg(11.5))
                .color(p.txt3),
            );
            ui.add_space(8.0);
            ui.label(
                egui::RichText::new(format!("Type \u{201c}{PHRASE}\u{201d} to confirm:"))
                    .font(theme::f_reg(12.0))
                    .color(p.txt2),
            );
            if let Some(t) = self.otp.kbd_confirm.as_mut() {
                ui.add(
                    egui::TextEdit::singleline(&mut t.typed)
                        .margin(theme::TEXT_EDIT_MARGIN)
                        .desired_width(220.0),
                );
            }
            ui.add_space(8.0);
            let matched = self
                .otp
                .kbd_confirm
                .as_ref()
                .is_some_and(|t| t.typed.trim() == PHRASE);
            ui.horizontal(|ui| {
                ui.add_enabled_ui(matched, |ui| {
                    if theme::key_button(ui, p, BtnKind::Danger, "Apply", waiting.as_deref())
                        .clicked()
                    {
                        apply = true;
                    }
                });
                ui.add_space(6.0);
                if theme::button(ui, p, BtnKind::Default, "Cancel").clicked() {
                    cancel = true;
                }
            });
        });
        cancel |= self.esc_closes_form(ui.ctx(), card.response.rect);
        ui.add_space(10.0);
        if apply {
            self.otp.kbd_confirm = None;
            self.apply_keyboard_toggle(enable);
        } else if cancel {
            self.otp.kbd_confirm = None;
        }
    }

    /// Confirmation dialog for delete / erase-all.
    fn render_otp_delete_confirm(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let waiting = self.waiting_for().map(str::to_owned);
        let Some((app_name, account_name)) = self.otp.confirm_delete.clone() else {
            return;
        };
        let erase_all = app_name.is_empty() && account_name.is_empty();
        let mut confirm = false;
        let mut cancel = false;
        theme::card_frame(p).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let msg = if erase_all {
                "Erase ALL OTP entries on this key? This cannot be undone.".to_string()
            } else if app_name.is_empty() {
                format!("Delete OTP entry \"{account_name}\"?")
            } else {
                format!("Delete OTP entry \"{app_name}:{account_name}\"?")
            };
            ui.colored_label(p.err, msg);
            if erase_all {
                ui.add_space(4.0);
                ui.label(
                    egui::RichText::new(
                        "After you confirm, touch the key's sensor to complete the erase \
                         — the device waits for a physical touch.",
                    )
                    .font(theme::f_reg(11.5))
                    .color(p.txt3),
                );
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let label = if erase_all { "Erase all" } else { "Delete" };
                if theme::key_button(ui, p, BtnKind::Danger, label, waiting.as_deref()).clicked() {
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
            self.otp.confirm_delete = None;
            if erase_all {
                self.erase_all_otp();
            } else {
                self.delete_otp_entry(app_name, account_name);
            }
        } else if cancel {
            self.otp.confirm_delete = None;
        }
    }
}

/// The key a copied OTP code's check is shown under: apart from the
/// Authenticator rows' names, so a same-named account there shows no check.
fn otp_copy_key(row: &OtpRow) -> String {
    format!("otp\u{1f}{}\u{1f}{}", row.app_name, row.account_name)
}

/// SHA label for an OTP algorithm (the byte layer has only SHA1/SHA256).
fn otp_algo_str(a: keyroost_token2otp::Algorithm) -> &'static str {
    match a {
        keyroost_token2otp::Algorithm::Sha1 => "SHA1",
        keyroost_token2otp::Algorithm::Sha256 => "SHA256",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::list_filter::test_support::{
        click_at, ctx, has, palette, settle, x_icon_beside, PAGE,
    };
    use std::path::{Path, PathBuf};

    /// The start of a 30 s window, for the fake clock below.
    const START: u64 = 33_334 * 30;

    fn entry(account: &str, type_str: &'static str, touch: bool, period: u16) -> OtpRow {
        OtpRow {
            app_name: "Example".into(),
            account_name: account.into(),
            type_str,
            algo_str: "SHA1",
            button_required: touch,
            code: None,
            period,
            read_at: 0,
        }
    }

    fn key(account: &str) -> (String, String) {
        ("Example".into(), account.into())
    }

    /// The code a touch read at `now` stores for `row`, as
    /// `read_touch_otp_entry` builds it.
    fn touch_code(row: &OtpRow, now: u64) -> OtpTouchCode {
        OtpTouchCode {
            code: "123456".into(),
            window: row
                .is_totp()
                .then(|| CodeWindow::touch_read(now, row.period_secs()).1),
        }
    }

    /// On-device OTP tab: a touch TOTP code read at t counts down
    /// `period - t % period` seconds and is gone at the end of its window,
    /// with nothing but the clock moving. Read late in a window, it is the
    /// next window's code and says wait until that one begins. A record whose
    /// period reads 0 runs on 30 s.
    #[test]
    fn otp_touch_code_expires_at_its_window_end_and_waits_when_read_ahead() {
        let p = Palette::new(theme::Mode::Dark, Palette::ACCENTS[0], false);
        let countdown = |c: &OtpTouchCode, now| crate::totp_countdown(&p, now, &c.window.unwrap());
        let row = entry("alice", "TOTP", true, 0);
        assert_eq!(row.period_secs(), 30);
        let mut state = OtpState::default();
        for t in [START, START + 5, START + 19] {
            let code = touch_code(&row, t);
            assert_eq!(countdown(&code, t).text, format!("{}s", 30 - t % 30));
            state.touch_codes.insert(key("alice"), code);
        }
        assert!(state.shows_totp_code(), "it keeps the repaints coming");
        state.expire_touch_codes(START + 29);
        assert!(state.touch_codes[&key("alice")].shown_at(START + 29));
        state.expire_touch_codes(START + 30);
        assert!(state.touch_codes.is_empty(), "back to Read code");
        assert!(!state.shows_totp_code());

        let code = touch_code(&row, START + 25);
        let c = countdown(&code, START + 25);
        assert_eq!((c.text.as_str(), c.waiting), ("wait 5s", true));
        state.touch_codes.insert(key("alice"), code);
        state.expire_touch_codes(START + 59);
        assert_eq!(state.touch_codes.len(), 1);
        state.expire_touch_codes(START + 60);
        assert!(state.touch_codes.is_empty());

        // A 60 s entry read at :05 of its window: 55 s.
        let code = touch_code(&entry("bob", "TOTP", true, 60), 33_334 * 60 + 5);
        assert_eq!(countdown(&code, 33_334 * 60 + 5).text, "55s");
    }

    /// A listed code keeps the window it was read for, so one left on screen
    /// past it (a touch read holds the list's re-read back) shows as run out.
    #[test]
    fn a_listed_otp_code_runs_out_with_the_window_it_was_read_for() {
        let mut r = entry("alice", "TOTP", false, 30);
        r.read_at = START + 3;
        let w = r.code_window().unwrap();
        assert_eq!(w.left(START + 28).0, 2);
        assert!(w.expired(START + 32));
        assert!(entry("bob", "HOTP", false, 30).code_window().is_none());
    }

    /// A reload keeps a touch TOTP code until its window ends, but only for
    /// an entry still listed as one; an HOTP code goes with the reload, as
    /// it always did, and never expires on its own.
    #[test]
    fn a_reload_keeps_touch_totp_codes_in_their_window_and_drops_hotp_codes() {
        let totp = entry("alice", "TOTP", true, 30);
        let hotp = entry("carol", "HOTP", true, 0);
        let fill = |state: &mut OtpState| {
            state
                .touch_codes
                .insert(key("alice"), touch_code(&totp, START + 5));
            state
                .touch_codes
                .insert(key("carol"), touch_code(&hotp, START + 5));
            state
                .touch_codes
                .insert(key("gone"), touch_code(&totp, START + 5));
        };
        let mut state = OtpState::default();
        state.rows = vec![
            entry("alice", "TOTP", true, 30),
            entry("carol", "HOTP", true, 0),
        ];
        fill(&mut state);
        assert_eq!(state.touch_codes[&key("carol")].window, None);
        state.expire_touch_codes(u64::MAX - 1);
        assert!(
            state.touch_codes.contains_key(&key("carol")),
            "an HOTP code has no window"
        );

        fill(&mut state);
        state.keep_touch_codes(START + 29);
        let mut kept: Vec<_> = state.touch_codes.keys().cloned().collect();
        kept.sort();
        assert_eq!(kept, [key("alice")]);
        state.keep_touch_codes(START + 30);
        assert!(state.touch_codes.is_empty());
    }

    /// A config block of `len` bytes whose capability byte (9) is `ext`.
    fn config_block(len: usize, ext: u8) -> keyroost_token2otp::DeviceInfo {
        let mut raw = vec![0u8; len];
        if len > 9 {
            raw[9] = ext;
        }
        keyroost_token2otp::DeviceInfo::parse(&raw).expect("non-empty block parses")
    }

    #[test]
    fn a_full_config_block_decides_the_totp_gate_both_ways() {
        // Bit 1 of byte 9 is the advertised TOTP function.
        assert_eq!(totp_capability(Some(&config_block(10, 0x01))), Some(true));
        assert_eq!(totp_capability(Some(&config_block(10, 0x00))), Some(false));
        // Other capability bits must not be mistaken for it.
        assert_eq!(totp_capability(Some(&config_block(10, 0x1a))), Some(false));
        assert_eq!(totp_capability(Some(&config_block(64, 0x1b))), Some(true));
    }

    #[test]
    fn a_short_config_block_is_unknown_not_unsupported() {
        // Byte 9 is absent; the parser zero-fills it, which must NOT be read as
        // a key that lacks the function — that would hide the feature over any
        // transport whose firmware answers with a stub block.
        for len in 1..=9 {
            assert_eq!(totp_capability(Some(&config_block(len, 0))), None, "{len}");
        }
    }

    #[test]
    fn no_config_read_leaves_the_feature_offered() {
        // Hiding on a failed read would be worse than letting the attempt
        // report its own error, so an absent config means "unknown".
        assert_eq!(totp_capability(None), None);
    }

    #[test]
    fn auto_with_both_interfaces_keeps_the_reader_as_fallback() {
        // #82: some firmware answers the HID probe with a malformed status
        // word while its CCID side works fine. An Auto pick on a key with
        // both interfaces must carry the reader as a same-device fallback —
        // never silently bind to HID alone.
        let t = otp_target_for(
            OtpTransportSel::Auto,
            Some(Path::new("/dev/hidraw3")),
            Some("Acme CCID 00"),
        );
        assert_eq!(
            t,
            Ok(OtpTarget::HidThenReader(
                PathBuf::from("/dev/hidraw3"),
                "Acme CCID 00".into()
            ))
        );
    }

    #[test]
    fn auto_with_hid_only_is_a_plain_hid_target() {
        let t = otp_target_for(OtpTransportSel::Auto, Some(Path::new("/dev/hidraw3")), None);
        assert_eq!(t, Ok(OtpTarget::HidPath(PathBuf::from("/dev/hidraw3"))));
    }

    #[test]
    fn auto_falls_back_to_reader_when_no_hid() {
        let t = otp_target_for(OtpTransportSel::Auto, None, Some("Acme CCID 00"));
        assert_eq!(t, Ok(OtpTarget::Reader("Acme CCID 00".into())));
    }

    /// An OTP job's outcome shows in the pane and in the activity log; a
    /// failure is logged as one.
    #[test]
    fn otp_results_are_logged() {
        let mut app = App::default();
        app.otp_done("OTP entry deleted.".into());
        assert_eq!(app.otp.info.as_deref(), Some("OTP entry deleted."));
        app.otp_failed("the key did not return a code".into());
        assert_eq!(
            app.otp.error.as_deref(),
            Some("the key did not return a code")
        );
        let texts: Vec<(&str, bool)> = app
            .log
            .iter()
            .map(|l| (l.text.as_str(), matches!(l.severity, Severity::Err)))
            .collect();
        assert_eq!(
            texts,
            vec![
                ("OTP entry deleted", false),
                ("OTP: the key did not return a code", true)
            ]
        );
    }

    #[test]
    fn auto_errors_when_no_interface() {
        assert!(otp_target_for(OtpTransportSel::Auto, None, None).is_err());
    }

    #[test]
    fn hid_requires_a_hid_path() {
        assert_eq!(
            otp_target_for(
                OtpTransportSel::Hid,
                Some(Path::new("/dev/hidraw3")),
                Some("r")
            ),
            Ok(OtpTarget::HidPath(PathBuf::from("/dev/hidraw3")))
        );
        assert!(otp_target_for(OtpTransportSel::Hid, None, Some("r")).is_err());
    }

    #[test]
    fn ccid_requires_a_reader() {
        assert_eq!(
            otp_target_for(
                OtpTransportSel::Ccid,
                Some(Path::new("/dev/hidraw3")),
                Some("r")
            ),
            Ok(OtpTarget::Reader("r".into()))
        );
        assert!(
            otp_target_for(OtpTransportSel::Ccid, Some(Path::new("/dev/hidraw3")), None).is_err()
        );
    }

    fn row(app_name: &str, account: &str, code: Option<&str>, touch: bool, period: u16) -> OtpRow {
        OtpRow {
            app_name: app_name.into(),
            account_name: account.into(),
            type_str: "TOTP",
            algo_str: "SHA1",
            button_required: touch,
            code: code.map(str::to_owned),
            period,
            read_at: unix_now(),
        }
    }

    /// The On-device OTP tab of a key listing `rows`, already read.
    fn otp_app(rows: Vec<OtpRow>) -> App {
        let mut app = App {
            otp_tried: true,
            cap_tab: crate::ui::device::CapTab::Otp,
            ..Default::default()
        };
        app.otp.loaded = true;
        app.otp.rows = rows;
        app
    }

    fn otp(app: &mut App) -> impl FnMut(&mut egui::Ui) + '_ {
        let p = palette();
        move |ui| {
            egui::CentralPanel::default().show(ui, |ui| app.cap_otp(ui, &p));
        }
    }

    #[test]
    fn delete_on_a_filtered_otp_list_asks_for_that_entry() {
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
        let rows = pairs
            .iter()
            .map(|(a, b)| row(a, b, Some("111111"), false, 30))
            .collect();
        let ctx = ctx();
        let mut app = otp_app(rows);
        // What the row shows, `Issuer:account`, finds it.
        app.list_filters.otp = "bank:c".into();
        let (texts, _) = settle(&ctx, PAGE, otp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(has(&texts, "Bank:carol"), "{texts:?}");
        app.list_filters.otp = "carol".into();
        let (texts, shapes) = settle(&ctx, PAGE, otp(&mut app));
        assert!(has(&texts, "1 of 10"), "{texts:?}");
        assert!(!has(&texts, "GitHub:alice"), "{texts:?}");
        let x = x_icon_beside(&texts, &shapes, "Bank:carol");
        click_at(&ctx, PAGE, x, otp(&mut app));
        assert_eq!(
            app.otp.confirm_delete,
            Some(("Bank".into(), "carol".into()))
        );
        assert!(!app.busy());
    }

    #[test]
    fn hidden_otp_rows_still_expire_and_refresh() {
        let now = unix_now();
        let ctx = ctx();
        let mut app = otp_app(vec![
            row("GitHub", "alice", Some("111111"), false, 30),
            row("Example", "bob", Some("222222"), false, 60),
            row("Mail", "dan", None, true, 30),
            row("Bank", "carol", None, true, 30),
        ]);
        let pair = |a: &str, b: &str| (a.to_owned(), b.to_owned());
        app.otp.touch_codes.insert(
            pair("Mail", "dan"),
            OtpTouchCode {
                code: "999999".into(),
                window: Some(CodeWindow::for_time(0, 30)),
            },
        );
        app.otp.touch_codes.insert(
            pair("Bank", "carol"),
            OtpTouchCode {
                code: "424242".into(),
                // Read ahead two windows: its window begins at least 31 s
                // from now, so it is drawn, waiting, however the test is timed.
                window: Some(CodeWindow::for_time(now + 60, 30)),
            },
        );
        app.list_filters.otp = "zzz".into();
        assert_eq!(
            app.otp_refresh_period(),
            Some(30),
            "hidden rows still set the refresh"
        );
        let (texts, _) = settle(&ctx, PAGE, otp(&mut app));
        assert!(has(&texts, crate::list_filter::NO_MATCHES), "{texts:?}");
        assert!(!has(&texts, "424242"), "{texts:?}");
        assert!(!app.otp.touch_codes.contains_key(&pair("Mail", "dan")));
        assert!(app.otp.touch_codes.contains_key(&pair("Bank", "carol")));

        app.list_filters.otp.clear();
        let (texts, _) = settle(&ctx, PAGE, otp(&mut app));
        assert!(has(&texts, "424242"), "{texts:?}");
        // Its countdown runs to its own window, hidden or not.
        assert!(
            texts.iter().any(|(t, _)| t.starts_with("wait ")),
            "{texts:?}"
        );
        assert!(!has(&texts, "999999"), "{texts:?}");
        assert!(!app.busy());
    }
}

/// Randomized coverage (proptest, dev-only) for the endpoint chooser: the
/// full contract, over arbitrary interface combinations — never panics,
/// never invents an endpoint, fails closed when the pick is unsatisfiable.
#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;
    use std::path::{Path, PathBuf};

    fn any_sel() -> impl Strategy<Value = OtpTransportSel> {
        prop_oneof![
            Just(OtpTransportSel::Auto),
            Just(OtpTransportSel::Hid),
            Just(OtpTransportSel::Ccid),
        ]
    }

    proptest! {
        #[test]
        fn target_is_exactly_the_contracted_endpoint(
            sel in any_sel(),
            hid in proptest::option::of("[ -~]{1,16}"),
            reader in proptest::option::of("[ -~]{1,16}"),
        ) {
            let hid_path = hid.as_ref().map(PathBuf::from);
            let got = otp_target_for(sel, hid_path.as_deref(), reader.as_deref());
            // The contract, spelled out per selection: an explicit pick maps
            // to exactly that interface or fails; Auto prefers HID, falls
            // back to the reader, and errors only when neither exists.
            let expected = match sel {
                OtpTransportSel::Hid => hid_path.clone().map(OtpTarget::HidPath),
                OtpTransportSel::Ccid => reader.clone().map(OtpTarget::Reader),
                // Auto binds every interface the device offers: both → HID
                // first with the reader as same-device fallback (#82).
                OtpTransportSel::Auto => match (hid_path.clone(), reader.clone()) {
                    (Some(p), Some(r)) => Some(OtpTarget::HidThenReader(p, r)),
                    (Some(p), None) => Some(OtpTarget::HidPath(p)),
                    (None, Some(r)) => Some(OtpTarget::Reader(r)),
                    (None, None) => None,
                },
            };
            match expected {
                Some(t) => prop_assert_eq!(got, Ok(t)),
                None => prop_assert!(got.is_err(), "unsatisfiable pick must fail closed"),
            }
        }

        /// Whatever comes back Ok points at an interface the device really
        /// resolved — the chooser can never fabricate an endpoint (that would
        /// reopen the "first key on the bus" hole).
        #[test]
        fn ok_target_never_invents_an_endpoint(
            sel in any_sel(),
            hid in proptest::option::of("[ -~]{1,16}"),
            reader in proptest::option::of("[ -~]{1,16}"),
        ) {
            let hid_path = hid.as_ref().map(PathBuf::from);
            if let Ok(t) = otp_target_for(sel, hid_path.as_deref(), reader.as_deref()) {
                match t {
                    OtpTarget::HidPath(p) => {
                        prop_assert_eq!(Some(p.as_path()), hid_path.as_deref().map(Path::new));
                    }
                    OtpTarget::Reader(r) => prop_assert_eq!(Some(r.as_str()), reader.as_deref()),
                    OtpTarget::HidThenReader(p, r) => {
                        prop_assert_eq!(Some(p.as_path()), hid_path.as_deref().map(Path::new));
                        prop_assert_eq!(Some(r.as_str()), reader.as_deref());
                    }
                }
            }
        }
    }
}
