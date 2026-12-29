//! "Compare with another key…" on the FIDO2 tab's passkey list: which
//! passkeys are on only one of two connected keys, as `keyroostctl fido
//! credential compare` lists them (the matching is shared:
//! [`keyroost_resolve::cred_compare`]).
//!
//! Key A is the selected, unlocked key; key B is another connected one,
//! unlocked for this one read. Its PIN is used once and never kept, and
//! belongs to the key it was typed for: picking another key B wipes it.
//! Both keys are read afresh with every failed read an error, not from the
//! list the tab shows: that one leaves out what it couldn't read, which here
//! would read as "only on the other key". Nothing on either key is changed.

use eframe::egui;
use keyroost_ctap::client_pin::{built_in_uv, permissions, BuiltInUv, FingerAsk, PinUvAuthToken};
use keyroost_ctap::cred_mgmt::CredentialManager;
use keyroost_ctap::AuthenticatorInfo;
use keyroost_resolve::cred_compare::{
    compare_creds, read_credentials, same_physical, unavailable_parts, CompareCred,
};
use zeroize::Zeroizing;

use crate::ui::device::{Caps, Device, DeviceId, DeviceView};
use crate::ui::theme::{self, BtnKind, Palette};
use crate::{
    completion_still_valid, open_fido, pin_support, sanitize_shown, session_token, user_id_text,
    wipe, with_session_token, App, CapTab, FidoSubview, FidoTarget, FingerPrompt, PinSupport,
    SessionOpError, SessionUnlock, Severity, TypedSecrets,
};

/// The button on the passkey list, and its hover with no second key.
pub(crate) const BUTTON: &str = "Compare with another key\u{2026}";
const NO_SECOND_KEY: &str = "Connect a second FIDO2 key to compare.";

/// What the form says about the comparison before it runs.
const WHAT_IT_DOES: &str = "Lists the passkeys found on only one of the two keys. \
     Nothing on either key is changed.";
/// What a comparison can't see: a second-factor sign-in leaves nothing on
/// the key to list.
const WHAT_IT_MISSES: &str = "Only passkeys stored on a key can be compared. An account that \
     uses the key just as a second step isn't listed on either.";

/// The open dialog. Boxed where it is kept: the PIN box is known by its
/// buffer's address.
pub(crate) struct CompareDialog {
    /// Key A, the key it was opened on. Another selection closes it.
    a: DeviceId,
    label_a: String,
    b: Option<KeyB>,
    /// Key B's PIN.
    pin: String,
    error: Option<String>,
    result: Option<Comparison>,
}

/// The key picked as key B.
struct KeyB {
    id: DeviceId,
    label: String,
    /// What its own info said: whether a fingerprint can unlock it too, or
    /// why it can't be compared. `None` until read.
    ready: Option<Result<bool, String>>,
}

impl TypedSecrets for CompareDialog {
    fn secrets_mut(&mut self) -> Vec<&mut String> {
        vec![&mut self.pin]
    }
}

impl Drop for CompareDialog {
    fn drop(&mut self) {
        self.wipe_typed();
    }
}

/// A finished comparison.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Comparison {
    only_a: Vec<CompareCred>,
    only_b: Vec<CompareCred>,
    on_both: usize,
    total_a: usize,
    total_b: usize,
    /// "1 relying party on key A": what couldn't be listed.
    unavailable: Vec<String>,
}

/// One key's passkeys, and how many of its sites couldn't be listed.
type Read = (Vec<CompareCred>, usize);

impl Comparison {
    fn new(a: &Read, b: &Read) -> Self {
        let (only_a, only_b, on_both) = compare_creds(&a.0, &b.0);
        let owned = |v: Vec<&CompareCred>| v.into_iter().cloned().collect();
        Comparison {
            only_a: owned(only_a),
            only_b: owned(only_b),
            on_both: on_both.len(),
            total_a: a.0.len(),
            total_b: b.0.len(),
            unavailable: unavailable_parts(a.1, b.1),
        }
    }

    /// The one-line answer.
    fn summary(&self) -> String {
        let complete = self.unavailable.is_empty();
        if !self.only_a.is_empty() || !self.only_b.is_empty() {
            return format!(
                "Key A holds {}, key B holds {}. On both: {}.",
                passkeys(self.total_a),
                passkeys(self.total_b),
                self.on_both
            );
        }
        match (self.on_both, complete) {
            (0, true) => "There are no passkeys on either key.".into(),
            (0, false) => "No passkey could be read on either key.".into(),
            (n, true) => format!("Both keys hold the same {}.", passkeys(n)),
            (n, false) => format!(
                "Both keys hold the same {} that could be read.",
                passkeys(n)
            ),
        }
    }

    /// The warning over an answer that isn't the whole one.
    fn incomplete(&self) -> Option<String> {
        (!self.unavailable.is_empty()).then(|| {
            format!(
                "The comparison is incomplete: the passkeys of {} could not be read.",
                self.unavailable.join(" and ")
            )
        })
    }
}

fn passkeys(n: usize) -> String {
    format!("{n} passkey{}", if n == 1 { "" } else { "s" })
}

/// Why a comparison ended early, and on which key.
enum Failure {
    A(SessionOpError),
    B(String),
}

/// Whether the key can be key B, by its own info: `Ok(true)` when a
/// fingerprint can unlock it as well as the PIN, `Err` with what to say
/// when it can't be read. Asked before any PIN is typed.
fn readiness(info: &AuthenticatorInfo) -> Result<bool, String> {
    let lists =
        info.option("credMgmt") == Some(true) || info.option("credentialMgmtPreview") == Some(true);
    if !lists {
        return Err("This key doesn't offer a list of its passkeys.".into());
    }
    if info.force_pin_change == Some(true) {
        return Err("This key's PIN has to be changed first, on its FIDO2 tab.".into());
    }
    let finger = built_in_uv(info) == BuiltInUv::Ready;
    if !finger && pin_support(Some(info)) != PinSupport::Set {
        return Err("This key has no FIDO2 PIN yet. Set one on its FIDO2 tab first.".into());
    }
    Ok(finger)
}

/// Where a key's FIDO2 side is reached, as `App::selected_fido_target`.
pub(crate) fn fido_target_of(d: &Device) -> Option<FidoTarget> {
    if let Some(p) = d.hid_path.clone() {
        return Some(FidoTarget::Hid(p));
    }
    d.reader
        .clone()
        .filter(|_| d.caps.has(Caps::FIDO2))
        .map(FidoTarget::Pcsc)
}

/// The keys that can be key B to `a`, in the sidebar's order.
fn candidates<'d>(devices: &'d [Device], a: &DeviceId) -> Vec<&'d Device> {
    let Some(a) = devices.iter().find(|d| &d.id == a) else {
        return Vec::new();
    };
    devices
        .iter()
        .filter(|d| d.caps.has(Caps::FIDO2) && fido_target_of(d).is_some())
        .filter(|d| !same_physical(d, a))
        .collect()
}

/// A key as the dialog names it: its title, with its serial when another
/// connected key has the same title.
fn key_label(devices: &[Device], d: &Device) -> String {
    let title = d.title();
    let shared = devices.iter().filter(|o| o.title() == title).count() > 1;
    let label = if shared && !d.serial.is_empty() {
        format!("{title} \u{b7} #{}", d.serial)
    } else {
        title.into_owned()
    };
    sanitize_shown(&label)
}

/// Read key B's passkeys, unlocking it for this read alone.
fn read_b(
    target: &FidoTarget,
    unlock: &SessionUnlock,
    prompt: &FingerPrompt,
) -> Result<Read, String> {
    let (mut dev, cbor, _init) = open_fido(target)?;
    if !cbor {
        return Err("device is U2F-only".into());
    }
    let info = keyroost_ctap::get_info(&mut dev).map_err(|e| e.to_string())?;
    readiness(&info)?;
    let token = session_token(
        &mut dev,
        &info,
        unlock,
        permissions::CREDENTIAL_MANAGEMENT,
        prompt,
        FingerAsk::Unlock,
    )
    .map_err(|e| e.to_string())?;
    let mut mgr = CredentialManager::new(&mut dev, token, &info).map_err(|e| e.to_string())?;
    read_credentials(&mut mgr).map_err(|e| e.to_string())
}

/// Read key A's passkeys with its session. Returns the token that worked:
/// a token another program ended is replaced once.
fn read_a(
    target: &FidoTarget,
    token: PinUvAuthToken,
    unlock: &SessionUnlock,
    prompt: &FingerPrompt,
) -> Result<(Read, PinUvAuthToken), SessionOpError> {
    let (mut dev, _cbor, _init) = open_fido(target).map_err(SessionOpError::msg)?;
    let info = keyroost_ctap::get_info(&mut dev).map_err(SessionOpError::from_ctap)?;
    with_session_token(&mut dev, &info, token, unlock, prompt, |dev, token| {
        read_credentials(&mut CredentialManager::new(dev, token.clone(), &info)?)
    })
    .map_err(SessionOpError::from_ctap)
}

impl App {
    /// The button on the passkey list; without a second key it is off and
    /// says what is missing. Returns whether it was clicked.
    pub(crate) fn compare_button(&self, ui: &mut egui::Ui, p: &Palette) -> bool {
        let any = self
            .selected_device
            .as_ref()
            .is_some_and(|a| !candidates(&self.devices, a).is_empty());
        if !any {
            theme::button_disabled(ui, p, BUTTON).on_hover_text(NO_SECOND_KEY);
            return false;
        }
        theme::key_button(ui, p, BtnKind::Default, BUTTON, self.waiting_for()).clicked()
    }

    /// Open the dialog on the selected key.
    pub(crate) fn open_compare(&mut self) {
        let Some(a) = self.selected_device() else {
            return;
        };
        self.security_keys.compare = Some(Box::new(CompareDialog {
            a: a.id.clone(),
            label_a: key_label(&self.devices, a),
            b: None,
            pin: String::new(),
            error: None,
            result: None,
        }));
    }

    /// Make `id` key B. The PIN typed for another key goes.
    fn compare_pick(&mut self, id: &DeviceId) {
        let label = self
            .devices
            .iter()
            .find(|d| &d.id == id)
            .map(|d| key_label(&self.devices, d));
        let (Some(label), Some(d)) = (label, self.security_keys.compare.as_mut()) else {
            return;
        };
        if d.b.as_ref().is_some_and(|b| &b.id == id) {
            return;
        }
        wipe(&mut d.pin);
        self.scrub_key_secrets = true;
        d.error = None;
        d.b = Some(KeyB {
            id: id.clone(),
            label,
            ready: None,
        });
    }

    /// Ask key B's own info, which needs no PIN and no touch.
    fn compare_check_b(&mut self) {
        if self.busy() {
            return; // the next frame asks again
        }
        let Some(id) = self
            .security_keys
            .compare
            .as_ref()
            .and_then(|d| d.b.as_ref())
            .map(|b| b.id.clone())
        else {
            return;
        };
        let target = self
            .devices
            .iter()
            .find(|d| d.id == id)
            .and_then(fido_target_of);
        let Some(target) = target else {
            return;
        };
        self.spawn_job_on(Some(&id.clone()), "Reading key\u{2026}", move || {
            let ready = open_fido(&target).and_then(|(mut dev, cbor, _init)| {
                if !cbor {
                    return Err("This key is U2F-only: it holds no passkeys.".into());
                }
                let info = keyroost_ctap::get_info(&mut dev).map_err(|e| e.to_string())?;
                readiness(&info)
            });
            Box::new(move |app: &mut App| {
                if let Some(b) = app
                    .security_keys
                    .compare
                    .as_mut()
                    .and_then(|d| d.b.as_mut())
                    .filter(|b| b.id == id)
                {
                    b.ready = Some(ready);
                }
            })
        });
    }

    /// Compare the two keys, unlocking key B with its typed PIN or, with
    /// `finger`, a touch of its sensor.
    fn run_compare(&mut self, finger: bool) {
        // Before the PIN is taken: a refused job would drop it.
        if self.refuse_if_busy() {
            return;
        }
        let Some(target_a) = self.selected_fido_target() else {
            return;
        };
        let Some(session) = self.fido_session() else {
            return;
        };
        let (token, unlock_a) = (session.token.clone(), session.unlock.clone());
        let Some(d) = self.security_keys.compare.as_mut() else {
            return;
        };
        let Some(b) = d.b.as_ref().map(|b| b.id.clone()) else {
            return;
        };
        let Some(target_b) = self
            .devices
            .iter()
            .find(|k| k.id == b)
            .and_then(fido_target_of)
        else {
            d.error = Some("Key B is no longer connected.".into());
            return;
        };
        let unlock_b = if finger {
            wipe(&mut d.pin);
            SessionUnlock::Fingerprint
        } else {
            SessionUnlock::Pin(Zeroizing::new(std::mem::take(&mut d.pin)))
        };
        d.error = None;
        self.scrub_key_secrets = true;
        let a = self.selected_device.clone();
        let prompt = self.security_keys.finger_prompt.clone();
        self.spawn_job("Comparing passkeys\u{2026}", move || {
            // Key B first: a refused PIN ends it before key A is read.
            let read_b = read_b(&target_b, &unlock_b, &prompt).map_err(Failure::B);
            drop(unlock_b);
            let mut fresh = None;
            let result = read_b.and_then(|read_b| {
                let (read_a, token) =
                    read_a(&target_a, token, &unlock_a, &prompt).map_err(Failure::A)?;
                fresh = Some(token);
                Ok(Comparison::new(&read_a, &read_b))
            });
            Box::new(move |app: &mut App| {
                if let Some(token) = fresh {
                    app.keep_session_token(a.as_ref(), token);
                }
                app.apply_compare(a.as_ref(), &b, result);
            })
        });
    }

    /// The end of a comparison of `a` with `b`. A dialog closed meanwhile
    /// stays closed.
    fn apply_compare(
        &mut self,
        a: Option<&DeviceId>,
        b: &DeviceId,
        result: Result<Comparison, Failure>,
    ) {
        if !completion_still_valid(a, self.selected_device.as_ref()) {
            return;
        }
        let shown = |d: &CompareDialog| Some(&d.a) == a && d.b.as_ref().is_some_and(|k| &k.id == b);
        let (line, result) = match result {
            Ok(done) => {
                self.log(Severity::Ok, "Passkeys compared with another key");
                (None, Some(done))
            }
            Err(Failure::A(e)) => {
                self.fail_session_op(&e, "comparing passkeys failed");
                (Some(format!("Key A: {e}")), None)
            }
            Err(Failure::B(e)) => {
                self.log(
                    Severity::Err,
                    format!("FIDO2: comparing passkeys failed: key B: {e}"),
                );
                (Some(format!("Key B: {e}")), None)
            }
        };
        if let Some(d) = self
            .security_keys
            .compare
            .as_mut()
            .filter(|d| shown(d.as_ref()))
        {
            d.error = line;
            d.result = result;
        }
    }

    /// The dialog. Shown only over the passkey list of the unlocked key it
    /// was opened on (KEY-008): another tab, another key or a lock closes it,
    /// with what it lists.
    pub(crate) fn render_compare_dialog(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(d) = self.security_keys.compare.as_ref() else {
            return;
        };
        let showing = self.cap_tab == CapTab::Fido2
            && self.security_keys.subview == FidoSubview::Passkeys
            && completion_still_valid(Some(&d.a), self.selected_device.as_ref())
            && self.fido_session().is_some();
        if !showing {
            self.security_keys.compare = None;
            self.scrub_key_secrets = true;
            return;
        }
        let close = if d.result.is_some() {
            self.render_compare_result(ctx, p)
        } else {
            self.render_compare_form(ctx, p)
        };
        if close {
            self.security_keys.compare = None;
            self.scrub_key_secrets = true;
        }
    }

    /// Pick key B and unlock it. Returns whether to close.
    fn render_compare_form(&mut self, ctx: &egui::Context, p: &Palette) -> bool {
        let waiting = self.waiting_for().map(str::to_owned);
        let busy = self.busy();
        let keys: Vec<(DeviceId, String)> = {
            let a = self.security_keys.compare.as_ref().map(|d| d.a.clone());
            a.map(|a| {
                candidates(&self.devices, &a)
                    .into_iter()
                    .map(|k| (k.id.clone(), key_label(&self.devices, k)))
                    .collect()
            })
            .unwrap_or_default()
        };
        // The first key that qualifies until another is picked, and again
        // when the picked one was unplugged.
        let picked = self
            .security_keys
            .compare
            .as_ref()
            .and_then(|d| d.b.as_ref())
            .map(|b| b.id.clone());
        if !busy && !keys.iter().any(|(id, _)| Some(id) == picked.as_ref()) {
            match keys.first().map(|(id, _)| id.clone()) {
                Some(first) => self.compare_pick(&first),
                None => {
                    if let Some(d) = self.security_keys.compare.as_mut() {
                        wipe(&mut d.pin);
                        d.b = None;
                    }
                }
            }
        }
        let unread = |d: &CompareDialog| d.b.as_ref().is_some_and(|b| b.ready.is_none());
        if self.security_keys.compare.as_deref().is_some_and(unread) {
            self.compare_check_b();
        }
        let Some(d) = self.security_keys.compare.as_deref_mut() else {
            return true;
        };
        let (mut pick, mut run, mut finger, mut cancel) = (None, false, false, false);
        let closed =
            Self::modal_window(ctx, p, "passkey_compare", "Compare passkeys", 340.0, |ui| {
                let note = |ui: &mut egui::Ui, text: &str| {
                    ui.label(
                        egui::RichText::new(text)
                            .font(theme::f_reg(12.0))
                            .color(p.txt3),
                    );
                };
                ui.label(WHAT_IT_DOES);
                ui.add_space(8.0);
                key_line(ui, p, "Key A", &d.label_a);
                let Some(b) = d.b.as_ref() else {
                    ui.add_space(4.0);
                    note(ui, NO_SECOND_KEY);
                    ui.add_space(8.0);
                    cancel = theme::button(ui, p, BtnKind::Default, "Cancel").clicked();
                    return;
                };
                if keys.len() > 1 {
                    ui.horizontal(|ui| {
                        key_name(ui, p, "Key B");
                        ui.add_enabled_ui(!busy, |ui| {
                            egui::ComboBox::from_id_salt("passkey-compare-b")
                                .width(220.0)
                                .selected_text(b.label.as_str())
                                .show_ui(ui, |ui| {
                                    for (id, label) in &keys {
                                        if ui.selectable_label(*id == b.id, label).clicked() {
                                            pick = Some(id.clone());
                                        }
                                    }
                                });
                        });
                    });
                } else {
                    key_line(ui, p, "Key B", &b.label);
                }
                ui.add_space(6.0);
                let mut can_run = false;
                match &b.ready {
                    None => note(ui, "Reading key B\u{2026}"),
                    Some(Err(why)) => {
                        ui.colored_label(p.warn, format!("Key B: {why}"));
                    }
                    Some(Ok(by_finger)) => {
                        crate::pin_field(ui, p, "Key B's PIN", &mut d.pin);
                        can_run = !d.pin.is_empty();
                        if *by_finger {
                            ui.add_space(4.0);
                            finger = theme::key_button(
                                ui,
                                p,
                                BtnKind::Default,
                                "Touch fingerprint",
                                waiting.as_deref(),
                            )
                            .on_hover_text("Unlock key B with its fingerprint sensor instead")
                            .clicked();
                        }
                    }
                }
                if let Some(e) = &d.error {
                    ui.add_space(4.0);
                    ui.colored_label(p.err, e);
                }
                ui.add_space(8.0);
                note(ui, WHAT_IT_MISSES);
                ui.add_space(8.0);
                match theme::dialog_buttons(
                    ui,
                    p,
                    "Compare",
                    BtnKind::Primary,
                    can_run,
                    waiting.as_deref(),
                ) {
                    theme::DialogChoice::Act => run = can_run,
                    theme::DialogChoice::Cancel => cancel = true,
                    theme::DialogChoice::None => {}
                }
            });
        if let Some(id) = pick {
            self.compare_pick(&id);
        } else if finger || run {
            self.run_compare(finger);
        }
        cancel || closed
    }

    /// What the comparison found. Returns whether to close.
    fn render_compare_result(&mut self, ctx: &egui::Context, p: &Palette) -> bool {
        let Some(d) = self.security_keys.compare.as_deref() else {
            return true;
        };
        let (Some(b), Some(r)) = (d.b.as_ref(), d.result.as_ref()) else {
            return true;
        };
        let mut done = false;
        let closed = Self::modal_window(
            ctx,
            p,
            "passkey_compared",
            "Compare passkeys",
            460.0,
            |ui| {
                key_line(ui, p, "Key A", &d.label_a);
                key_line(ui, p, "Key B", &b.label);
                ui.add_space(6.0);
                ui.label(r.summary());
                if let Some(w) = r.incomplete() {
                    ui.add_space(4.0);
                    ui.colored_label(p.warn, w);
                }
                let room = (ctx.content_rect().height() - 260.0).max(120.0);
                egui::ScrollArea::vertical()
                    .max_height(room)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        for (side, only) in [("A", &r.only_a), ("B", &r.only_b)] {
                            if only.is_empty() {
                                continue;
                            }
                            ui.add_space(10.0);
                            ui.label(
                                egui::RichText::new(format!("Only on key {side} ({})", only.len()))
                                    .font(theme::f_sb(13.0))
                                    .color(p.txt),
                            );
                            for c in only {
                                ui.add_space(5.0);
                                passkey_row(ui, p, c);
                            }
                        }
                    });
                ui.add_space(10.0);
                done = theme::done_button(ui, p);
            },
        );
        done || closed
    }
}

fn key_name(ui: &mut egui::Ui, p: &Palette, name: &str) {
    crate::fixed_label(
        ui,
        [48.0, 22.0],
        egui::Label::new(
            egui::RichText::new(name)
                .font(theme::f_sb(12.5))
                .color(p.txt3),
        ),
    );
}

fn key_line(ui: &mut egui::Ui, p: &Palette, name: &str, label: &str) {
    ui.horizontal(|ui| {
        key_name(ui, p, name);
        ui.add(egui::Label::new(label).wrap());
    });
}

/// One passkey: its site, its account, and the user ID, which always shows,
/// as in `fido credential compare`: it is what tells two passkeys with the
/// same site and names apart.
fn passkey_row(ui: &mut egui::Ui, p: &Palette, c: &CompareCred) {
    let site = match &c.rp_name {
        Some(name) => format!("{}  ({name})", c.rp_id),
        None => c.rp_id.clone(),
    };
    ui.add(egui::Label::new(sanitize_shown(&site)).wrap());
    let mut small = |text: String, font| {
        if !text.is_empty() {
            ui.add(egui::Label::new(egui::RichText::new(text).font(font).color(p.txt2)).wrap());
        }
    };
    let names: Vec<&str> = [&c.user_name, &c.user_display_name]
        .into_iter()
        .flatten()
        .map(String::as_str)
        .filter(|n| !n.is_empty())
        .collect();
    small(sanitize_shown(&names.join(" \u{b7} ")), theme::f_reg(12.0));
    let id = user_id_text(&c.user_id);
    if !id.is_empty() {
        small(format!("User ID {id}"), theme::f_mono(11.0));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{key_event, unlocked_session, Keyboard};
    use crate::ui::device::DeviceKind;
    use crate::ui::theme::Mode;

    fn palette() -> Palette {
        Palette::new(Mode::Dark, Palette::ACCENTS[0], false)
    }

    fn key(id: &str, name: &str, caps: Caps, hid: Option<&str>) -> Device {
        Device {
            id: id.into(),
            name: Some(name.into()),
            vendor: String::new(),
            model: String::new(),
            serial: id.into(),
            transport: "USB".into(),
            firmware: String::new(),
            caps,
            unverified: Caps::default(),
            kind: DeviceKind::Key,
            hid_path: hid.map(Into::into),
            reader: None,
            hid_serial: None,
            former_serial: None,
            naming: Default::default(),
            smart_card_unlisted: false,
            key_serial: None,
        }
    }

    fn fido() -> Caps {
        let mut c = Caps::default();
        c.insert(Caps::FIDO2);
        c
    }

    fn info(options: &[(&str, bool)]) -> AuthenticatorInfo {
        AuthenticatorInfo {
            options: options.iter().map(|(k, v)| ((*k).into(), *v)).collect(),
            ..Default::default()
        }
    }

    fn cred(rp: &str, id: &[u8]) -> CompareCred {
        CompareCred {
            rp_id: rp.into(),
            rp_name: None,
            user_id: id.to_vec(),
            user_name: Some("me".into()),
            user_display_name: None,
        }
    }

    /// Key AAA selected and unlocked on its passkey list, with BBB and CCC
    /// connected too, and the dialog open with BBB ready for its PIN.
    fn app() -> App {
        let mut app = App {
            selected_device: Some("AAA".into()),
            devices: vec![
                key("AAA", "Daily", fido(), Some("/a")),
                key("BBB", "Backup", fido(), Some("/b")),
                key("CCC", "Spare", fido(), Some("/c")),
            ],
            cap_tab: CapTab::Fido2,
            ..Default::default()
        };
        app.security_keys.session = Some(unlocked_session(0));
        app.security_keys.session_device = Some("AAA".into());
        app.open_compare();
        app.compare_pick(&"BBB".into());
        ready(&mut app);
        app
    }

    fn ready(app: &mut App) {
        let d = app.security_keys.compare.as_mut().unwrap();
        d.b.as_mut().unwrap().ready = Some(Ok(false));
    }

    fn dialog(app: &App) -> &CompareDialog {
        app.security_keys.compare.as_ref().expect("open")
    }

    /// Key B is another FIDO2 key keyroost can reach: never key A itself,
    /// under whatever row, nor a token without FIDO2.
    #[test]
    fn key_b_is_another_fido2_key() {
        let devices = vec![
            key("AAA", "Daily", fido(), Some("/a")),
            key("alias", "Daily too", fido(), Some("/a")),
            key("BBB", "Backup", fido(), Some("/b")),
            key("card", "Unreachable", fido(), None),
            key("molto", "Token", Caps::default(), Some("/m")),
        ];
        let ids: Vec<&str> = candidates(&devices, &"AAA".into())
            .iter()
            .map(|d| d.id.as_str())
            .collect();
        assert_eq!(ids, ["BBB"]);
        assert!(candidates(&devices, &"gone".into()).is_empty());
    }

    #[test]
    fn keys_with_one_title_are_told_apart_by_serial() {
        let devices = vec![
            key("111", "YubiKey", fido(), Some("/a")),
            key("222", "YubiKey", fido(), Some("/b")),
            key("333", "Backup", fido(), Some("/c")),
        ];
        assert_eq!(key_label(&devices, &devices[1]), "YubiKey \u{b7} #222");
        assert_eq!(key_label(&devices, &devices[2]), "Backup");
    }

    /// What stops key B is said before a PIN is asked for.
    #[test]
    fn readiness_says_what_stops_key_b() {
        let ok = info(&[("credMgmt", true), ("clientPin", true)]);
        assert_eq!(readiness(&ok), Ok(false));
        let preview = info(&[("credentialMgmtPreview", true), ("clientPin", true)]);
        assert_eq!(readiness(&preview), Ok(false));
        let finger = info(&[
            ("credMgmt", true),
            ("clientPin", true),
            ("uv", true),
            ("pinUvAuthToken", true),
        ]);
        assert_eq!(readiness(&finger), Ok(true));
        let no_list = info(&[("clientPin", true)]);
        assert!(readiness(&no_list).unwrap_err().contains("list"));
        let no_pin = info(&[("credMgmt", true), ("clientPin", false)]);
        assert!(readiness(&no_pin).unwrap_err().contains("no FIDO2 PIN"));
        let mut change = ok;
        change.force_pin_change = Some(true);
        assert!(readiness(&change).unwrap_err().contains("changed first"));
    }

    #[test]
    fn the_answer_reads_plainly_and_never_claims_more_than_was_read() {
        let (x, y, z) = (cred("x", b"1"), cred("y", b"2"), cred("z", b"3"));
        let new = |a: &[&CompareCred], ua, b: &[&CompareCred], ub| {
            let own = |v: &[&CompareCred]| v.iter().map(|c| (*c).clone()).collect();
            Comparison::new(&(own(a), ua), &(own(b), ub))
        };
        let r = new(&[&x, &y], 0, &[&y, &z], 0);
        assert_eq!((&r.only_a[..], &r.only_b[..]), (&[x.clone()][..], &[z][..]));
        assert_eq!(
            r.summary(),
            "Key A holds 2 passkeys, key B holds 2 passkeys. On both: 1."
        );
        assert_eq!(r.incomplete(), None);
        assert_eq!(
            new(&[&x], 0, &[&x], 0).summary(),
            "Both keys hold the same 1 passkey."
        );
        assert_eq!(
            new(&[], 0, &[], 0).summary(),
            "There are no passkeys on either key."
        );
        let part = new(&[&x], 1, &[&x], 2);
        assert_eq!(
            part.summary(),
            "Both keys hold the same 1 passkey that could be read."
        );
        assert_eq!(
            part.incomplete().unwrap(),
            "The comparison is incomplete: the passkeys of 1 relying party on key A and \
             2 relying parties on key B could not be read."
        );
        assert_eq!(
            new(&[], 1, &[], 0).summary(),
            "No passkey could be read on either key."
        );
    }

    /// A PIN typed for one key is never sent to another.
    #[test]
    fn picking_another_key_b_wipes_its_pin() {
        let mut app = app();
        app.security_keys.compare.as_mut().unwrap().pin = "12345678".into();
        app.compare_pick(&"BBB".into());
        assert_eq!(dialog(&app).pin, "12345678", "the same key keeps it");
        app.compare_pick(&"CCC".into());
        assert_eq!(dialog(&app).pin, "");
        assert!(dialog(&app).b.as_ref().unwrap().ready.is_none());
    }

    /// The PIN is one of the typed secrets the idle lock wipes, and a lock,
    /// another key or another tab closes the dialog with what it lists.
    #[test]
    fn a_lock_or_another_page_closes_it() {
        let draw = |app: &mut App| {
            let p = palette();
            Keyboard::new().frame(vec![], |ui| {
                let ctx = ui.ctx().clone();
                app.render_compare_dialog(&ctx, &p);
            });
        };
        let mut open = app();
        draw(&mut open);
        assert!(open.security_keys.compare.is_some());
        open.security_keys.compare.as_mut().unwrap().pin = "12345678".into();
        assert!(open
            .security_keys
            .secrets_mut()
            .iter()
            .any(|s| s.as_str() == "12345678"));

        let mut locked = app();
        locked.lock_session();
        assert!(locked.security_keys.compare.is_none());
        let mut other_key = app();
        other_key.select_device("BBB".into());
        assert!(other_key.security_keys.compare.is_none());
        let mut other_tab = app();
        other_tab.cap_tab = CapTab::Overview;
        draw(&mut other_tab);
        assert!(other_tab.security_keys.compare.is_none());
    }

    /// Unplugging key B while its PIN is typed moves on to the next key
    /// without that PIN, and to none when no other key is left.
    #[test]
    fn an_unplugged_key_b_takes_its_pin_along() {
        let p = palette();
        let mut app = app();
        app.security_keys.compare.as_mut().unwrap().pin = "12345678".into();
        for (unplugged, next) in [("BBB", Some("CCC")), ("CCC", None)] {
            app.devices.retain(|d| d.id != unplugged);
            Keyboard::new().frame(vec![], |ui| {
                let ctx = ui.ctx().clone();
                app.render_compare_dialog(&ctx, &p);
            });
            let b = dialog(&app).b.as_ref().map(|b| b.id.as_str());
            assert_eq!(b, next);
            assert_eq!(dialog(&app).pin, "");
        }
    }

    /// The dialog opens in the PIN box. Enter on a blank one sends nothing.
    #[test]
    fn enter_on_a_blank_pin_sends_nothing() {
        let p = palette();
        let mut app = app();
        let mut kb = Keyboard::new();
        let mut frame = |app: &mut App, events| {
            kb.frame(events, |ui| {
                let ctx = ui.ctx().clone();
                app.render_compare_dialog(&ctx, &p);
            });
        };
        for _ in 0..3 {
            frame(&mut app, vec![]);
        }
        frame(
            &mut app,
            vec![key_event(egui::Key::Enter, egui::Modifiers::NONE)],
        );
        assert_eq!(dialog(&app).error, None, "nothing was sent");
        let mut release = key_event(egui::Key::Enter, egui::Modifiers::NONE);
        if let egui::Event::Key { pressed, .. } = &mut release {
            *pressed = false;
        }
        frame(&mut app, vec![release]);
        frame(&mut app, vec![egui::Event::Text("1234".into())]);
        assert_eq!(dialog(&app).pin, "1234", "the box had the keyboard");
    }

    /// A refused PIN on key B is shown in the dialog and leaves key A
    /// unlocked; a result for a dialog closed or moved on is dropped.
    #[test]
    fn an_outcome_lands_only_in_the_dialog_that_asked() {
        let a: DeviceId = "AAA".into();
        let mut app = app();
        let refused = || Err(Failure::B("PIN refused".into()));
        app.apply_compare(Some(&a), &"BBB".into(), refused());
        assert_eq!(dialog(&app).error.as_deref(), Some("Key B: PIN refused"));
        assert!(app.fido_session().is_some());
        app.compare_pick(&"CCC".into());
        app.apply_compare(Some(&a), &"BBB".into(), Ok(Comparison::default()));
        assert!(dialog(&app).result.is_none());
        app.security_keys.compare = None;
        app.apply_compare(Some(&a), &"CCC".into(), Ok(Comparison::default()));
        assert!(app.security_keys.compare.is_none());
    }
}
