//! Shared device model: one physical key correlated from its FIDO-HID node(s)
//! and PC/SC reader(s), with a capability union and a Molto2-vs-key
//! classification. Consumed by both the GUI and the CLI so they never drift.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use keyroost_hid::{same_usb_device, HidDevice, UsbDeviceKey, UsbSmartCard};
use keyroost_keyring::Keyring;
use keyroost_proto::trace::{emit, format_line, reader_name, Dir};
use keyroost_transport::identity::InitAnswer;
use keyroost_transport::{ReaderProbe, YubiKeyCcid};

use crate::names::{KeyLabel, Naming};

/// Capability bit-set. Hand-rolled (no `bitflags` dep). Each physical key
/// advertises the union of the applets it answers.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Caps(u16);

impl Caps {
    pub const FIDO2: Caps = Caps(1 << 0);
    pub const OATH: Caps = Caps(1 << 1);
    pub const PGP: Caps = Caps(1 << 2);
    pub const PIV: Caps = Caps(1 << 3);
    pub const TOTP: Caps = Caps(1 << 4); // Molto2 programmable token
    pub const OTP: Caps = Caps(1 << 5); // Token2 FIDO key on-device OTP applet
    pub const PROG: Caps = Caps(1 << 6); // Token2 single-profile programmable token
    /// Not an applet: narrows [`Caps::FIDO2`] to a FIDO interface that speaks
    /// only U2F (CTAP1), from the key's own CTAPHID INIT answer (no CBOR
    /// capability). `FIDO2` stays set, since the interface is there for
    /// pairing and selection; what needs CTAP2 (the badge, the FIDO2 tab, the
    /// FIDO2 reset step) checks this bit.
    pub const U2F_ONLY: Caps = Caps(1 << 7);
    /// Not an applet: a FIDO HID interface whose protocol isn't known. The
    /// key opened but gave no proper answer to CTAPHID INIT. `FIDO2` stays
    /// set and is marked unverified ("FIDO2?"); no name is read from the key
    /// and there is no FIDO2 reset step until it answers. A reader-only row
    /// whose FIDO SELECT didn't name CTAP2 is only marked unverified, not
    /// this: it keeps its FIDO2 reset step.
    pub const FIDO_PROTOCOL_UNKNOWN: Caps = Caps(1 << 8);
    /// The OTP applet on Feitian FIDO keys (the `feitian` group): its own
    /// protocol, neither the OATH applet nor Token2's.
    pub const FEITIAN_OTP: Caps = Caps(1 << 9);
    /// The on-key OTP accounts of a TrustKey B210H (the `trustkey` group),
    /// reached through CTAP2 vendor commands on its FIDO HID interface.
    /// Offered on the USB IDs alone; verified once the key reported the
    /// B210H's AAGUID and its serial (`Identities::trustkey`).
    pub const TRUSTKEY_OTP: Caps = Caps(1 << 10);

    pub fn has(self, c: Caps) -> bool {
        self.0 & c.0 != 0
    }
    pub fn insert(&mut self, c: Caps) {
        self.0 |= c.0;
    }
    pub fn remove(&mut self, c: Caps) {
        self.0 &= !c.0;
    }
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// How well a capability on a [`Device`] is known. `Caps` alone is a bitset —
/// present or absent, with nowhere to record "we could not check" — so on a
/// USB-HID-only enumeration absence of evidence used to be written down as
/// absence of the feature (the whole of the v0.7.7 OTP argument, #82 → #95).
/// This is the third state.
///
/// The behaviour rule: **`Unverified` always behaves as "offer the surface"**
/// (the capability bit is set in [`Device::caps`], exactly the pre-existing
/// fail-open behaviour). The tri-state changes what is *said*, not what is
/// offered — an attempt against an unverified surface produces the real
/// answer, which is a decent message rather than a silent guess.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapState {
    /// The device itself answered: the applet responded to a real `SELECT`
    /// over PC/SC, or (for FIDO2) the FIDO-HID node is the evidence.
    Present,
    /// Not offered. Either the card channel declined the applet's `SELECT`
    /// (probed absence), or keyroost had no channel to ask over and no
    /// label-grade reason to offer the surface. Never derived from a
    /// product-id table (standing decision: no device→capability matrix).
    Absent,
    /// The surface is offered, but the device didn't confirm it: an applet
    /// offered on a label-grade hint (the Token2 vendor id offering OTP,
    /// exactly as `has_otp = is_token2` always did), or a FIDO interface
    /// whose protocol isn't known ([`Caps::FIDO_PROTOCOL_UNKNOWN`]), or a
    /// reader-only FIDO row whose applet `SELECT` did not name FIDO2 (no
    /// `FIDO_PROTOCOL_UNKNOWN` there; it keeps its reset step). Rendered
    /// distinctly so an offer is never mistaken for verified presence.
    Unverified,
}

/// What kind of physical device this is. `Token` is the Molto2 family;
/// `ProgToken` is the single-profile programmable token; everything else is a
/// `Key`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    Key,
    Token,
    ProgToken,
}

/// A stable identity for a device across refreshes (effective serial, else reader
/// name, else hidraw path).
pub type DeviceId = String;

/// One physical device: the union of its FIDO-HID node and PC/SC applets.
#[derive(Clone)]
pub struct Device {
    pub id: DeviceId,
    pub name: Option<String>,
    pub vendor: String,
    pub model: String,
    pub serial: String,
    pub transport: String,
    pub firmware: String,
    pub caps: Caps,
    /// The subset of `caps` that keyroost could not verify against the device:
    /// no card channel answered a `SELECT` for it (offered on a label-grade
    /// hint only), or FIDO2 whose protocol isn't known
    /// ([`Caps::FIDO_PROTOCOL_UNKNOWN`]), or a reader-only FIDO row whose
    /// applet `SELECT` did not name FIDO2 (no `FIDO_PROTOCOL_UNKNOWN`; it
    /// keeps its reset step). Invariant: `unverified` ⊆ `caps`,
    /// so every `caps.has(..)` caller keeps today's fail-open behaviour
    /// untouched; consult [`Device::cap_state`] for the honest
    /// per-capability answer.
    pub unverified: Caps,
    pub kind: DeviceKind,
    pub hid_path: Option<PathBuf>,
    pub reader: Option<String>,
    /// The FIDO HID node's own serial, when this merged row's `serial` came
    /// from its card applet and differs: a name saved under it still applies.
    pub hid_serial: Option<String>,
    /// The serial an earlier keyroost knew this key by, when its card serial
    /// now reads differently (see `ReaderProbe::former_serial`): a name saved
    /// under it still applies.
    pub former_serial: Option<String>,
    /// The serial the key itself reports where that is another string than
    /// the row's `serial`: a TrustKey B210H's own serial (`0xBE {1: 2}`),
    /// when it was read. Display only, and found by `-d` as well; never the
    /// row's identity (`id`, `serial`, saved names), which stays the USB
    /// serial whether or not the key answered on this scan.
    pub key_serial: Option<String>,
    /// How the row is named (see [`crate::names::apply_names`]); `name` is
    /// the text to show.
    pub naming: Naming,
    /// The key has a smart-card interface, but the smart-card service lists
    /// no reader for it (Linux only; see [`smart_cards_without_reader`]).
    /// `false` whenever that can't be shown, including when PC/SC is down.
    pub smart_card_unlisted: bool,
}

impl Device {
    /// The model as a key's title shows it on its own: the model, or vendor
    /// and model when the model alone has no letters (a Nitrokey 3's model is
    /// "3", the vendor word having been stripped from "Nitrokey 3").
    pub fn model_title(&self) -> String {
        if self.model.chars().any(char::is_alphabetic) || self.vendor.is_empty() {
            self.model.clone()
        } else {
            format!("{} {}", self.vendor, self.model)
        }
    }

    /// The tri-state answer for one capability: [`CapState::Present`] when the
    /// device answered for it, [`CapState::Unverified`] when it is offered
    /// without device evidence, [`CapState::Absent`] otherwise.
    pub fn cap_state(&self, c: Caps) -> CapState {
        if !self.caps.has(c) {
            CapState::Absent
        } else if self.unverified.has(c) {
            CapState::Unverified
        } else {
            CapState::Present
        }
    }

    /// Ordered capability badge labels — the shared vocabulary used by the CLI
    /// overview/list and the GUI pills, so they cannot drift. A Token shows a
    /// single "TOTP token" badge; a Key shows one per applet it answers.
    pub fn cap_badges(&self) -> Vec<&'static str> {
        self.cap_badge_states()
            .into_iter()
            .map(|(l, _)| l)
            .collect()
    }

    /// [`Device::cap_badges`] with each badge's [`CapState`] attached, for
    /// surfaces that render unverified capabilities distinctly. Only offered
    /// capabilities appear, so every state here is `Present` or `Unverified`.
    pub fn cap_badge_states(&self) -> Vec<(&'static str, CapState)> {
        if self.kind == DeviceKind::Token {
            return vec![("TOTP token", CapState::Present)];
        }
        let mut v = Vec::new();
        let fido = if self.caps.has(Caps::U2F_ONLY) {
            "U2F"
        } else {
            "FIDO2"
        };
        for (c, label) in [
            (Caps::FIDO2, fido),
            (Caps::OATH, "OATH"),
            (Caps::PGP, "PGP"),
            (Caps::PIV, "PIV"),
            (Caps::OTP, "OTP"),
            (Caps::FEITIAN_OTP, "FEITIAN-OTP"),
            (Caps::TRUSTKEY_OTP, "TRUSTKEY-OTP"),
        ] {
            if self.caps.has(c) {
                v.push((label, self.cap_state(c)));
            }
        }
        v
    }
}

/// The vendor name for a PC/SC-reader device: the OpenPGP manufacturer ID
/// mapped through the registry when known (card-content identity, #83), else
/// the first word of the reader name (the pre-existing guess), else "Key".
/// A CanoKey is named as CanoKey writes it (the registry's `CanoKeys`), by
/// its manufacturer ID or, with its OpenPGP applet switched off, by its own
/// reader's name.
fn card_vendor(openpgp_manufacturer: Option<u16>, reader_name: &str) -> String {
    if openpgp_manufacturer == Some(crate::canokey::OPENPGP_MANUFACTURER)
        || crate::canokey::is_reader_name(reader_name)
    {
        return crate::canokey::VENDOR.to_string();
    }
    if let Some(name) = openpgp_manufacturer.and_then(keyroost_openpgp::manufacturer_name) {
        return name.to_string();
    }
    reader_name
        .split_whitespace()
        .next()
        .unwrap_or("Key")
        .to_string()
}

/// Map a USB vendor id to a display name; unknown ids fall back to a generic label.
pub fn vendor_name(vid: u16) -> &'static str {
    match vid {
        0x1050 => "Yubico",
        0x20a0 => "Nitrokey",
        0x1209 => "SoloKeys",
        0x096e => "Feitian",
        // eWBM in the USB-IF list; its keys now sell as TrustKey (#195).
        0x311f => "TrustKey",
        0x2581 => "Kanokey",
        0x349e => "Token2",
        0x1e0d => "OpenSK",
        _ => "Security key",
    }
}

/// [`vendor_name`] for a USB vendor and product ID: a vendor ID two makers
/// share is told apart by the product (`20A0` is Nitrokey's, and also
/// CanoKey's at `20A0:42D4`).
pub fn vendor_name_for(vid: u16, pid: u16) -> &'static str {
    if crate::canokey::is_usb(vid, pid) {
        crate::canokey::VENDOR
    } else {
        vendor_name(vid)
    }
}

/// A HID node's row serial and former serial: a CanoKey's USB serial is
/// shown in decimal, its hex form kept as the former serial (see
/// [`crate::canokey`]); any other node's serial as it is.
fn canokey_hid_serial(hid: &HidDevice, serial: String) -> (String, Option<String>) {
    if crate::canokey::is_usb(hid.vendor_id, hid.product_id) {
        crate::canokey::row_serial(&serial)
    } else {
        (serial, None)
    }
}

/// The former serial of a HID node's row: a CanoKey's USB serial in hex.
fn former_hid_serial(hid: &HidDevice) -> Option<String> {
    let serial = hid.serial_number.clone()?;
    canokey_hid_serial(hid, serial).1
}

/// The serial a TrustKey B210H reported itself (`ids.trustkey`), for
/// [`Device::key_serial`]. Never the row's identity: that stays the USB
/// serial whether or not the key answered on this scan.
fn trustkey_key_serial(hid: &HidDevice, ids: &crate::identity::Identities) -> Option<String> {
    keyroost_ctap::trustkey::is_b210h_usb(hid.vendor_id, hid.product_id)
        .then(|| ids.trustkey.get(&hid.path).cloned())
        .flatten()
}

/// Turn a raw PC/SC reader name or USB product name into a clean model label,
/// stripping bracketed groups, interface-noise tokens, a leading vendor word, and
/// trailing two-digit pcsc index groups.
fn clean_model(raw: &str, vendor: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    let mut depth = 0i32;
    for ch in raw.chars() {
        match ch {
            '[' | '(' => depth += 1,
            ']' | ')' => depth = (depth - 1).max(0),
            _ if depth == 0 => s.push(ch),
            _ => {}
        }
    }
    for junk in [
        "CCID/ICCD Interface",
        "OTP+FIDO+CCID",
        "FIDO+CCID",
        "OTP+FIDO",
        "U2F+CCID",
        "+CCID",
        "ICCD",
        "CCID",
        "Interface",
        "Smartcard",
        "Smart Card",
    ] {
        s = s.replace(junk, " ");
    }
    let lead = s.trim_start();
    if !vendor.is_empty()
        && lead
            .to_ascii_lowercase()
            .starts_with(&vendor.to_ascii_lowercase())
    {
        s = lead[vendor.len()..].to_string();
    }
    let mut parts: Vec<&str> = s.split_whitespace().collect();
    while parts.len() > 1 {
        let last = parts[parts.len() - 1];
        if last.len() == 2 && last.chars().all(|c| c.is_ascii_digit()) {
            parts.pop();
        } else {
            break;
        }
    }
    let out = parts.join(" ");
    if out.is_empty() {
        vendor.to_string()
    } else {
        out
    }
}

/// A model label from a USB product string, for a reader row whose name gave
/// only the vendor: `Solo 2 Security Key` -> `Solo 2`, as pcsc-lite's reader
/// name has it. `None` when nothing beyond the vendor is left.
fn product_model(product: &str, vendor: &str) -> Option<String> {
    let model = clean_model(product, vendor);
    let model = model.strip_suffix("Security Key").unwrap_or(&model).trim();
    (!model.is_empty() && model != vendor).then(|| model.to_string())
}

/// The model label for a PC/SC reader row. Windows names a reader
/// `<device name> <n>` (`SoloKeys CCID/ICCD Interface 0`) where pcsc-lite
/// ends in two two-digit groups (`... 00 00`), so on Windows the trailing
/// reader number goes first. Only there: a macOS reader name can end in a
/// real model number (`Nitrokey 3`).
fn reader_model(reader_name: &str, vendor: &str, windows: bool) -> String {
    let name = match reader_name.rsplit_once(' ') {
        Some((head, n)) if windows && !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
            head
        }
        _ => reader_name,
    };
    clean_model(name, vendor)
}

/// How a HID node came to own its reader (traced under `--debug`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchStep {
    Topology,
    Identity,
    Vendor,
}

impl MatchStep {
    pub fn label(self) -> &'static str {
        match self {
            MatchStep::Topology => "USB topology",
            MatchStep::Identity => "identity",
            MatchStep::Vendor => "vendor fallback",
        }
    }
}

/// Matching switches. Defaults are what ships; the skips exist for the
/// equivalence check (spec F2) and are reachable from a live run only
/// through the `match-test-switch` feature.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MatchOptions {
    pub skip_topology: bool,
    /// Also turns off the single-reader CCID serial guess, so with this set
    /// nothing but topology and identity can join a node to a reader's row.
    pub skip_vendor_fallback: bool,
    /// Print one `! match` trace line per FIDO node to stderr (`--debug`).
    pub trace: bool,
}

/// The same snapshot with every USB device key dropped — what a backend
/// that reports no topology (hidapi on macOS) would have seen.
fn without_topology(
    hids: &[HidDevice],
    probes: &[ReaderProbe],
) -> (Vec<HidDevice>, Vec<ReaderProbe>) {
    let hids = hids
        .iter()
        .cloned()
        .map(|mut h| {
            h.usb_device = None;
            h
        })
        .collect();
    let probes = probes
        .iter()
        .cloned()
        .map(|mut p| {
            p.usb_device = None;
            p
        })
        .collect();
    (hids, probes)
}

/// True when some FIDO HID node shares this reader's USB device (Linux
/// bus+address, or the Windows devnode) — i.e. they are the same physical
/// device. Used to keep a Token2 *FIDO key* from ever being classified as a
/// Molto2 (the Molto2 has no FIDO HID interface).
fn has_fido_hid_sibling(p: &ReaderProbe, hids: &[&HidDevice]) -> bool {
    hids.iter()
        .any(|h| same_usb_device(p.usb_device.as_ref(), h.usb_device.as_ref()))
}

/// True when a reader plausibly belongs to a Yubico key: it answered the YubiKey
/// serial applet, or its name carries the YubiKey hint. Every non-Molto2 reader
/// is a *possible* CCID sibling, but only these are candidates for the
/// topology-free fallback — an unrelated reader (a built-in laptop slot, a PIV
/// card in a generic reader) is never a Yubico key's own reader.
fn is_yubico_reader(c: &YubiKeyCcid) -> bool {
    c.serial.is_some() || c.reader_name.to_ascii_lowercase().contains("yubikey")
}

/// Readers already bound, keyed by reader name and carrying the claiming node's
/// USB device key (see [`reader_is_bindable`]).
type Claimed = std::collections::HashMap<String, Option<UsbDeviceKey>>;

/// True when `reader` may still be bound by this HID node. A reader belongs to
/// exactly one physical device, so once a node has claimed it only a node on
/// the *same* USB device — another interface of that very device — may share
/// it. Without this, two keys fuse into one row whose card operations go to one
/// device and whose FIDO operations go to another.
fn reader_is_bindable(claimed: &Claimed, reader: &str, hid: &HidDevice) -> bool {
    match claimed.get(reader) {
        None => true,
        Some(key) => same_usb_device(key.as_ref(), hid.usb_device.as_ref()),
    }
}

/// The reader this HID node shares a USB device with (Linux bus+address, or
/// the Windows devnode) — the strongest correlation signal available, and
/// unambiguous even with several same-vendor keys plugged in (#51). `None`
/// when either side reports no topology.
fn reader_by_topology<'a>(probes: &'a [ReaderProbe], hid: &HidDevice) -> Option<&'a ReaderProbe> {
    probes
        .iter()
        .filter(|p| !p.is_molto2)
        .find(|p| same_usb_device(p.usb_device.as_ref(), hid.usb_device.as_ref()))
}

/// The USB device key the reader called `name` reported, if any.
fn reader_key<'a>(
    probes: &'a [ReaderProbe],
    yk_readers: &'a [YubiKeyCcid],
    name: &str,
) -> Option<&'a UsbDeviceKey> {
    probes
        .iter()
        .find(|p| p.reader_name == name)
        .map(|p| p.usb_device.as_ref())
        .or_else(|| {
            yk_readers
                .iter()
                .find(|c| c.reader_name == name)
                .map(|c| c.usb_device.as_ref())
        })
        .flatten()
}

/// The reader this HID node can only *guess* at, by vendor: for Yubico the sole
/// plausible YubiKey reader, otherwise the sole reader whose name carries the
/// node's vendor word. Callers must have established that no topology match was
/// possible — a node that reported its own bus+address and matched nothing has
/// positive evidence it is a different physical device and must never guess.
fn reader_by_vendor(
    probes: &[ReaderProbe],
    yk_readers: &[YubiKeyCcid],
    hid: &HidDevice,
) -> Option<String> {
    if hid.vendor_id == crate::VID_YUBICO {
        let cands: Vec<&YubiKeyCcid> = yk_readers.iter().filter(|c| is_yubico_reader(c)).collect();
        return match cands.as_slice() {
            [only] => Some(only.reader_name.clone()),
            _ => None,
        };
    }
    let vt = vendor_name_for(hid.vendor_id, hid.product_id).to_ascii_lowercase();
    let matches: Vec<&str> = probes
        .iter()
        .filter(|p| !p.is_molto2)
        .map(|p| p.reader_name.as_str())
        .filter(|r| r.to_ascii_lowercase().contains(&vt))
        .collect();
    match matches.as_slice() {
        [only] => Some((*only).to_string()),
        _ => None,
    }
}

/// Step 1 of matching: every reader goes to the node at its exact USB
/// bus+address. Shared with the identity planner, which reads identities
/// only for what this leaves unmatched.
pub(crate) fn topology_bound(hids: &[&HidDevice], probes: &[ReaderProbe]) -> Vec<Option<String>> {
    let mut bound: Vec<Option<String>> = vec![None; hids.len()];
    let mut claimed = Claimed::new();
    for (i, hid) in hids.iter().enumerate() {
        if let Some(p) = reader_by_topology(probes, hid) {
            if reader_is_bindable(&claimed, &p.reader_name, hid) {
                claimed.insert(p.reader_name.clone(), hid.usb_device.clone());
                bound[i] = Some(p.reader_name.clone());
            }
        }
    }
    bound
}

/// Decide which reader (if any) each FIDO HID node owns, by *strength of
/// evidence* rather than enumeration order. Returns one entry per node, parallel
/// to `hids`, with the step that made the bind.
///
/// Pass 1 hands every reader to the node that matches it on exact USB
/// bus+address. Pass 2 binds a node to the one reader that reported the same
/// device identity (#51), but only when that identity is unique on both sides
/// and at most one side has topology to contradict it. Pass 3 lets the vendor
/// guess take only what passes 1 and 2 left over, so a weak name-only match can
/// never claim a reader ahead of the node that proved it is that reader's own
/// sibling — which is how card operations ended up on one physical key while
/// FIDO operations went to another, under a single row. Pass 3 also fails closed
/// when two nodes guess the same reader: an unresolvable tie binds nobody rather
/// than whoever the backend happened to enumerate first.
///
/// Deterministic: every pass walks `hids` and `probes` in slice order; the
/// `claimed` map is only ever looked up by key, never iterated.
fn bind_readers(
    hids: &[&HidDevice],
    probes: &[ReaderProbe],
    yk_readers: &[YubiKeyCcid],
    ids: &crate::identity::Identities,
    opts: &MatchOptions,
) -> Vec<Option<(String, MatchStep)>> {
    let mut bound: Vec<Option<(String, MatchStep)>> = vec![None; hids.len()];
    // Readers already bound, keyed by reader name and carrying the claiming
    // node's USB device key (see `reader_is_bindable`).
    let mut claimed = Claimed::new();

    // Step 1 — exact USB device (bus+address, or the Windows devnode).
    if !opts.skip_topology {
        for (i, reader) in topology_bound(hids, probes).into_iter().enumerate() {
            if let Some(reader) = reader {
                claimed.insert(reader.clone(), hids[i].usb_device.clone());
                bound[i] = Some((reader, MatchStep::Topology));
            }
        }
    }

    // Step 2 — the identity each side reported (#51). Evidence only when
    // unique on BOTH sides: two keys reporting one identity are not told
    // apart by it (KEY-015), so neither binds.
    for (i, hid) in hids.iter().enumerate() {
        if bound[i].is_some() {
            continue;
        }
        let Some(id) = ids.hid.get(&hid.path) else {
            continue;
        };
        let twins = hids
            .iter()
            .enumerate()
            .filter(|(j, h)| bound[*j].is_none() && ids.hid.get(&h.path) == Some(id))
            .count();
        let owners: Vec<&ReaderProbe> = probes
            .iter()
            .filter(|p| !p.is_molto2 && ids.reader.get(&p.reader_name) == Some(id))
            .collect();
        let [owner] = owners.as_slice() else {
            continue;
        };
        if twins != 1 || (hid.usb_device.is_some() && owner.usb_device.is_some()) {
            continue;
        }
        if !reader_is_bindable(&claimed, &owner.reader_name, hid) {
            continue;
        }
        claimed.insert(owner.reader_name.clone(), hid.usb_device.clone());
        bound[i] = Some((owner.reader_name.clone(), MatchStep::Identity));
    }

    // Step 3 — the existing single-candidate-per-vendor guess, unchanged
    // except that two identities that both answered and differ veto it.
    if !opts.skip_vendor_fallback {
        for (i, hid) in hids.iter().enumerate() {
            // Already paired on hard evidence.
            if bound[i].is_some() {
                continue;
            }
            // Or it reported its own topology and matched no reader — positive
            // evidence it is a different physical device. Only a node with no
            // topology evidence against the guessed reader may guess (see
            // `topology_rules_out_guess`), or correlation breaks there.
            let Some(name) = reader_by_vendor(probes, yk_readers, hid)
                .filter(|n| reader_is_bindable(&claimed, n, hid))
            else {
                continue;
            };
            let guessed_key = reader_key(probes, yk_readers, &name);
            if crate::topology_rules_out_guess(hid.usb_device.as_ref(), guessed_key) {
                continue;
            }
            // Differing identities (including differing schemes) fail closed by design.
            if let (Some(a), Some(b)) = (ids.hid.get(&hid.path), ids.reader.get(&name)) {
                if a != b {
                    continue;
                }
            }
            // Fail closed on contention: with no topology on either side, several
            // same-vendor nodes are *equally* good guesses for the one reader, and
            // one of them is a FIDO-only key that has no card interface at all. The
            // guess would then be pure enumeration order, and a wrong bind is not a
            // cosmetic error — it points every FIDO operation on that row (PIN
            // change, credential deletion, authenticatorReset) at a key the user did
            // not select. Bind none of them and let the card and the FIDO node show
            // as separate rows, exactly as they do when a reader is absent.
            let contended = hids.iter().enumerate().any(|(j, h)| {
                j != i
                    && bound[j].is_none()
                    && !crate::topology_rules_out_guess(h.usb_device.as_ref(), guessed_key)
                    && reader_by_vendor(probes, yk_readers, h).as_deref() == Some(name.as_str())
            });
            if contended {
                continue;
            }
            claimed.insert(name.clone(), hid.usb_device.clone());
            bound[i] = Some((name, MatchStep::Vendor));
        }
    }
    bound
}

/// Correlate FIDO-HID nodes and PC/SC reader probes into one device per physical
/// key. Pure: all I/O is done by the caller ([`enumerate`], [`correlate_live`]),
/// including the device-reported identities in `ids`. The `hids` slice may
/// contain non-FIDO nodes; they are filtered here.
pub fn correlate_with(
    hids: &[HidDevice],
    probes: &[ReaderProbe],
    keyring: &Keyring,
    ids: &crate::identity::Identities,
    opts: &MatchOptions,
) -> Vec<Device> {
    let stripped: (Vec<HidDevice>, Vec<ReaderProbe>);
    let (hids, probes): (&[HidDevice], &[ReaderProbe]) = if opts.skip_topology {
        stripped = without_topology(hids, probes);
        (&stripped.0, &stripped.1)
    } else {
        (hids, probes)
    };
    let hids: Vec<&HidDevice> = hids.iter().filter(|h| h.is_fido()).collect();

    let yk_readers: Vec<YubiKeyCcid> = probes
        .iter()
        .filter(|p| !p.is_molto2)
        .map(|p| YubiKeyCcid {
            reader_name: p.reader_name.clone(),
            usb_device: p.usb_device.clone(),
            serial: p.yubikey_serial.clone(),
        })
        .collect();

    // Whole-set attribution: the single-reader fallback is refused when several
    // topology-free nodes could each own that reader, so a FIDO-only key can
    // never inherit another key's CCID serial (which would also defeat the
    // re-check that a reset is talking to the key the user picked). With the
    // vendor fallback off, the single-reader serial guess is off too: it would
    // otherwise join the rows through the serial merge below.
    let serials: Vec<Option<String>> = hids
        .iter()
        .zip(crate::ccid_serials_attributed(
            &hids,
            &yk_readers,
            !opts.skip_vendor_fallback,
        ))
        .map(|(h, s)| {
            h.serial_number
                .clone()
                // The node's own identity report beats a CCID serial attributed by guess.
                .or_else(|| {
                    ids.hid
                        .get(&h.path)
                        .and_then(crate::identity::CanonicalId::row_serial)
                })
                .or(s)
                .map(|serial| canokey_hid_serial(h, serial).0)
                .filter(|serial| !serial.is_empty())
        })
        .collect();
    // Which of those serials came from the node's own identity report. Such a
    // serial is shown on the row, but joins a card row only through a reader
    // bound by matching — never through the serial-only merge, which would
    // otherwise bypass the uniqueness checks the identity step makes.
    let serial_from_identity: Vec<bool> = hids
        .iter()
        .map(|h| {
            h.serial_number.is_none()
                && ids
                    .hid
                    .get(&h.path)
                    .and_then(crate::identity::CanonicalId::row_serial)
                    .is_some()
        })
        .collect();

    // Serials duplicated across the live HID set are NOT unique identity: two
    // keys that advertise the same serial must stay distinct (KEY-015). Track
    // them so the serial-only merge below is suppressed for them. Card-row
    // duplicates are added once those rows exist (step 3).
    let mut dup_serials: std::collections::HashSet<String> = {
        let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for s in serials.iter().flatten() {
            *seen.entry(s.as_str()).or_default() += 1;
        }
        seen.into_iter()
            .filter(|(_, n)| *n > 1)
            .map(|(s, _)| s.to_string())
            .collect()
    };

    let mut devices: Vec<Device> = Vec::new();

    // --- 1. Molto2 tokens — only when there is NO FIDO HID sibling (#21 guard).
    for p in probes
        .iter()
        .filter(|p| p.is_molto2 && !has_fido_hid_sibling(p, &hids))
    {
        let serial = p.serial.clone().unwrap_or_default();
        let mut caps = Caps::default();
        caps.insert(Caps::TOTP);
        devices.push(Device {
            id: format!("molto:{}", p.reader_name),
            name: None,
            vendor: "Token2".into(),
            model: "Molto2".into(),
            serial,
            transport: "USB · PC/SC".into(),
            firmware: String::new(),
            caps,
            unverified: Caps::default(),
            kind: DeviceKind::Token,
            hid_path: None,
            reader: Some(p.reader_name.clone()),
            hid_serial: None,
            former_serial: None,
            naming: Naming::default(),
            smart_card_unlisted: false,
            key_serial: None,
        });
    }

    // --- 1b. Single-profile programmable tokens — flagged by their info
    // response during the probe (no applet, no distinctive reader name).
    for p in probes.iter().filter(|p| p.is_prog) {
        let serial = p.prog_serial.clone().unwrap_or_default();
        let model = keyroost_token2prog::model_for_serial(&serial)
            .unwrap_or("Programmable token")
            .to_string();
        let mut caps = Caps::default();
        caps.insert(Caps::PROG);
        devices.push(Device {
            id: format!("prog:{}", p.reader_name),
            name: None,
            vendor: "Token2".into(),
            model,
            serial,
            transport: "NFC · PC/SC".into(),
            firmware: String::new(),
            caps,
            unverified: Caps::default(),
            kind: DeviceKind::ProgToken,
            hid_path: None,
            reader: Some(p.reader_name.clone()),
            hid_serial: None,
            former_serial: None,
            naming: Naming::default(),
            smart_card_unlisted: false,
            key_serial: None,
        });
    }

    // --- 2. Smart-card keys, one per non-Molto reader that answers an applet.
    for p in probes.iter().filter(|p| !p.is_molto2) {
        let mut caps = Caps::default();
        if p.has_oath {
            caps.insert(Caps::OATH);
        }
        if p.has_openpgp {
            caps.insert(Caps::PGP);
        }
        if p.has_piv {
            caps.insert(Caps::PIV);
        }
        let mut unverified = Caps::default();
        if p.has_fido {
            caps.insert(Caps::FIDO2);
            // A SELECT answered `U2F_V2` (or a continuation) doesn't say
            // whether the key also speaks CTAP2: FIDO2?, but the reset step
            // stays (`FIDO_PROTOCOL_UNKNOWN` is the HID INIT's verdict).
            if !p.fido_ctap2_confirmed {
                unverified.insert(Caps::FIDO2);
            }
        }
        if p.has_otp {
            caps.insert(Caps::OTP);
        }
        if p.has_feitian_otp {
            caps.insert(Caps::FEITIAN_OTP);
        }
        if caps.is_empty() {
            continue;
        }
        let serial = p
            .yubikey_serial
            .clone()
            .or_else(|| p.serial.clone())
            .unwrap_or_default();
        let vendor = if p.yubikey_serial.is_some() {
            "Yubico".to_string()
        } else {
            card_vendor(p.openpgp_manufacturer, &p.reader_name)
        };
        let is_canokey = vendor == crate::canokey::VENDOR;
        // A CanoKey's serial is shown in decimal; the hex form an earlier
        // keyroost showed stays known as the former serial.
        let (serial, former_serial) = if is_canokey {
            crate::canokey::row_serial(&serial)
        } else {
            (serial, p.former_serial.clone())
        };
        let id = if serial.is_empty() {
            format!("reader:{}", p.reader_name)
        } else {
            format!("serial:{serial}")
        };
        let mut model = if is_canokey {
            // Only CanoKey's own reader names carry its model. Held to
            // another reader (NFC), the reader's name is that reader's, so
            // the row says just the vendor.
            Some(&p.reader_name)
                .filter(|name| crate::canokey::is_reader_name(name))
                .and_then(|name| crate::canokey::model_from_reader(name))
                .unwrap_or_else(|| vendor.clone())
        } else {
            reader_model(&p.reader_name, &vendor, cfg!(windows))
        };
        // Windows' reader name can carry no model at all (`SoloKeys
        // CCID/ICCD Interface 0` for a Solo 2), leaving only the vendor; the
        // USB product string from the device tree names it then.
        if model == vendor {
            if let Some(m) = p
                .usb_product
                .as_deref()
                .and_then(|prod| product_model(prod, &vendor))
            {
                model = m;
            }
        }
        devices.push(Device {
            id,
            name: None,
            vendor,
            model,
            serial,
            transport: "USB · PC/SC".into(),
            firmware: String::new(),
            // Every capability on this row came from a real SELECT over the
            // reader, ground truth; only which FIDO protocol can be unknown.
            caps,
            unverified,
            kind: DeviceKind::Key,
            hid_path: None,
            reader: Some(p.reader_name.clone()),
            hid_serial: None,
            former_serial,
            naming: Naming::default(),
            smart_card_unlisted: false,
            key_serial: None,
        });
    }

    // Two card rows with one serial are just as ambiguous: the serial-only
    // merge must never pick one of them by enumeration order.
    {
        let mut seen: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for d in devices.iter().filter(|d| d.kind == DeviceKind::Key) {
            if !d.serial.is_empty() {
                *seen.entry(d.serial.as_str()).or_default() += 1;
            }
        }
        dup_serials.extend(
            seen.into_iter()
                .filter(|(_, n)| *n > 1)
                .map(|(s, _)| s.to_string()),
        );
    }

    // --- 3. Merge FIDO HID nodes into their physical key. Reader ownership is
    // settled up front by strength of evidence, not enumeration order.
    let bound = bind_readers(&hids, probes, &yk_readers, ids, opts);
    for (hid, b) in hids.iter().zip(&bound) {
        emit(opts.trace, || {
            let to = match b {
                Some((r, step)) => format!("'{}' by {}", reader_name(r), step.label()),
                None => "no reader".to_string(),
            };
            format_line(
                Dir::Note,
                "match",
                &format!("{} -> {to}", hid.path.display()),
            )
        });
    }
    for (i, hid) in hids.iter().enumerate() {
        let serial = serials.get(i).cloned().flatten().unwrap_or_default();
        let is_token2 = hid.vendor_id == keyroost_proto::USB_VID;
        // Every Token2 key is offered the OTP surface, on purpose.
        //
        // v0.7.7 narrowed this to product ids whose vendor function set lists
        // OTP, to stop offering it to keys that have no such applet (issue
        // #82). Token2 then corrected the premise in issue #95: Bio3 (0x0204)
        // **has** OTP — carried over CCID — even though its function set reads
        // FIDO+PGP, because the key has no HOTP-over-HID and ships with the HID
        // channel disabled. So a function set that omits OTP does not mean the
        // applet is absent; it may simply live on a channel this enumeration
        // cannot see. `TOKEN2_PRODUCTS` says as much itself: "nothing here may
        // be treated as proof that an applet is present" — and the inverse is
        // no safer.
        //
        // The v0.7.7 gate therefore hid OTP from Bio3 keys that have it, which
        // is the failure this comment already warned against: hiding an applet
        // a key really has is worse than showing one that turns out to be
        // absent. That trade is now cheaper still, because a key without the
        // applet no longer dead-ends in a raw protocol error — it reports which
        // channel declined and what to do about it.
        //
        // Do not re-narrow this on the PID table without Token2 confirming what
        // a function set actually asserts about applet presence per channel.
        let has_otp = is_token2;
        let reader_name: Option<String> = bound.get(i).cloned().flatten().map(|(r, _)| r);

        let existing = devices.iter_mut().find(|d| {
            d.kind == DeviceKind::Key
                && ((reader_name.is_some() && d.reader == reader_name)
                    || (!serial.is_empty()
                        && !serial_from_identity[i]
                        && !dup_serials.contains(&serial)
                        && d.serial == serial))
        });
        if let Some(dev) = existing {
            // The HID node itself is the evidence for FIDO2 — verified; its
            // own INIT answer, not the reader's SELECT, says which protocol
            // (see `mark_fido_protocol`).
            dev.caps.insert(Caps::FIDO2);
            dev.caps.remove(Caps::FIDO_PROTOCOL_UNKNOWN);
            dev.unverified.remove(Caps::FIDO2);
            // OTP: if the reader already answered the applet's SELECT it is
            // verified present and stays so. If the probe did NOT answer for
            // it, the vendor hint still offers the surface (insert-only, a
            // real probe always wins) — but honestly, as unverified: per #95
            // the applet may live on a channel the probe cannot see, so a
            // declined SELECT is not proof of absence, and nothing was proven
            // present either.
            if has_otp && !dev.caps.has(Caps::OTP) {
                dev.caps.insert(Caps::OTP);
                dev.unverified.insert(Caps::OTP);
            }
            dev.hid_path = Some(hid.path.clone());
            if dev.key_serial.is_none() {
                dev.key_serial = trustkey_key_serial(hid, ids);
            }
            dev.transport = "USB · PC/SC + FIDO HID".into();
            // A reader row still named only by its vendor (no USB product
            // string from the device tree either) takes the HID product name.
            if dev.model == dev.vendor {
                if let Some(m) = product_model(&hid.product_name, &dev.vendor) {
                    dev.model = m;
                }
            }
            if dev.serial.is_empty() {
                dev.serial = serial.clone();
                if dev.former_serial.is_none() {
                    dev.former_serial = former_hid_serial(hid);
                }
            } else if keyroost_keyring::canonical_serial(&serial)
                != keyroost_keyring::canonical_serial(&dev.serial)
                && !keyroost_keyring::canonical_serial(&serial).is_empty()
            {
                dev.hid_serial = Some(serial.clone());
            }
        } else {
            let id = if !serial.is_empty() {
                format!("serial:{serial}")
            } else {
                format!("hid:{}", hid.path.display())
            };
            let mut caps = Caps::default();
            let mut unverified = Caps::default();
            caps.insert(Caps::FIDO2);
            if has_otp {
                // No reader bound: nothing has been asked of this key over a
                // card channel. The vendor id is a label-grade hint that the
                // surface should be offered (exactly the has_otp rule above),
                // not evidence — record it as unverified, never as presence.
                caps.insert(Caps::OTP);
                unverified.insert(Caps::OTP);
            }
            if hid.vendor_id == crate::identity::VID_FEITIAN {
                // The same for a Feitian key with no reader bound: its OTP
                // applet answers through the FIDO HID interface too, so the
                // surface is offered, unverified. A key with a reader is left
                // to what its probe found.
                caps.insert(Caps::FEITIAN_OTP);
                unverified.insert(Caps::FEITIAN_OTP);
            }
            if keyroost_ctap::trustkey::is_b210h_usb(hid.vendor_id, hid.product_id) {
                // The USB IDs offer TrustKey OTP; the key's serial read, which
                // goes only to a key reporting the B210H's AAGUID, verifies it.
                caps.insert(Caps::TRUSTKEY_OTP);
                if !ids.trustkey.contains_key(&hid.path) {
                    unverified.insert(Caps::TRUSTKEY_OTP);
                }
            }
            let vendor = vendor_name_for(hid.vendor_id, hid.product_id).to_string();
            let model = if is_token2 {
                keyroost_proto::token2_pid_label(hid.product_id)
                    .map(str::to_owned)
                    .unwrap_or_else(|| clean_model(&hid.product_name, &vendor))
            } else if crate::canokey::is_usb(hid.vendor_id, hid.product_id) {
                crate::canokey::model_from_product(&hid.product_name)
                    .unwrap_or_else(|| vendor.clone())
            } else {
                clean_model(&hid.product_name, &vendor)
            };
            devices.push(Device {
                id,
                name: None,
                vendor,
                model,
                serial,
                transport: "USB · FIDO HID".into(),
                firmware: String::new(),
                caps,
                unverified,
                kind: DeviceKind::Key,
                hid_path: Some(hid.path.clone()),
                reader: reader_name,
                hid_serial: None,
                former_serial: former_hid_serial(hid),
                key_serial: trustkey_key_serial(hid, ids),
                naming: Naming::default(),
                smart_card_unlisted: false,
            });
        }
    }

    // Any id shared by >1 device would collapse them into one selectable
    // identity; disambiguate using the per-port reader/hid path (KEY-015).
    let mut id_counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for d in &devices {
        *id_counts.entry(d.id.clone()).or_default() += 1;
    }
    for d in devices.iter_mut() {
        if id_counts.get(&d.id).copied().unwrap_or(0) > 1 {
            let suffix = d
                .reader
                .clone()
                .or_else(|| d.hid_path.as_ref().map(|p| p.display().to_string()))
                .unwrap_or_default();
            d.id = format!("{}#{}", d.id, suffix);
        }
    }

    devices.sort_by(|a, b| {
        (a.kind == DeviceKind::Token)
            .cmp(&(b.kind == DeviceKind::Token))
            .then_with(|| a.model.cmp(&b.model))
            .then_with(|| a.id.cmp(&b.id))
    });
    // Local names only: without names read from keys the pass learns nothing
    // to record.
    crate::names::apply_names(&mut devices, keyring, &std::collections::HashMap::new());
    devices
}

/// [`correlate_with`] with no identities and default options — the
/// pre-#51 behaviour, kept for callers holding a snapshot without I/O.
pub fn correlate(hids: &[HidDevice], probes: &[ReaderProbe], keyring: &Keyring) -> Vec<Device> {
    correlate_with(
        hids,
        probes,
        keyring,
        &crate::identity::Identities::default(),
        &MatchOptions::default(),
    )
}

#[cfg(feature = "match-test-switch")]
fn apply_test_switch(opts: &mut MatchOptions) {
    if std::env::var("KEYROOST_MATCH_TEST").as_deref() == Ok("identity-only") {
        opts.skip_topology = true;
        opts.skip_vendor_fallback = true;
        eprintln!(
            "{}",
            format_line(
                Dir::Note,
                "match",
                "test switch: topology and vendor steps disabled",
            )
        );
    }
}
#[cfg(not(feature = "match-test-switch"))]
fn apply_test_switch(_opts: &mut MatchOptions) {}

/// Correlate a live snapshot: plan identity reads for what topology
/// leaves unmatched, perform them (read-only, traced under `debug`),
/// then correlate. Linux with topology sends no identity reads, and a HID
/// interface that already answered is not asked again until it is
/// replugged (reader-side reads are sent every scan). Each FIDO
/// interface is also asked which protocol it speaks (a CTAPHID INIT,
/// nothing else), to mark it [`Caps::U2F_ONLY`] or
/// [`Caps::FIDO_PROTOCOL_UNKNOWN`] (a key that opened but gave no proper
/// answer, asked again on the next scan).
pub fn correlate_live(
    hids: &[HidDevice],
    probes: &[ReaderProbe],
    keyring: &Keyring,
    debug: bool,
) -> Vec<Device> {
    correlate_live_asking(hids, probes, keyring, debug, true)
}

/// [`correlate_live`], asking FIDO interfaces their protocol only when
/// `may_ask` (else using the answers already known).
fn correlate_live_asking(
    hids: &[HidDevice],
    probes: &[ReaderProbe],
    keyring: &Keyring,
    debug: bool,
    may_ask: bool,
) -> Vec<Device> {
    let mut opts = MatchOptions {
        trace: debug,
        ..MatchOptions::default()
    };
    apply_test_switch(&mut opts);
    let stripped: (Vec<HidDevice>, Vec<ReaderProbe>);
    let (h, p): (&[HidDevice], &[ReaderProbe]) = if opts.skip_topology {
        stripped = without_topology(hids, probes);
        (&stripped.0, &stripped.1)
    } else {
        (hids, probes)
    };
    let registry = crate::identity::IDENTITY_READERS;
    let plan = crate::identity::plan_identity_reads(h, p, registry);
    let mut ids = crate::identity::read_identities_once(&plan, h, p, registry, debug);
    ids.trustkey = crate::identity::trustkey_serials(h, may_ask, debug);
    let mut devices = correlate_with(h, p, keyring, &ids, &opts);
    let (u2f_only, unknown) = fido_protocol_paths(hids, may_ask, debug);
    mark_fido_protocol(&mut devices, &u2f_only, &unknown);
    devices
}

/// Options for [`enumerate_with`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EnumerateOptions {
    /// Trace identity reads and match decisions to stderr.
    pub debug: bool,
    /// Match by topology, vendor and reported serials only, sending no
    /// identity reads to any key ([`correlate`]). For time-critical or
    /// re-check scans where an unanswered identity read would only cost time.
    /// Also skips reading names stored on keys.
    pub skip_identity_reads: bool,
    /// Don't read names stored on keys (local names only).
    pub skip_key_names: bool,
    /// Don't ask FIDO interfaces which protocol they speak (CTAPHID INIT);
    /// use the answers already known. For a scan repeated in a tight loop
    /// that needs no badges, where a key that doesn't answer would cost every
    /// scan the INIT timeout. Implied by `skip_identity_reads`.
    pub skip_protocol_asks: bool,
    /// Don't connect to a Molto2 for its printed serial; use one already
    /// read for this plug-in. For scans repeated in a tight loop, and for
    /// a command that can't act on a Molto2. Implied by
    /// `skip_identity_reads`.
    pub skip_molto2_reads: bool,
}

impl EnumerateOptions {
    /// Whether a scan with these options may ask FIDO interfaces their
    /// protocol.
    fn may_ask_protocol(&self) -> bool {
        !self.skip_identity_reads && !self.skip_protocol_asks
    }

    /// Whether a scan with these options may connect to a Molto2.
    fn molto2_serials(&self) -> keyroost_transport::Molto2Serials {
        if self.skip_identity_reads || self.skip_molto2_reads {
            keyroost_transport::Molto2Serials::KnownOnly
        } else {
            keyroost_transport::Molto2Serials::Read
        }
    }
}

/// Warnings already given in this process, and those a front end hasn't
/// taken yet ([`take_scan_warnings`]).
static WARNINGS: std::sync::Mutex<(Vec<String>, Vec<String>)> =
    std::sync::Mutex::new((Vec::new(), Vec::new()));

/// Report `msg` once per process: on stderr, and queued for a front end
/// that shows warnings itself (the GUI).
fn warn_once(msg: String) {
    let Ok(mut w) = WARNINGS.lock() else {
        return;
    };
    if w.0.contains(&msg) {
        return;
    }
    eprintln!("warning: {msg}");
    w.0.push(msg.clone());
    w.1.push(msg);
}

/// Warnings scans have given since the last call, each once per process
/// (an unreadable `keys.json`, names that couldn't be recorded). For front
/// ends without a terminal to show them in.
pub fn take_scan_warnings() -> Vec<String> {
    WARNINGS
        .lock()
        .map(|mut w| std::mem::take(&mut w.1))
        .unwrap_or_default()
}

/// Load `keys.json` for a scan. A file that can't be read never breaks a
/// scan: the keys are shown without the names saved on this computer, the
/// problem is reported once per process, and the returned flag is `false`
/// so nothing learned during the scan is ever saved over it (and no name
/// read from a key becomes selectable, since none can be recorded).
/// With `debug`, a load that converted a version 1 file prints one trace
/// line with counts only.
pub fn load_keyring_for_scan(debug: bool) -> (Keyring, bool) {
    match Keyring::load_default() {
        Ok(k) => {
            if let Some(r) = k.load_report() {
                emit(debug, || {
                    let line = format!(
                        "converted keys.json to version 2: {}; {}",
                        plural(r.converted, "record", "records"),
                        if r.persisted {
                            "saved"
                        } else {
                            "not saved yet (the old file is kept; the next save retries)"
                        }
                    );
                    format_line(Dir::Note, "names", &line)
                });
            }
            (k, true)
        }
        Err(keyroost_keyring::KeyringError::NoConfigDir) => (Keyring::default(), false),
        Err(e) => {
            warn_once(format!(
                "{e}. Keys are shown without the names saved on this computer, and \
                 names read from keys work for this session only."
            ));
            (Keyring::default(), false)
        }
    }
}

/// How long a name read from a key is reused: covers one CLI run's repeated
/// scans and the GUI's staggered scan burst after a hotplug, so a key that
/// doesn't answer costs one timeout per burst, not one per scan.
const LABEL_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(10);

/// Names read from keys, by HID path and serial, with when they were read.
type LabelCache = Vec<((PathBuf, String), std::time::Instant, KeyLabel)>;
static LABEL_CACHE: std::sync::Mutex<LabelCache> = std::sync::Mutex::new(Vec::new());

/// Bumped by every [`forget_key_names`]: a read that started before a
/// forget is never cached after it.
static LABEL_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn label_generation() -> u64 {
    LABEL_GENERATION.load(std::sync::atomic::Ordering::SeqCst)
}

/// Forget every name read from a key. Call before and after anything that
/// writes a key's large-blob storage or resets it, so no scan reuses a
/// stale read; a read still under way when this runs is not cached.
pub fn forget_key_names() {
    if let Ok(mut c) = LABEL_CACHE.lock() {
        LABEL_GENERATION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        c.clear();
    }
}

/// Run `write` — anything that writes a key's large-blob storage or resets
/// it — with every name read from keys forgotten before and after, so no
/// scan reuses a name read before the write: neither one that starts during
/// it nor one that was already reading.
pub fn with_key_names_forgotten<T>(write: impl FnOnce() -> T) -> T {
    forget_key_names();
    let r = write();
    forget_key_names();
    r
}

/// Cache `label`, read under generation `read_gen`, unless a forget ran
/// since (`now_gen` differs): a read that started before a write must not
/// outlive it. Replaces older reads of `key` and drops expired ones.
/// Returns whether it was cached.
fn cache_label(
    cache: &mut LabelCache,
    read_gen: u64,
    now_gen: u64,
    key: (PathBuf, String),
    at: std::time::Instant,
    label: KeyLabel,
) -> bool {
    if read_gen != now_gen {
        return false;
    }
    cache.retain(|(k, t, _)| *k != key && at.duration_since(*t) < LABEL_CACHE_TTL);
    cache.push((key, at, label));
    true
}

/// A key's model as its AAGUID names it ([`crate::aaguid`]), by (HID path,
/// serial), as read this process; reused for [`LABEL_CACHE_TTL`]. `None`:
/// the key was asked but gave no model (its AAGUID names none, or the read
/// failed), so it isn't asked again meanwhile.
type ModelCache = Vec<((PathBuf, String), std::time::Instant, Option<&'static str>)>;
static MODEL_CACHE: std::sync::Mutex<ModelCache> = std::sync::Mutex::new(Vec::new());

/// Remember what the key at `key` answered: its AAGUID, or nothing.
fn remember_model(
    key: (PathBuf, String),
    at: std::time::Instant,
    aaguid: Option<&[u8; 16]>,
) -> Option<&'static str> {
    let model = aaguid.and_then(crate::aaguid::model_for_aaguid);
    if let Ok(mut c) = MODEL_CACHE.lock() {
        c.retain(|(k, t, _)| *k != key && at.duration_since(*t) < LABEL_CACHE_TTL);
        c.push((key, at, model));
    }
    model
}

/// A FIDO2 key with a HID path that answers getInfo: one whose model and
/// stored name can be read.
fn has_readable_info(d: &Device) -> bool {
    d.caps.has(Caps::FIDO2)
        && !d.caps.has(Caps::U2F_ONLY)
        && !d.caps.has(Caps::FIDO_PROTOCOL_UNKNOWN)
        && d.hid_path.is_some()
}

/// Name each FIDO2 key by the model its AAGUID names ("YubiKey 5 Series
/// with NFC" for a key whose USB name is "YubiKey"), as the app does once it
/// has read a key, so both name a key the same way. Uses a read this
/// process already made (a scan that read the names stored on keys made
/// one), else asks the key for its getInfo (no PIN). A key that can't be
/// read — on Windows without administrator rights, for one — keeps its USB
/// name.
pub fn add_fido_models(devices: &mut [Device], debug: bool) {
    let now = std::time::Instant::now();
    for d in devices.iter_mut().filter(|d| has_readable_info(d)) {
        let Some(path) = d.hid_path.clone() else {
            continue;
        };
        let key = (path.clone(), d.serial.clone());
        let cached = MODEL_CACHE.lock().ok().and_then(|c| {
            c.iter()
                .find(|(k, at, _)| *k == key && now.duration_since(*at) < LABEL_CACHE_TTL)
                .map(|(_, _, m)| *m)
        });
        let model = match cached {
            Some(m) => m,
            None => {
                let read = || -> Result<[u8; 16], String> {
                    let (mut dev, _) =
                        keyroost_ctap::CtapHidDevice::open(&path).map_err(|e| e.to_string())?;
                    Ok(keyroost_ctap::get_info(&mut dev)
                        .map_err(|e| e.to_string())?
                        .aaguid)
                };
                match read() {
                    Ok(aaguid) => remember_model(key, now, Some(&aaguid)),
                    Err(e) => {
                        emit(debug, || {
                            format_line(
                                Dir::Note,
                                "names",
                                &format!("{}: model not read: {e}", path.display()),
                            )
                        });
                        remember_model(key, now, None)
                    }
                }
            }
        };
        if let Some(m) = model {
            d.model = m.to_owned();
        }
    }
}

/// For every row with FIDO2 and a HID path: open it, ask getInfo, and read
/// the name stored on the key (no PIN). A U2F-only key has no getInfo or
/// name store, and a key that gave no proper INIT answer
/// ([`Caps::FIDO_PROTOCOL_UNKNOWN`]) isn't asked until it answers. A failed
/// read is
/// [`KeyLabel::ReadFailed`], traced under `debug` (never a serial). Reads
/// are reused for [`LABEL_CACHE_TTL`].
fn read_key_labels(devices: &[Device], debug: bool) -> HashMap<DeviceId, KeyLabel> {
    use keyroost_ctap::device_label::{read_label, LabelState};
    let now = std::time::Instant::now();
    let mut labels = HashMap::new();
    for d in devices.iter().filter(|d| has_readable_info(d)) {
        let Some(path) = d.hid_path.as_deref() else {
            continue;
        };
        let key = (path.to_path_buf(), d.serial.clone());
        let cached = LABEL_CACHE.lock().ok().and_then(|c| {
            c.iter()
                .find(|(k, at, _)| *k == key && now.duration_since(*at) < LABEL_CACHE_TTL)
                .map(|(_, _, l)| l.clone())
        });
        if let Some(l) = cached {
            labels.insert(d.id.clone(), l);
            continue;
        }
        let read_gen = label_generation();
        let read = || -> Result<KeyLabel, String> {
            // Whatever getInfo gives (or a failure to get it) also settles
            // the key's model for this pass (see add_fido_models), so a key
            // that doesn't answer isn't asked twice.
            let info = keyroost_ctap::CtapHidDevice::open(path)
                .map_err(|e| e.to_string())
                .and_then(|(mut dev, _)| {
                    let info = keyroost_ctap::get_info(&mut dev).map_err(|e| e.to_string())?;
                    Ok((dev, info))
                });
            let (mut dev, info) = match info {
                Ok(v) => v,
                Err(e) => {
                    remember_model(key.clone(), now, None);
                    return Err(e);
                }
            };
            remember_model(key.clone(), now, Some(&info.aaguid));
            Ok(
                match read_label(&mut dev, &info).map_err(|e| e.to_string())? {
                    LabelState::Unsupported => KeyLabel::Unsupported,
                    LabelState::Absent => KeyLabel::Absent,
                    LabelState::Present(l) => KeyLabel::from_text(&l.label),
                },
            )
        };
        let label = read().unwrap_or_else(|e| {
            emit(debug, || {
                format_line(
                    Dir::Note,
                    "names",
                    &format!("{}: name not read: {e}", path.display()),
                )
            });
            KeyLabel::ReadFailed
        });
        if let Ok(mut c) = LABEL_CACHE.lock() {
            // Under the lock, so no forget can slip in between the check
            // and the insert.
            cache_label(
                &mut c,
                read_gen,
                label_generation(),
                key,
                now,
                label.clone(),
            );
        }
        labels.insert(d.id.clone(), label);
    }
    labels
}

/// What one naming pass with names read from keys did: counts only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Learned {
    /// Keys whose storage answered.
    read: usize,
    /// Of those, keys carrying a (valid or not) name entry.
    with_name: usize,
    recorded: usize,
    dropped: usize,
    /// Why what the pass learned couldn't be saved.
    save_error: Option<String>,
    /// Changes learned but not saved because nothing may be saved.
    unsaved: usize,
    /// First-seen names on keys without a usable serial (never recorded).
    unrecordable: usize,
}

/// Record `updates` in the `keys.json` at `path`, re-read just before
/// saving so records another keyroost process wrote meanwhile are kept.
/// Returns the saved ring and the counts applied.
fn record_updates_at(
    path: &std::path::Path,
    updates: &[crate::names::NameUpdate],
) -> Result<(Keyring, usize, usize), keyroost_keyring::KeyringError> {
    let mut ring = Keyring::load_from(path)?;
    let (recorded, dropped) = crate::names::apply_updates(&mut ring, updates);
    if recorded + dropped > 0 {
        ring.save_to(path)?;
    }
    Ok((ring, recorded, dropped))
}

/// Name every row from `keyring` and `labels`. What the pass learned is
/// recorded in the `keys.json` at `save` (`None`: it may not be saved), and
/// the rows are named again from the saved file, so records another
/// keyroost process wrote meanwhile count too.
fn learn_names(
    devices: &mut [Device],
    keyring: &Keyring,
    labels: &HashMap<DeviceId, KeyLabel>,
    save: Option<&std::path::Path>,
) -> Learned {
    let updates = crate::names::apply_names(devices, keyring, labels);
    let unrecordable = updates
        .iter()
        .filter(|u| matches!(u, crate::names::NameUpdate::Unrecordable { .. }))
        .count();
    let updates: Vec<_> = updates
        .into_iter()
        .filter(|u| !matches!(u, crate::names::NameUpdate::Unrecordable { .. }))
        .collect();
    let mut learned = Learned {
        read: labels
            .values()
            .filter(|l| !matches!(l, KeyLabel::NotRead | KeyLabel::ReadFailed))
            .count(),
        with_name: labels
            .values()
            .filter(|l| matches!(l, KeyLabel::Present(_) | KeyLabel::Unreadable))
            .count(),
        unrecordable,
        ..Learned::default()
    };
    if updates.is_empty() {
        return learned;
    }
    let Some(path) = save else {
        learned.unsaved = updates.len();
        return learned;
    };
    match record_updates_at(path, &updates) {
        Ok((saved, recorded, dropped)) => {
            learned.recorded = recorded;
            learned.dropped = dropped;
            crate::names::apply_names(devices, &saved, labels);
        }
        Err(e) => learned.save_error = Some(e.to_string()),
    }
    learned
}

/// Whether the "couldn't record names" warning was given in this process.
static UNRECORDED_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The warning when names read from keys can't be recorded on this computer
/// (a failed save, no config directory, a key without a usable serial).
/// Such names still work for this session, as on a computer seeing the keys
/// for the first time. A keys.json that couldn't be loaded was already
/// reported by [`load_keyring_for_scan`], so it adds nothing here.
fn unrecorded_names_warning(learned: &Learned, has_config_dir: bool) -> Option<String> {
    let why = if let Some(e) = &learned.save_error {
        e.clone()
    } else if learned.unsaved > 0 && !has_config_dir {
        keyroost_keyring::KeyringError::NoConfigDir.to_string()
    } else if learned.unrecordable > 0 {
        "a key reports no usable serial".to_string()
    } else {
        return None;
    };
    Some(format!(
        "this computer couldn't record names read from keys ({why}); they work for \
         this session only"
    ))
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// Read the names stored on the scanned keys (no PIN) and name every row.
/// First-seen names are recorded in `keys.json` best-effort: a scan never
/// fails over it. A failed save is reported once per process
/// ([`take_scan_warnings`]); nothing is saved when `may_save` is false
/// (see [`load_keyring_for_scan`]). A name that isn't recorded still works
/// for this session, as on a computer seeing the key for the first time.
pub fn name_from_keys(devices: &mut [Device], keyring: &Keyring, may_save: bool, debug: bool) {
    let labels = read_key_labels(devices, debug);
    // From the reads just made: no further key traffic for a read key.
    add_fido_models(devices, debug);
    let path = if may_save {
        keyroost_keyring::config_path()
    } else {
        None
    };
    let learned = learn_names(devices, keyring, &labels, path.as_deref());
    if let Some(w) = unrecorded_names_warning(&learned, keyroost_keyring::config_path().is_some()) {
        // One such warning per process, whatever the reason.
        if !UNRECORDED_WARNED.swap(true, std::sync::atomic::Ordering::SeqCst) {
            warn_once(w);
        }
    }
    emit(debug, || {
        let mut line = format!(
            "read {} ({} with a name on the key); recorded {}",
            plural(learned.read, "key", "keys"),
            learned.with_name,
            plural(learned.recorded, "first-seen name", "first-seen names"),
        );
        if learned.dropped > 0 {
            line.push_str(&format!(
                "; dropped {}",
                plural(learned.dropped, "stale name", "stale names")
            ));
        }
        format_line(Dir::Note, "names", &line)
    });
}

/// [`name_from_keys`] over rows from a scan that skipped name reads
/// (`skip_key_names`), loading `keys.json` itself: for a caller that learns
/// only after scanning that it needs names stored on keys.
pub fn add_key_names(devices: &mut [Device], debug: bool) {
    let (keyring, may_save) = load_keyring_for_scan(debug);
    name_from_keys(devices, &keyring, may_save, debug);
}

/// The USB smart cards (see [`keyroost_hid::usb_smart_cards`]) that no
/// listed reader belongs to, given each listed reader's USB device. Empty
/// when any reader's device is unknown (`None`): that reader might be any of
/// the cards, so nothing is proven.
#[must_use]
pub fn smart_cards_without_reader(
    cards: &[UsbSmartCard],
    readers: &[Option<UsbDeviceKey>],
) -> Vec<UsbSmartCard> {
    if readers.iter().any(Option::is_none) {
        return Vec::new();
    }
    cards
        .iter()
        .filter(|c| {
            !readers
                .iter()
                .any(|r| same_usb_device(r.as_ref(), Some(&c.usb_device)))
        })
        .cloned()
        .collect()
}

/// Set [`Device::smart_card_unlisted`] on each row whose FIDO HID node is on
/// the same USB device as a smart card no reader belongs to. `readers` is
/// each listed reader's USB device, or `None` when PC/SC couldn't be asked:
/// then no row is marked.
fn mark_smart_card_unlisted(
    devices: &mut [Device],
    hids: &[HidDevice],
    cards: &[UsbSmartCard],
    readers: Option<&[Option<UsbDeviceKey>]>,
) {
    let unlisted = match readers {
        Some(readers) => smart_cards_without_reader(cards, readers),
        None => Vec::new(),
    };
    for d in devices {
        let hid = d
            .hid_path
            .as_ref()
            .and_then(|path| hids.iter().find(|h| &h.path == path));
        d.smart_card_unlisted = hid.is_some_and(|h| {
            unlisted
                .iter()
                .any(|c| same_usb_device(h.usb_device.as_ref(), Some(&c.usb_device)))
        });
    }
}

/// [`mark_smart_card_unlisted`] for a live scan: the readers' USB devices
/// come from the probe the scan already ran (no second connection), and the
/// smart cards from sysfs (Linux only; elsewhere none, so nothing is marked).
fn mark_live_smart_cards(
    devices: &mut [Device],
    hids: &[HidDevice],
    probes: &[ReaderProbe],
    pcsc_up: bool,
) {
    let readers: Vec<Option<UsbDeviceKey>> = probes.iter().map(|p| p.usb_device.clone()).collect();
    mark_smart_card_unlisted(
        devices,
        hids,
        &keyroost_hid::usb_smart_cards(),
        pcsc_up.then_some(readers.as_slice()),
    );
}

/// Build the unified device list (see [`enumerate`]) with options.
pub fn enumerate_with(opts: &EnumerateOptions) -> Result<Vec<Device>, String> {
    let hids = keyroost_hid::enumerate().map_err(|e| format!("HID enumeration failed: {e}"))?;
    let probed = keyroost_transport::probe_readers_with(opts.molto2_serials());
    let pcsc_up = probed.is_ok();
    let probes = probed.unwrap_or_default();
    let (keyring, may_save) = load_keyring_for_scan(opts.debug);
    if opts.skip_identity_reads {
        // A quick re-check scan uses INIT answers and TrustKey serials
        // already known; it asks no key.
        let ids = crate::identity::Identities {
            trustkey: crate::identity::trustkey_serials(&hids, false, opts.debug),
            ..Default::default()
        };
        let mut devices = correlate_with(&hids, &probes, &keyring, &ids, &MatchOptions::default());
        let (u2f_only, unknown) = fido_protocol_paths(&hids, opts.may_ask_protocol(), opts.debug);
        mark_fido_protocol(&mut devices, &u2f_only, &unknown);
        mark_live_smart_cards(&mut devices, &hids, &probes, pcsc_up);
        return Ok(devices);
    }
    let mut devices = correlate_live_asking(
        &hids,
        &probes,
        &keyring,
        opts.debug,
        opts.may_ask_protocol(),
    );
    mark_live_smart_cards(&mut devices, &hids, &probes, pcsc_up);
    if !opts.skip_key_names {
        name_from_keys(&mut devices, &keyring, may_save, opts.debug);
    }
    Ok(devices)
}

/// Each FIDO interface's last answer to CTAPHID INIT, by plug-in: its path,
/// USB position and IDs. A replug (new position, or a reused path with a
/// different key) asks again. An answer ([`InitAnswer::Cbor`]) is kept
/// until unplug; a failed ask is asked again on the next scan that may ask.
type FidoProtocolCache = Vec<((PathBuf, Option<UsbDeviceKey>, u16, u16), InitAnswer)>;
static FIDO_PROTOCOL_CACHE: std::sync::Mutex<FidoProtocolCache> = std::sync::Mutex::new(Vec::new());

/// The FIDO interfaces among `hids` that speak only U2F, and those that
/// opened but gave no proper INIT answer (protocol unknown), from each
/// key's CTAPHID INIT answer (asked only when `may_ask`). One open of the
/// interface; nothing is sent beyond INIT. An interface never asked, or
/// that couldn't be opened, is in neither set and keeps FIDO2.
fn fido_protocol_paths(
    hids: &[HidDevice],
    may_ask: bool,
    debug: bool,
) -> (
    std::collections::HashSet<PathBuf>,
    std::collections::HashSet<PathBuf>,
) {
    let Ok(mut cache) = FIDO_PROTOCOL_CACHE.lock() else {
        return Default::default();
    };
    fido_protocols_from(&mut cache, hids, may_ask, |path| {
        keyroost_transport::identity::ctaphid_speaks_cbor(path, debug)
    })
}

/// [`fido_protocol_paths`] against `cache`, with `ask` as the question to a
/// key. Only FIDO interfaces are asked: on macOS and Windows `hids` holds
/// every HID device, keyboards and mice too.
fn fido_protocols_from(
    cache: &mut FidoProtocolCache,
    hids: &[HidDevice],
    may_ask: bool,
    mut ask: impl FnMut(&std::path::Path) -> InitAnswer,
) -> (
    std::collections::HashSet<PathBuf>,
    std::collections::HashSet<PathBuf>,
) {
    let mut u2f_only = std::collections::HashSet::new();
    let mut unknown = std::collections::HashSet::new();
    // Forget interfaces that are gone, so the cache can't grow without end.
    cache.retain(|(k, _)| hids.iter().any(|h| h.path == k.0));
    for h in hids.iter().filter(|h| h.is_fido()) {
        let key = (
            h.path.clone(),
            h.usb_device.clone(),
            h.vendor_id,
            h.product_id,
        );
        let cached = cache.iter_mut().find(|(k, _)| *k == key);
        let answer = match cached {
            Some((_, a @ InitAnswer::Cbor(_))) => Some(*a),
            Some((_, a)) if may_ask => {
                *a = ask(&h.path);
                Some(*a)
            }
            Some((_, a)) => Some(*a),
            None if may_ask => {
                let a = ask(&h.path);
                cache.push((key, a));
                Some(a)
            }
            None => None,
        };
        match answer {
            Some(InitAnswer::Cbor(false)) => {
                u2f_only.insert(h.path.clone());
            }
            Some(InitAnswer::NoProperAnswer) => {
                unknown.insert(h.path.clone());
            }
            Some(InitAnswer::Cbor(true) | InitAnswer::NotOpened) | None => {}
        }
    }
    (u2f_only, unknown)
}

/// Mark the rows whose FIDO interface is in `u2f_only` with
/// [`Caps::U2F_ONLY`], and those in `unknown` with
/// [`Caps::FIDO_PROTOCOL_UNKNOWN`] and FIDO2 unverified. A row with a HID
/// path in neither set has FIDO2 as the HID node shows it.
fn mark_fido_protocol(
    devices: &mut [Device],
    u2f_only: &std::collections::HashSet<PathBuf>,
    unknown: &std::collections::HashSet<PathBuf>,
) {
    for d in devices.iter_mut() {
        if !d.caps.has(Caps::FIDO2) {
            continue;
        }
        let Some(path) = d.hid_path.as_ref() else {
            continue;
        };
        if unknown.contains(path) {
            d.caps.remove(Caps::U2F_ONLY);
            d.caps.insert(Caps::FIDO_PROTOCOL_UNKNOWN);
            d.unverified.insert(Caps::FIDO2);
        } else {
            d.caps.remove(Caps::FIDO_PROTOCOL_UNKNOWN);
            d.unverified.remove(Caps::FIDO2);
            if u2f_only.contains(path) {
                d.caps.insert(Caps::U2F_ONLY);
            } else {
                d.caps.remove(Caps::U2F_ONLY);
            }
        }
    }
}

/// Build the unified device list. Blocking: enumerates FIDO HID nodes and probes
/// PC/SC readers, then correlates, matching by device-reported identity where
/// topology is unavailable, and names every row — reading the name a FIDO
/// key stores on itself (no PIN) and recording first-seen names best-effort
/// ([`name_from_keys`]). A HID-layer failure is a hard error; PC/SC
/// problems degrade to an empty probe list (FIDO-only keys still appear).
pub fn enumerate() -> Result<Vec<Device>, String> {
    enumerate_with(&EnumerateOptions::default())
}

/// One applet-reset step in a whole-device factory reset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResetStep {
    Oath,
    OpenPgp,
    Token2Otp,
    /// The Feitian OTP applet's own RESET
    /// (`keyroost_transport::FeitianOtpSession::reset`): it wipes the
    /// applet's accounts once the key is touched.
    FeitianOtp,
    /// Resetting the PIV applet — `keyroost_transport::PivSession::
    /// factory_reset` decides on its own, from a live fingerprint, exactly
    /// which mechanism this ends up running: a PIV-only reset (several
    /// shapes, `keyroost_transport::FactoryResetPlan`), or a device-wide one
    /// (`keyroost_piv::compat::PivExtension::ResetGlobal` — today: HID
    /// Crescendo's RESET CARD against its ACA instance, taking at least one
    /// other applet down with PIV). Placed right before [`Self::Fido`],
    /// not with the other card applets above: unlike them, whether this step
    /// belongs in the plan *at all* needs that same live fingerprint —
    /// `factory_reset` refuses outright when neither mechanism is available —
    /// so a caller that has fingerprinted and found neither should remove it
    /// with [`exclude_unresettable_piv`] before running the plan, the same
    /// way [`Self::Fido`] always stays last regardless.
    Piv,
    Fido,
    /// CanoKey's own device-wide factory reset, in place of every other
    /// step: it wipes FIDO2, OATH, OpenPGP, PIV, NDEF and PASS and restores
    /// the key's settings and Admin PIN, once the Admin PIN is blocked and
    /// the key is touched each time it blinks
    /// (`keyroost_transport::CanoKeyAdminSession::factory_reset`). The only
    /// step [`factory_reset_plan_for`] plans for a CanoKey on its own USB
    /// reader ([`crate::canokey::takes_device_reset`]).
    CanoKey,
}

impl ResetStep {
    /// Short badge label — matches the capability vocabulary the CLI/GUI
    /// already show, so the reset summary reads consistently.
    pub fn label(self) -> &'static str {
        match self {
            ResetStep::Oath => "OATH",
            ResetStep::OpenPgp => "OpenPGP",
            ResetStep::Piv => "PIV",
            ResetStep::Token2Otp => "OTP",
            ResetStep::FeitianOtp => "FEITIAN-OTP",
            ResetStep::Fido => "FIDO2",
            ResetStep::CanoKey => "Whole device",
        }
    }
}

/// [`factory_reset_plan`] for one device: the plan from its capabilities,
/// except for a CanoKey on its own USB reader, which takes CanoKey's
/// device-wide reset as its single step ([`ResetStep::CanoKey`]).
pub fn factory_reset_plan_for(dev: &Device) -> Vec<ResetStep> {
    if crate::canokey::takes_device_reset(dev) {
        vec![ResetStep::CanoKey]
    } else {
        factory_reset_plan(dev.caps)
    }
}

/// Ordered factory-reset steps for a key with these capabilities. Card
/// applets first (silent wipes), FIDO last (its reset needs a replug +
/// touch ceremony, so it ends the flow); [`ResetStep::Piv`] sits immediately
/// before FIDO rather than alongside the other card applets — see that
/// variant's doc for why. Only applets the key advertises appear. Pure — the
/// single source of truth both the CLI and GUI consume, so they can never
/// disagree about what "everything" means.
///
/// Callers pass [`Device::caps`], the *offered* set, so an unverified
/// capability (see [`CapState::Unverified`]) gets its reset step too:
/// unverified behaves as "offer it", and the attempt itself reports
/// whether the applet is really there. The exception is a FIDO HID
/// interface that gave no proper INIT answer
/// ([`Caps::FIDO_PROTOCOL_UNKNOWN`]): no FIDO2 step until the key answers.
/// [`ResetStep::Piv`] is the one other case this doesn't itself resolve:
/// `Caps::PIV` says the applet is there, not that it can be reset at all — call
/// [`exclude_unresettable_piv`] once a live fingerprint confirms it can't.
pub fn factory_reset_plan(caps: Caps) -> Vec<ResetStep> {
    let mut steps = Vec::new();
    if caps.has(Caps::OATH) {
        steps.push(ResetStep::Oath);
    }
    if caps.has(Caps::PGP) {
        steps.push(ResetStep::OpenPgp);
    }
    if caps.has(Caps::OTP) {
        steps.push(ResetStep::Token2Otp);
    }
    if caps.has(Caps::FEITIAN_OTP) {
        steps.push(ResetStep::FeitianOtp);
    }
    if caps.has(Caps::PIV) {
        steps.push(ResetStep::Piv);
    }
    // U2F has no reset command: a U2F-only interface has no FIDO2 step, and
    // neither has a HID interface that gave no proper INIT answer.
    if caps.has(Caps::FIDO2) && !caps.has(Caps::U2F_ONLY) && !caps.has(Caps::FIDO_PROTOCOL_UNKNOWN)
    {
        steps.push(ResetStep::Fido);
    }
    steps
}

/// Remove [`ResetStep::Piv`] from an already-built [`factory_reset_plan`]
/// result — call once a live fingerprint
/// (`keyroost_transport::PivSession::preview_factory_reset` resolving
/// `keyroost_transport::PivResetPreview::Unsupported`) confirms neither
/// `keyroost_piv::compat::PivExtension::Reset` nor `PivExtension::
/// ResetGlobal` is available, so a factory reset never shows the applet in
/// its confirmation dialog, nor attempts it, for a device that was never
/// going to accept any reset mechanism.
///
/// Separate from `factory_reset_plan` itself on purpose: that function is
/// pure and caps-only, but whether PIV can be reset at all needs a live
/// fingerprint that only a caller holding an open session can have. A
/// no-op if the plan doesn't contain [`ResetStep::Piv`] to begin with (e.g.
/// `Caps::PIV` wasn't set).
pub fn exclude_unresettable_piv(plan: &mut Vec<ResetStep>) {
    plan.retain(|s| *s != ResetStep::Piv);
}

/// The other connected devices that stop a FIDO2 reset of `target` over USB,
/// by name; empty when nothing does.
///
/// A USB key accepts a reset only just after power-up, so the reset is sent
/// to the key that comes back after a replug, and keyroost has to know that
/// is the key the wipe was confirmed for. A key with a serial is recognized
/// by it. One without has nothing to be recognized by, so it can only be
/// reset while it is the only device connected: then the key that comes back
/// can be no other (see [`serial_less_reinsert`]). Checked before the reset is
/// confirmed, so a key that would be refused after the replug is refused
/// before anything is wiped. Every device counts, not just FIDO keys: the
/// same rule decides after the replug, where one more row of any kind means
/// the key can't be singled out.
pub fn serial_less_reset_blockers(target: &Device, devices: &[Device]) -> Vec<String> {
    if !target.serial.is_empty() {
        return Vec::new();
    }
    // The target's own row is matched by its FIDO node as well as its id:
    // a caller may hold the target from one scan and `devices` from another.
    let is_target =
        |d: &Device| d.id == target.id || (d.hid_path.is_some() && d.hid_path == target.hid_path);
    devices
        .iter()
        .filter(|d| !is_target(d))
        .map(|d| d.name.clone().unwrap_or_else(|| d.model_title()))
        .collect()
}

/// What to do with a fresh FIDO connection while a reset is armed for a key
/// with no serial ([`serial_less_reset_blockers`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialLessReinsert {
    /// It is the only device connected and has no serial: send the reset.
    Fire,
    /// Not settled yet (the key is still coming up): look again.
    Wait,
    /// Another device is connected, so the key can't be singled out: refuse.
    Refuse,
}

/// Decide a fresh FIDO connection at `cand_path` for a reset armed on a key
/// with no serial, given every device connected now. The caller has already
/// checked that the connection is new and has the armed key's USB ids.
pub fn serial_less_reinsert(cand_path: &Path, devices: &[Device]) -> SerialLessReinsert {
    match devices {
        [only] if only.hid_path.as_deref() == Some(cand_path) && only.serial.is_empty() => {
            SerialLessReinsert::Fire
        }
        [] | [_] => SerialLessReinsert::Wait,
        _ => SerialLessReinsert::Refuse,
    }
}

/// The step name to show for a [`StepOutcome::WipedGlobal`] report line,
/// naming the whole device rather than just [`ResetStep::Piv`] — see that
/// variant's doc for why. Shared between the CLI and GUI so the two never
/// drift on the wording.
pub const PIV_GLOBAL_RESET_LABEL: &str = "Whole device (via PIV)";

/// The outcome of one reset step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StepOutcome {
    /// The applet was reset to factory state.
    Wiped,
    /// Wiped, but via a device-wide reset mechanism that took at least one
    /// other applet down with it, not a mechanism confined to this one
    /// applet — so a report line naming only this step's applet (`PIV`)
    /// undersells what actually happened. Callers that only care whether the
    /// wipe itself happened should treat this the same as `Wiped`; callers
    /// building a *label* for the step should use [`PIV_GLOBAL_RESET_LABEL`]
    /// instead of [`ResetStep::label`]. Today's one producer: PIV's
    /// `PivExtension::ResetGlobal` path succeeding cleanly
    /// (`keyroost_transport::FactoryResetOutcome::WipedGlobal`).
    WipedGlobal,
    /// The applet *was* reset to factory state, but a non-fatal follow-up
    /// step afterward failed; the string describes what went wrong and what
    /// to do about it. The applet itself isn't left in its old state —
    /// unlike `Failed`, a caller that only cares whether the wipe itself
    /// happened (pane re-initialisation, a plain wiped/not-wiped count)
    /// should treat this the same as `Wiped` — but the follow-up failure is
    /// real and still needs surfacing on its own, the same way `Failed`
    /// does. Today's one producer: PIV's device-wide reset mechanism, when
    /// RESET CARD succeeds but restoring the courtesy XAUTH-key factory
    /// default afterward fails
    /// (`keyroost_transport::FactoryResetOutcome::WipedKeyRestoreFailed`).
    WipedWithWarning(String),
    /// The reset was attempted and failed; the string is the reason.
    Failed(String),
    /// The step was never attempted; the string says why. `factory_reset_plan`
    /// itself only *offers* a step when its applet is present (an absent
    /// applet is simply omitted, not reported `Skipped`) — this variant is for
    /// a step that *was* offered but the runner decided, once it had live
    /// device data a `Caps`-only plan can't see, not to touch it. Today's one
    /// producer: the PIV step, when `keyroost_transport::PivSession::
    /// factory_reset` refuses before attempting anything —
    /// `keyroost_piv::compat::PivExtension::Reset` and `ResetGlobal` both
    /// known-unsupported (`exclude_unresettable_piv` should normally have
    /// dropped the step already; this is the fallback for when the earlier
    /// fingerprint that decision relied on couldn't be taken and the plan
    /// still offered it), or `PivQuirk::ResetNeedsManagementAuth` applying
    /// with no credential supplied — either way, better to say so plainly
    /// than to either silently omit the applet or burn its PIN/PUK for a
    /// RESET that was never going to be accepted.
    Skipped(String),
}

/// One line of a factory-reset report: which applet, and how it went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepReport {
    pub step: ResetStep,
    pub outcome: StepOutcome,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{CanonicalId, IdScheme, Identities};
    use keyroost_hid::{HID_USAGE_FIDO_AUTHENTICATOR, HID_USAGE_PAGE_FIDO};
    use std::path::PathBuf;

    /// A connected row for the serial-less reset rule: `hid` is its FIDO node.
    fn row(id: &str, model: &str, serial: &str, hid: Option<&str>) -> Device {
        Device {
            id: id.into(),
            name: None,
            vendor: "Token2".into(),
            model: model.into(),
            serial: serial.into(),
            transport: String::new(),
            firmware: String::new(),
            caps: Caps::default(),
            unverified: Caps::default(),
            kind: DeviceKind::Key,
            hid_path: hid.map(PathBuf::from),
            reader: None,
            hid_serial: None,
            former_serial: None,
            naming: Naming::default(),
            smart_card_unlisted: false,
            key_serial: None,
        }
    }

    #[test]
    fn a_serial_less_key_resets_only_when_it_is_alone() {
        let key = row("k", "PIN+ Series", "", Some("/dev/hidraw7"));
        assert!(serial_less_reset_blockers(&key, std::slice::from_ref(&key)).is_empty());
        // The same key from another scan, under another id, is still itself.
        let rescanned = row("k2", "PIN+ Series", "", Some("/dev/hidraw7"));
        assert!(serial_less_reset_blockers(&key, &[rescanned]).is_empty());
        // Any other row stops it, a token with no FIDO side included: the
        // check after the replug counts every row too.
        let mut molto = row("m", "Molto2", "ABC", None);
        assert_eq!(
            serial_less_reset_blockers(&key, &[key.clone(), molto.clone()]),
            vec!["Molto2".to_string()]
        );
        molto.name = Some("desk token".into());
        assert_eq!(
            serial_less_reset_blockers(&key, &[molto, key.clone()]),
            vec!["desk token".to_string()]
        );
        // A key with a serial is recognized by it: nothing stops it.
        let yubi = row("y", "YubiKey", "37806840", Some("/dev/hidraw3"));
        assert!(serial_less_reset_blockers(&yubi, &[yubi.clone(), key]).is_empty());
    }

    #[test]
    fn a_serial_less_reinsert_fires_only_on_the_lone_key() {
        let p = Path::new("/dev/hidraw9");
        let key = row("k", "PIN+ Series", "", Some("/dev/hidraw9"));
        assert_eq!(
            serial_less_reinsert(p, std::slice::from_ref(&key)),
            SerialLessReinsert::Fire
        );
        // Not up yet, or up under another node: look again.
        assert_eq!(serial_less_reinsert(p, &[]), SerialLessReinsert::Wait);
        let elsewhere = row("k", "PIN+ Series", "", Some("/dev/hidraw4"));
        assert_eq!(
            serial_less_reinsert(p, &[elsewhere]),
            SerialLessReinsert::Wait
        );
        // Came back with a serial: not the serial-less key that was confirmed.
        let serial = row("k", "PIN+ Series", "1234", Some("/dev/hidraw9"));
        assert_eq!(serial_less_reinsert(p, &[serial]), SerialLessReinsert::Wait);
        // Anything else connected and the key can't be singled out.
        let other = row("o", "PIN+ Series", "", Some("/dev/hidraw5"));
        assert_eq!(
            serial_less_reinsert(p, &[key, other]),
            SerialLessReinsert::Refuse
        );
    }

    fn hid(
        vid: u16,
        pid: u16,
        path: &str,
        serial: Option<&str>,
        bus: Option<u8>,
        addr: Option<u8>,
    ) -> HidDevice {
        HidDevice {
            path: path.into(),
            vendor_id: vid,
            product_id: pid,
            product_name: "Security Key".into(),
            usage_page: HID_USAGE_PAGE_FIDO,
            usage: HID_USAGE_FIDO_AUTHENTICATOR,
            serial_number: serial.map(str::to_owned),
            usb_device: UsbDeviceKey::from_bus_addr(bus, addr),
        }
    }

    // A test fixture mirroring ReaderProbe's fields; the arg count is inherent.
    #[allow(clippy::too_many_arguments)]
    fn probe(
        name: &str,
        molto2: bool,
        oath: bool,
        pgp: bool,
        piv: bool,
        yk_serial: Option<&str>,
        bus: Option<u8>,
        addr: Option<u8>,
    ) -> ReaderProbe {
        ReaderProbe {
            reader_name: name.into(),
            is_molto2: molto2,
            serial: None,
            former_serial: None,
            openpgp_manufacturer: None,
            has_oath: oath,
            has_openpgp: pgp,
            has_piv: piv,
            has_fido: false,
            fido_ctap2_confirmed: false,
            has_otp: false,
            has_feitian_otp: false,
            is_prog: false,
            prog_serial: None,
            yubikey_serial: yk_serial.map(str::to_owned),
            usb_device: UsbDeviceKey::from_bus_addr(bus, addr),
            usb_product: None,
        }
    }

    fn smart_card(bus: u8, addr: u8) -> UsbSmartCard {
        UsbSmartCard {
            vendor_id: 0x349e,
            product_id: 0x0024,
            product_name: "PIN+ Key".into(),
            usb_device: UsbDeviceKey::BusAddr(bus, addr),
        }
    }

    #[test]
    fn a_smart_card_with_a_listed_reader_is_not_unlisted() {
        let cards = [smart_card(1, 7)];
        let readers = [Some(UsbDeviceKey::BusAddr(1, 7))];
        assert!(smart_cards_without_reader(&cards, &readers).is_empty());
    }

    #[test]
    fn a_smart_card_no_reader_matches_is_unlisted() {
        let cards = [smart_card(1, 7), smart_card(1, 9)];
        let readers = [Some(UsbDeviceKey::BusAddr(1, 7))];
        assert_eq!(
            smart_cards_without_reader(&cards, &readers),
            vec![smart_card(1, 9)]
        );
        // No readers at all: every card is unlisted.
        assert_eq!(
            smart_cards_without_reader(&cards, &[]),
            cards.to_vec(),
            "no reader listed"
        );
    }

    #[test]
    fn a_reader_of_unknown_device_suppresses_every_hint() {
        // That reader might be either card, so nothing is proven.
        let cards = [smart_card(1, 7), smart_card(1, 9)];
        let readers = [Some(UsbDeviceKey::BusAddr(1, 7)), None];
        assert!(smart_cards_without_reader(&cards, &readers).is_empty());
    }

    #[test]
    fn the_key_row_of_an_unlisted_smart_card_is_marked() {
        let hids = [
            hid(0x349e, 0x0024, "/dev/hidraw0", None, Some(1), Some(9)),
            hid(0x1050, 0x0407, "/dev/hidraw1", None, Some(1), Some(7)),
        ];
        let mut devs = correlate(&hids, &[], &Keyring::default());
        assert!(devs.iter().all(|d| !d.smart_card_unlisted), "default off");
        let cards = [smart_card(1, 7), smart_card(1, 9)];
        let readers = [Some(UsbDeviceKey::BusAddr(1, 7))];
        mark_smart_card_unlisted(&mut devs, &hids, &cards, Some(&readers));
        let marked: Vec<_> = devs
            .iter()
            .filter(|d| d.smart_card_unlisted)
            .map(|d| d.hid_path.clone())
            .collect();
        assert_eq!(marked, vec![Some(PathBuf::from("/dev/hidraw0"))]);
    }

    #[test]
    fn no_smart_card_hint_when_pcsc_is_down() {
        let hids = [hid(0x349e, 0x0024, "/dev/hidraw0", None, Some(1), Some(9))];
        let mut devs = correlate(&hids, &[], &Keyring::default());
        let cards = [smart_card(1, 9)];
        mark_smart_card_unlisted(&mut devs, &hids, &cards, None);
        assert!(!devs[0].smart_card_unlisted);
    }

    #[test]
    fn no_smart_card_hint_when_a_reader_device_is_unknown() {
        let hids = [hid(0x349e, 0x0024, "/dev/hidraw0", None, Some(1), Some(9))];
        let mut devs = correlate(&hids, &[], &Keyring::default());
        let cards = [smart_card(1, 9)];
        mark_smart_card_unlisted(&mut devs, &hids, &cards, Some(&[None]));
        assert!(!devs[0].smart_card_unlisted);
    }

    #[test]
    fn molto2_with_no_hid_sibling_is_a_token() {
        let probes = [probe(
            "TOKEN2 Molto2 (5C7D…) 02 00",
            true,
            false,
            false,
            false,
            None,
            Some(9),
            Some(4),
        )];
        let devs = correlate(&[], &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].kind, DeviceKind::Token);
        assert_eq!(devs[0].model, "Molto2");
        assert!(devs[0].caps.has(Caps::TOTP));
    }

    #[test]
    fn molto2_flag_with_hid_sibling_is_not_a_token() {
        let probes = [probe(
            "TOKEN2 something 02 00",
            true,
            false,
            false,
            false,
            None,
            Some(9),
            Some(4),
        )];
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0013,
            "/dev/hidraw9",
            Some("S1"),
            Some(9),
            Some(4),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert!(devs.iter().all(|d| d.kind != DeviceKind::Token));
    }

    #[test]
    fn duplicate_serial_fido_keys_stay_distinct() {
        // Two pure-FIDO keys that advertise the SAME USB serial must not collapse
        // into one selectable identity (KEY-015).
        let hids = [
            hid(
                0x1234,
                0x0001,
                "/dev/hidraw0",
                Some("CLONE"),
                Some(1),
                Some(2),
            ),
            hid(
                0x1234,
                0x0001,
                "/dev/hidraw1",
                Some("CLONE"),
                Some(1),
                Some(3),
            ),
        ];
        let devs = correlate(&hids, &[], &Keyring::default());
        assert_eq!(devs.len(), 2, "duplicate serials must not merge");
        assert_ne!(devs[0].id, devs[1].id, "ids must be distinct");
    }

    #[test]
    fn two_token2_keys_are_deduped_by_topology() {
        // #51: two Token2 PIN+ keys, each with a FIDO HID node AND a PC/SC reader
        // whose name contains "Token2". The vendor-name heuristic matches both
        // readers and gives up, so without topology disambiguation each key was
        // listed twice (its CCID device plus an unmerged HID-only device).
        let probes = [
            probe(
                "Token2 PIN+ Bio 00 00",
                false,
                true,
                false,
                false,
                None,
                Some(1),
                Some(2),
            ),
            probe(
                "Token2 PIN+ Octo 00 00",
                false,
                true,
                false,
                false,
                None,
                Some(1),
                Some(3),
            ),
        ];
        let hids = [
            hid(
                keyroost_proto::USB_VID,
                0x0031,
                "/dev/hidraw1",
                None,
                Some(1),
                Some(2),
            ),
            hid(
                keyroost_proto::USB_VID,
                0x0032,
                "/dev/hidraw2",
                None,
                Some(1),
                Some(3),
            ),
        ];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(
            devs.len(),
            2,
            "each key should appear once, got {} devices",
            devs.len()
        );
        assert!(devs.iter().all(|d| d.kind == DeviceKind::Key));
        assert!(
            devs.iter().all(|d| d.transport.contains("FIDO HID")),
            "both keys should have merged their FIDO HID into the CCID device"
        );
    }

    #[test]
    fn yubikey_unions_hid_fido_with_ccid_applets() {
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            true,
            true,
            Some("37806840"),
            Some(9),
            Some(16),
        )];
        let hids = [hid(
            0x1050,
            0x0407,
            "/dev/hidraw17",
            None,
            Some(9),
            Some(16),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        let d = &devs[0];
        assert_eq!(d.kind, DeviceKind::Key);
        assert!(
            d.caps.has(Caps::FIDO2)
                && d.caps.has(Caps::OATH)
                && d.caps.has(Caps::PGP)
                && d.caps.has(Caps::PIV)
        );
        assert_eq!(d.serial, "37806840");
    }

    #[test]
    fn solo2_merges_by_shared_serial() {
        let serial = "07A9568FBE31AD5DAD1F2298476CF0D4";
        let probes = [probe(
            "SoloKeys Solo 2 [CCID/ICCD Interface] 01 00",
            false,
            true,
            false,
            false,
            None,
            Some(9),
            Some(15),
        )];
        let hids = [hid(
            0x1209,
            0xbeee,
            "/dev/hidraw14",
            Some(serial),
            Some(9),
            Some(15),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert!(devs
            .iter()
            .any(|d| d.kind == DeviceKind::Key && d.caps.has(Caps::FIDO2)));
        assert!(devs.iter().all(|d| d.kind != DeviceKind::Token));
    }

    #[test]
    fn token2_fido_key_gets_otp_cap_by_pid() {
        let probes: [ReaderProbe; 0] = [];
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0013,
            "/dev/hidraw9",
            Some("S1"),
            Some(9),
            Some(4),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert!(devs[0].caps.has(Caps::FIDO2) && devs[0].caps.has(Caps::OTP));
    }

    #[test]
    fn a_pid_function_set_never_hides_the_otp_surface() {
        // v0.7.7 suppressed OTP for product ids whose vendor function set omits
        // it (#82). Token2 corrected the premise in #95: Bio3 (0x0204) HAS OTP,
        // over CCID, despite reading FIDO+PGP — it has no HOTP-over-HID and so
        // ships with the HID channel disabled. A function set that omits OTP
        // therefore does not mean the applet is absent, only that it may live
        // on a channel this enumeration cannot see.
        //
        // 0x0204 is the vendor-confirmed case; the rest share the same shape
        // and the same unverified premise, so none may be denied the surface.
        for pid in [0x0024u16, 0x0025, 0x0014, 0x0015, 0x0200, 0x0204, 0x0205] {
            let hids = [hid(
                keyroost_proto::USB_VID,
                pid,
                "/dev/hidraw9",
                Some("S1"),
                Some(9),
                Some(4),
            )];
            let devs = correlate(&hids, &[], &Keyring::default());
            assert_eq!(devs.len(), 1);
            assert!(
                devs[0].caps.has(Caps::OTP),
                "PID {pid:#06x} must keep the OTP surface: hiding an applet a key \
                 really has (Bio3, #95) is worse than offering one that turns out \
                 to be absent, which now fails with an actionable message"
            );
        }
    }

    #[test]
    fn the_otp_surface_survives_a_merge_into_a_card_row() {
        // The OTP bit is set in two places and both must agree — this is the
        // path where the HID node merges into an existing card row rather than
        // creating one.
        let probes = [probe(
            "Token2 PIN+ 00 00",
            false,
            false,
            true,
            false,
            None,
            Some(1),
            Some(2),
        )];
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0025,
            "/dev/hidraw1",
            Some("S2"),
            Some(1),
            Some(2),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert!(devs[0].caps.has(Caps::FIDO2) && devs[0].caps.has(Caps::PGP));
        assert!(devs[0].caps.has(Caps::OTP));
    }

    #[test]
    fn unknown_token2_pid_still_gets_otp_cap() {
        // FAIL OPEN. Token2 keeps adding product ids for new configurations; an
        // id we have not captured must keep the pre-table behaviour and still be
        // offered OTP. Hiding an applet a user's key really has is a worse
        // failure than showing a surface that turns out to be absent. Since #95
        // no id suppresses the capability at all — this pins the unknown-id half
        // of that rule specifically, so it survives any future re-narrowing.
        for pid in [0x0099u16, 0x0031, 0x0500] {
            assert_eq!(keyroost_proto::token2_functions(pid), None);
            let hids = [hid(
                keyroost_proto::USB_VID,
                pid,
                "/dev/hidraw9",
                Some("S1"),
                Some(9),
                Some(4),
            )];
            let devs = correlate(&hids, &[], &Keyring::default());
            assert_eq!(devs.len(), 1);
            assert!(
                devs[0].caps.has(Caps::OTP),
                "unknown PID {pid:#06x} must keep OTP"
            );
        }
    }

    #[test]
    fn probed_applets_are_present_not_unverified() {
        // Every capability on a probe-backed row came from a real SELECT over
        // the reader — ground truth, so the tri-state reads Present.
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            true,
            true,
            Some("37806840"),
            Some(9),
            Some(16),
        )];
        let hids = [hid(
            0x1050,
            0x0407,
            "/dev/hidraw17",
            None,
            Some(9),
            Some(16),
        )];
        let d = &correlate(&hids, &probes, &Keyring::default())[0];
        for c in [Caps::FIDO2, Caps::OATH, Caps::PGP, Caps::PIV] {
            assert_eq!(d.cap_state(c), CapState::Present);
        }
        assert!(d.unverified.is_empty());
    }

    #[test]
    fn probed_absent_stays_absent() {
        // A SELECT the card declined is recorded absence, not an offer: the
        // surface is neither offered nor rendered. (OATH answered; PGP/PIV
        // declined.)
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            false,
            false,
            Some("37806840"),
            Some(9),
            Some(16),
        )];
        let d = &correlate(&[], &probes, &Keyring::default())[0];
        assert_eq!(d.cap_state(Caps::OATH), CapState::Present);
        assert_eq!(d.cap_state(Caps::PGP), CapState::Absent);
        assert_eq!(d.cap_state(Caps::PIV), CapState::Absent);
        assert!(!d.caps.has(Caps::PGP) && !d.caps.has(Caps::PIV));
    }

    #[test]
    fn hid_only_token2_otp_is_unverified_and_still_offered() {
        // A USB-HID-only enumeration has asked the device nothing over a card
        // channel. FIDO2 is Present (the HID node is the evidence); OTP is
        // offered on the vendor hint — and now honestly recorded as
        // Unverified rather than silently written down as present.
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0013,
            "/dev/hidraw9",
            Some("S1"),
            Some(9),
            Some(4),
        )];
        let d = &correlate(&hids, &[], &Keyring::default())[0];
        assert_eq!(d.cap_state(Caps::FIDO2), CapState::Present);
        assert_eq!(d.cap_state(Caps::OTP), CapState::Unverified);
        // Unverified ALWAYS behaves as "offer it": the caps bit is set, so
        // every existing caller (targeting, tabs, reset planning) sees it.
        assert!(d.caps.has(Caps::OTP));
        assert_eq!(
            factory_reset_plan(d.caps),
            vec![ResetStep::Token2Otp, ResetStep::Fido],
            "an unverified OTP capability must still get its reset step"
        );
        assert_eq!(
            d.cap_badge_states(),
            vec![("FIDO2", CapState::Present), ("OTP", CapState::Unverified)]
        );
    }

    #[test]
    fn probe_answer_beats_the_vendor_hint_on_merge() {
        // When the reader DID answer the OTP applet's SELECT, the merge keeps
        // it verified — the hint never downgrades ground truth.
        let mut p = probe(
            "Token2 PIN+ 00 00",
            false,
            false,
            false,
            false,
            None,
            Some(1),
            Some(2),
        );
        p.has_otp = true;
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0025,
            "/dev/hidraw1",
            Some("S2"),
            Some(1),
            Some(2),
        )];
        let devs = correlate(&hids, std::slice::from_ref(&p), &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].cap_state(Caps::OTP), CapState::Present);
        assert!(!devs[0].unverified.has(Caps::OTP));
    }

    #[test]
    fn merged_card_row_offers_otp_as_unverified_when_the_probe_declined() {
        // The probe SELECTed the OTP applet and got a decline, but the vendor
        // hint still offers the surface (#95: the applet may live on a channel
        // the probe cannot see). Offered — and labeled unverified, because
        // neither answer was proven.
        let probes = [probe(
            "Token2 PIN+ 00 00",
            false,
            false,
            true,
            false,
            None,
            Some(1),
            Some(2),
        )];
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0025,
            "/dev/hidraw1",
            Some("S2"),
            Some(1),
            Some(2),
        )];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].cap_state(Caps::PGP), CapState::Present);
        assert_eq!(devs[0].cap_state(Caps::OTP), CapState::Unverified);
        assert!(devs[0].caps.has(Caps::OTP), "still offered");
        assert_eq!(devs[0].cap_state(Caps::FIDO2), CapState::Present);
    }

    #[test]
    fn unverified_never_comes_from_the_pid_table() {
        // Standing decision: no device→capability matrix. The tri-state must
        // be identical across product ids — one whose vendor function set
        // lists OTP, one whose set omits it (Bio3, the #95 case), and ids the
        // table has never heard of. Only the vendor id (a label-grade hint)
        // and real probes may feed the state.
        let mut states = std::collections::HashSet::new();
        for pid in [0x0013u16, 0x0204, 0x0099, 0x0500] {
            let hids = [hid(
                keyroost_proto::USB_VID,
                pid,
                "/dev/hidraw9",
                Some("S1"),
                Some(9),
                Some(4),
            )];
            let d = &correlate(&hids, &[], &Keyring::default())[0];
            states.insert(format!("{:?}", d.cap_state(Caps::OTP)));
        }
        assert_eq!(
            states.into_iter().collect::<Vec<_>>(),
            vec!["Unverified".to_string()],
            "every Token2 product id must get the same OTP state"
        );
        // Another vendor's key is untouched by the hint: Absent, not offered.
        let other = [hid(0x1209, 0x0013, "/dev/hidraw3", Some("SK"), None, None)];
        let d = &correlate(&other, &[], &Keyring::default())[0];
        assert_eq!(d.cap_state(Caps::OTP), CapState::Absent);
    }

    #[test]
    fn unverified_is_always_a_subset_of_caps() {
        // The structural guarantee behind "unverified still behaves as offer
        // it": an unverified bit outside `caps` would be a capability that is
        // rendered but not offered, which no surface handles.
        let probes = [probe(
            "Token2 PIN+ 00 00",
            false,
            true,
            false,
            false,
            None,
            Some(1),
            Some(2),
        )];
        let hids = [
            hid(
                keyroost_proto::USB_VID,
                0x0025,
                "/dev/hidraw1",
                Some("S2"),
                Some(1),
                Some(2),
            ),
            hid(0x1050, 0x0407, "/dev/hidraw2", Some("YK"), Some(1), Some(3)),
        ];
        for d in correlate(&hids, &probes, &Keyring::default()) {
            for c in [
                Caps::FIDO2,
                Caps::OATH,
                Caps::PGP,
                Caps::PIV,
                Caps::TOTP,
                Caps::OTP,
                Caps::PROG,
            ] {
                assert!(
                    !d.unverified.has(c) || d.caps.has(c),
                    "unverified must be a subset of caps"
                );
            }
        }
    }

    #[test]
    fn otp_suppression_is_scoped_to_the_token2_vid() {
        // The PID table is Token2's; another vendor's key that happens to use a
        // colliding product id is untouched by it — no OTP either way, since OTP
        // is a Token2-only applet here.
        for pid in [0x0025u16, 0x0026] {
            let hids = [hid(
                0x1209,
                pid,
                "/dev/hidraw3",
                Some("SK"),
                Some(9),
                Some(7),
            )];
            let devs = correlate(&hids, &[], &Keyring::default());
            assert_eq!(devs.len(), 1);
            assert_eq!(devs[0].vendor, "SoloKeys");
            assert!(devs[0].caps.has(Caps::FIDO2));
            assert!(!devs[0].caps.has(Caps::OTP));
        }
    }

    #[test]
    fn caps_insert_has_and_empty() {
        let mut c = Caps::default();
        assert!(c.is_empty());
        c.insert(Caps::FIDO2);
        c.insert(Caps::PIV);
        assert!(c.has(Caps::FIDO2));
        assert!(c.has(Caps::PIV));
        assert!(!c.has(Caps::OATH));
        assert!(!c.is_empty());
    }

    #[test]
    fn clean_model_strips_vendor_brackets_and_index() {
        assert_eq!(
            clean_model(
                "SoloKeys Solo 2 [CCID/ICCD Interface] (07A9) 01 00",
                "SoloKeys"
            ),
            "Solo 2"
        );
        assert_eq!(
            clean_model("Yubico YubiKey OTP+FIDO+CCID 00 00", "Yubico"),
            "YubiKey"
        );
        assert_eq!(clean_model("Nitrokey 3", "Nitrokey"), "3");
    }

    #[test]
    fn reader_row_without_a_model_takes_the_hid_product_name() {
        // Windows names a Solo 2's reader `SoloKeys CCID/ICCD Interface 0`:
        // nothing but the vendor survives, so the matched HID side names it.
        let mut h = hid(0x1209, 0xbeee, "/dev/hidraw3", None, Some(3), Some(7));
        h.product_name = "Solo 2 Security Key".into();
        let p = probe(
            "SoloKeys CCID/ICCD Interface",
            false,
            true,
            false,
            false,
            None,
            Some(3),
            Some(7),
        );
        let devs = correlate(&[h.clone()], &[p], &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].model, "Solo 2");
        // A reader name that has a model keeps it.
        h.product_name = "Something Else".into();
        let p = probe(
            "SoloKeys Solo 2 [CCID/ICCD Interface] 01 00",
            false,
            true,
            false,
            false,
            None,
            Some(3),
            Some(7),
        );
        let devs = correlate(&[h], &[p], &Keyring::default());
        assert_eq!(devs[0].model, "Solo 2");
    }

    #[test]
    fn reader_row_without_a_model_takes_the_device_tree_product_name() {
        // Non-admin Windows: no HID side at all, but the device tree still
        // gives the reader's USB product string.
        let mut p = probe(
            "SoloKeys CCID/ICCD Interface",
            false,
            true,
            false,
            false,
            None,
            None,
            None,
        );
        p.usb_product = Some("Solo 2 Security Key".into());
        let devs = correlate(&[], &[p.clone()], &Keyring::default());
        assert_eq!(devs[0].model, "Solo 2");
        // A product string that says no more than the vendor changes nothing.
        p.usb_product = Some("SoloKeys Security Key".into());
        let devs = correlate(&[], &[p], &Keyring::default());
        assert_eq!(devs[0].model, "SoloKeys");
    }

    #[test]
    fn model_title_adds_the_vendor_to_a_model_without_letters() {
        let p = probe(
            "SoloKeys Solo 2 [CCID/ICCD Interface] (07A9) 01 00",
            false,
            true,
            false,
            false,
            None,
            None,
            None,
        );
        let mut d = correlate(&[], &[p], &Keyring::default()).remove(0);
        assert_eq!(d.model_title(), "Solo 2");
        // A Nitrokey 3: the vendor word is stripped from "Nitrokey 3".
        d.vendor = "Nitrokey".into();
        d.model = "3".into();
        assert_eq!(d.model_title(), "Nitrokey 3");
        d.vendor = String::new();
        assert_eq!(d.model_title(), "3");
    }

    #[test]
    fn reader_model_drops_the_windows_reader_number() {
        // Reader names as Windows writes them (#51 VM test).
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID 0", "Yubico", true),
            "YubiKey"
        );
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID 1", "Yubico", true),
            "YubiKey"
        );
        assert_eq!(
            reader_model("SoloKeys CCID/ICCD Interface 0", "SoloKeys", true),
            "SoloKeys"
        );
        // The Windows index is a counter, not a single digit.
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID 10", "Yubico", true),
            "YubiKey"
        );
        // pcsc-lite (Linux): `NN NN` port groups.
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID 01 00", "Yubico", false),
            "YubiKey"
        );
        // macOS: the USB product string, with ` 01` on a second identical
        // reader. A trailing number there can be the model's own.
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID", "Yubico", false),
            "YubiKey"
        );
        assert_eq!(
            reader_model("Yubico YubiKey OTP+FIDO+CCID 01", "Yubico", false),
            "YubiKey"
        );
        assert_eq!(reader_model("Nitrokey 3", "Nitrokey", false), "3");
    }

    #[test]
    fn vendor_name_maps_known_vids() {
        assert_eq!(vendor_name(0x1050), "Yubico");
        assert_eq!(vendor_name(0x1209), "SoloKeys");
        assert_eq!(vendor_name(0x349e), "Token2");
        assert_eq!(vendor_name(0xffff), "Security key");
        // 0x311F is eWBM's in the USB-IF list, now selling as TrustKey;
        // it was filed under Feitian by mistake (re #195).
        assert_eq!(vendor_name(0x311f), "TrustKey");
        assert_eq!(clean_model("TrustKey B210H", "TrustKey"), "B210H");
    }

    #[test]
    fn card_vendor_prefers_openpgp_manufacturer_over_reader_name() {
        // Known manufacturer id -> registry vendor name, regardless of reader.
        assert_eq!(
            card_vendor(Some(0x0011), "Alcor Micro Corp. AU9540 00 00"),
            "Token2"
        );
        assert_eq!(
            card_vendor(Some(0x000F), "SCM Microsystems Inc. reader 00"),
            "Nitrokey"
        );
        // No/unknown manufacturer id -> fall back to the reader-name first word.
        assert_eq!(card_vendor(None, "Feitian ePass 00"), "Feitian");
        assert_eq!(card_vendor(Some(0x1234), "SCM Micro 00"), "SCM");
        // Empty reader name with no manufacturer -> the existing "Key" default.
        assert_eq!(card_vendor(None, ""), "Key");
    }

    #[test]
    fn two_yubikeys_do_not_collapse() {
        // Two YubiKeys, disambiguated by USB topology — must stay two devices, each
        // with its own serial and FIDO2+OATH caps (guards the phase-3 topology match).
        let probes = [
            probe(
                "Yubico YubiKey OTP+FIDO+CCID 00 00",
                false,
                true,
                false,
                false,
                Some("111"),
                Some(9),
                Some(16),
            ),
            probe(
                "Yubico YubiKey OTP+FIDO+CCID 01 00",
                false,
                true,
                false,
                false,
                Some("222"),
                Some(9),
                Some(17),
            ),
        ];
        let hids = [
            hid(0x1050, 0x0407, "/dev/hidraw17", None, Some(9), Some(16)),
            hid(0x1050, 0x0407, "/dev/hidraw18", None, Some(9), Some(17)),
        ];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 2);
        let serials: std::collections::HashSet<String> =
            devs.iter().map(|d| d.serial.clone()).collect();
        assert!(serials.contains("111") && serials.contains("222"));
        assert!(devs
            .iter()
            .all(|d| d.caps.has(Caps::FIDO2) && d.caps.has(Caps::OATH)));
    }

    #[test]
    fn cap_badges_vocabulary() {
        // A Token shows a single "TOTP token" badge regardless of other bits.
        let probes = [probe(
            "TOKEN2 Molto2 02 00",
            true,
            false,
            false,
            false,
            None,
            Some(9),
            Some(4),
        )];
        let molto = &correlate(&[], &probes, &Keyring::default())[0];
        assert_eq!(molto.cap_badges(), vec!["TOTP token"]);

        // A Token2 FIDO key (FIDO2 + OTP by PID) badges both, in canonical order.
        let hids = [hid(
            keyroost_proto::USB_VID,
            0x0013,
            "/dev/hidraw9",
            Some("S1"),
            Some(9),
            Some(4),
        )];
        let key = &correlate(&hids, &[], &Keyring::default())[0];
        assert_eq!(key.cap_badges(), vec!["FIDO2", "OTP"]);

        // A full YubiKey badges FIDO2/OATH/PGP/PIV in order (no OTP).
        let yk_probe = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            true,
            true,
            Some("37806840"),
            Some(9),
            Some(16),
        )];
        let yk_hid = [hid(
            0x1050,
            0x0407,
            "/dev/hidraw17",
            None,
            Some(9),
            Some(16),
        )];
        let yk = &correlate(&yk_hid, &yk_probe, &Keyring::default())[0];
        assert_eq!(yk.cap_badges(), vec!["FIDO2", "OATH", "PGP", "PIV"]);

        // The Feitian OTP applet badges in the app's words, after the rest.
        let mut ft_probe = probe(
            "FS CCID 0",
            false,
            false,
            true,
            true,
            None,
            Some(9),
            Some(5),
        );
        ft_probe.has_feitian_otp = true;
        let ft = &correlate(&[], &[ft_probe], &Keyring::default())[0];
        assert_eq!(ft.cap_badges(), vec!["PGP", "PIV", "FEITIAN-OTP"]);
    }

    /// A Feitian key seen only as a FIDO HID device is offered the OTP
    /// surface, unverified: its applet answers through that interface too.
    /// Another vendor's HID-only key is not.
    #[test]
    fn a_hid_only_feitian_key_is_offered_feitian_otp_unverified() {
        let hids = [hid(
            0x096e,
            0x0853,
            "/dev/hidraw4",
            Some("S9"),
            Some(1),
            Some(4),
        )];
        let d = &correlate(&hids, &[], &Keyring::default())[0];
        assert_eq!(d.cap_state(Caps::FEITIAN_OTP), CapState::Unverified);
        assert!(
            crate::select::Need::FeitianOtp.admits(d),
            "over its HID path"
        );
        let hids = [hid(
            0x1050,
            0x0407,
            "/dev/hidraw5",
            Some("S8"),
            Some(1),
            Some(5),
        )];
        let d = &correlate(&hids, &[], &Keyring::default())[0];
        assert!(!d.caps.has(Caps::FEITIAN_OTP));
    }

    /// A B210H's FIDO node with the key's own serial (`ids.trustkey`).
    fn b210h_with(serial: Option<&str>, ring: &Keyring) -> Device {
        let hids = [hid(
            0x311f,
            0x4a2a,
            "/dev/hidraw6",
            Some("U00000000001"),
            Some(1),
            Some(6),
        )];
        let mut ids = Identities::default();
        if let Some(s) = serial {
            ids.trustkey
                .insert(PathBuf::from("/dev/hidraw6"), s.to_string());
        }
        correlate_with(&hids, &[], ring, &ids, &MatchOptions::default()).remove(0)
    }

    /// The row's identity (serial, id, saved-name matching) is the USB
    /// serial on every scan; the key's own serial is a display detail.
    #[test]
    fn a_b210h_row_offers_trustkey_otp_and_keeps_its_usb_serial_as_identity() {
        let d = b210h_with(Some("TKTEST000000000042"), &Keyring::default());
        assert_eq!(d.serial, "U00000000001");
        assert_eq!(d.id, "serial:U00000000001");
        assert_eq!(d.former_serial, None);
        assert_eq!(d.key_serial.as_deref(), Some("TKTEST000000000042"));
        assert_eq!(crate::names::row_serials(&d), ["U00000000001"]);
        assert_eq!(d.cap_state(Caps::TRUSTKEY_OTP), CapState::Present);
        assert!(d.cap_badges().contains(&"TRUSTKEY-OTP"));
        assert!(crate::select::Need::TrustKeyOtp.admits(&d));
    }

    #[test]
    fn a_b210h_whose_serial_was_not_read_has_the_same_identity_and_otp_unverified() {
        let read = b210h_with(Some("TKTEST000000000042"), &Keyring::default());
        let d = b210h_with(None, &Keyring::default());
        assert_eq!(d.serial, "U00000000001");
        assert_eq!(d.id, read.id);
        assert_eq!(d.key_serial, None);
        assert_eq!(d.cap_state(Caps::TRUSTKEY_OTP), CapState::Unverified);
    }

    #[test]
    fn another_trustkey_product_gets_no_trustkey_otp() {
        let hids = [hid(
            0x311f,
            0x4a2b,
            "/dev/hidraw6",
            Some("U00000000001"),
            Some(1),
            Some(6),
        )];
        let mut ids = Identities::default();
        // Even a serial read for its path (it never is) changes nothing.
        ids.trustkey
            .insert(PathBuf::from("/dev/hidraw6"), "TKTEST000000000042".into());
        let d = &correlate_with(
            &hids,
            &[],
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        )[0];
        assert!(!d.caps.has(Caps::TRUSTKEY_OTP));
        assert_eq!(d.serial, "U00000000001");
        assert_eq!(d.key_serial, None);
        assert!(!d.cap_badges().contains(&"TRUSTKEY-OTP"));
    }

    #[test]
    fn a_name_saved_under_the_usb_serial_still_applies() {
        let mut ring = Keyring::default();
        ring.set_name(
            "U00000000001",
            "Travel",
            keyroost_keyring::NameStore::Computer,
            keyroost_keyring::RecordMeta::default(),
        )
        .unwrap();
        for read in [Some("TKTEST000000000042"), None] {
            let d = b210h_with(read, &ring);
            assert_eq!(d.name.as_deref(), Some("Travel"), "{read:?}");
        }
    }

    /// A name given while the key's serial was read is still the key's on a
    /// scan where that read failed (no access, busy, declined): it is kept
    /// under the USB serial, never moved to the key's own serial.
    #[test]
    fn a_b210h_name_applies_on_a_scan_whose_serial_read_failed() {
        let mut ring = Keyring::default();
        let read = b210h_with(Some("TKTEST000000000042"), &ring);
        crate::names::set_key_name(
            &mut ring,
            &crate::names::row_serials(&read),
            "Travel",
            keyroost_keyring::NameStore::Computer,
            keyroost_keyring::RecordMeta::default(),
        )
        .unwrap();
        let own = ring.fingerprint_of("TKTEST000000000042");
        assert!(own.is_some());
        assert!(
            !ring.keys.iter().any(|r| r.fingerprint == own),
            "no record under the key's own serial"
        );
        let failed = b210h_with(None, &ring);
        assert_eq!(failed.name.as_deref(), Some("Travel"));
        assert_eq!(failed.id, read.id);
    }

    /// A Feitian key's OTP applet has a reset step of its own, with the
    /// other card applets and before PIV and FIDO2.
    #[test]
    fn factory_reset_has_a_feitian_otp_step() {
        let mut caps = Caps::default();
        caps.insert(Caps::PGP);
        assert_eq!(factory_reset_plan(caps), vec![ResetStep::OpenPgp]);
        for c in [Caps::FEITIAN_OTP, Caps::PIV, Caps::FIDO2] {
            caps.insert(c);
        }
        assert_eq!(
            factory_reset_plan(caps),
            vec![
                ResetStep::OpenPgp,
                ResetStep::FeitianOtp,
                ResetStep::Piv,
                ResetStep::Fido
            ]
        );
        assert_eq!(ResetStep::FeitianOtp.label(), "FEITIAN-OTP");
    }

    #[test]
    fn fido_only_non_token2_key_is_plain_fido2() {
        // A Nitrokey FIDO HID with no CCID reader → one Key, FIDO2 only (no OTP),
        // vendor/model derived from the USB vendor id + product name.
        let probes: [ReaderProbe; 0] = [];
        let mut h = hid(
            0x20a0,
            0x0001,
            "/dev/hidraw3",
            Some("NK1"),
            Some(9),
            Some(20),
        );
        h.product_name = "Nitrokey 3".into();
        let devs = correlate(&[h], &probes, &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].kind, DeviceKind::Key);
        assert!(devs[0].caps.has(Caps::FIDO2));
        assert!(!devs[0].caps.has(Caps::OTP));
        assert_eq!(devs[0].vendor, "Nitrokey");
    }

    #[test]
    fn yubikey_with_reader_and_fido_only_yubico_key_stay_distinct() {
        // A full YubiKey (reader + HID) next to a FIDO-only Security Key by
        // Yubico. The second node reports its own bus/address and matches no
        // reader — it must NOT adopt the YubiKey's reader "because there is only
        // one". Merging them put the Security Key's hid_path on the YubiKey's
        // row, so every FIDO operation (PIN entry, credentials list, credentials delete)
        // landed on a key the user never selected.
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            false,
            false,
            Some("11111111"),
            Some(9),
            Some(16),
        )];
        let hids = [
            hid(0x1050, 0x0407, "/dev/hidraw17", None, Some(9), Some(16)),
            hid(0x1050, 0x0406, "/dev/hidraw18", None, Some(9), Some(20)),
        ];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 2, "two physical keys must stay two devices");
        let card = devs
            .iter()
            .find(|d| d.reader.is_some())
            .expect("the YubiKey keeps its reader");
        assert_eq!(card.serial, "11111111");
        assert_eq!(
            card.hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw17")),
            "the reader-backed row must carry its OWN FIDO node"
        );
        let fido_only = devs
            .iter()
            .find(|d| d.reader.is_none())
            .expect("the FIDO-only key stands alone");
        assert_eq!(
            fido_only.hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw18"))
        );
        assert!(
            fido_only.serial.is_empty(),
            "the FIDO-only key must not inherit the other key's CCID serial"
        );
    }

    #[test]
    fn fido_only_yubico_key_never_adopts_an_unrelated_reader() {
        // A FIDO-only Yubico key plus one unrelated reader holding a PIV card.
        // Collapsing them hid the card behind the key's row and bypassed the
        // CLI's "several keys are connected, select one" refusal, so a
        // factory-reset ran against a card the user never selected.
        let unrelated = probe(
            "Alcor Micro AU9540 00 00",
            false,
            false,
            false,
            true,
            None,
            Some(9),
            Some(30),
        );
        // Topology reported and unmatched.
        let devs = correlate(
            &[hid(
                0x1050,
                0x0406,
                "/dev/hidraw18",
                None,
                Some(9),
                Some(20),
            )],
            std::slice::from_ref(&unrelated),
            &Keyring::default(),
        );
        assert_eq!(devs.len(), 2, "an unrelated reader is not this key's");
        // Same again with no topology at all (the Windows/macOS HID backend):
        // the vendor plausibility check alone must still keep them apart.
        let devs = correlate(
            &[hid(0x1050, 0x0406, "/dev/hidraw18", None, None, None)],
            std::slice::from_ref(&unrelated),
            &Keyring::default(),
        );
        assert_eq!(
            devs.len(),
            2,
            "a non-Yubico reader is never a Yubico key's fallback candidate"
        );
    }

    #[test]
    fn yubikey_without_reported_topology_still_merges() {
        // hidapi on Windows and macOS reports no bus/address at all, so the
        // single-candidate fallback is the ONLY correlation signal there. One
        // key, one Yubico reader: they must still merge into one device.
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(
            devs.len(),
            1,
            "correlation must still work without topology"
        );
        assert_eq!(devs[0].serial, "11111111");
        assert!(devs[0].caps.has(Caps::FIDO2) && devs[0].caps.has(Caps::OATH));
        assert!(devs[0].transport.contains("FIDO HID"));
    }

    /// The reproduction shape for the reader-theft regression: one key that has
    /// both a reader and a FIDO node (bus 2 / address 7), and a second key of the
    /// *same vendor* that is FIDO-only (bus 2 / address 5). The reader's name
    /// carries the vendor word, so the FIDO-only node matches it by name — but it
    /// reported topology and matched no reader, which is positive evidence it is a
    /// different device. Returned as `(reader-backed row, FIDO-only row)`.
    fn nitrokey_pair(fido_only_first: bool) -> (Device, Device) {
        let probes = [probe(
            "Nitrokey 3 [CCID/ICCD Interface] 00 00",
            false,
            true,
            false,
            false,
            None,
            Some(2),
            Some(7),
        )];
        let mut sibling = hid(0x20a0, 0x42b2, "/dev/hidraw4", None, Some(2), Some(7));
        sibling.product_name = "Nitrokey 3".into();
        let mut fido_only = hid(0x20a0, 0x42b2, "/dev/hidraw3", None, Some(2), Some(5));
        fido_only.product_name = "Nitrokey 3".into();
        let hids = if fido_only_first {
            [fido_only, sibling]
        } else {
            [sibling, fido_only]
        };
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 2, "two physical keys must stay two devices");
        let card = devs
            .iter()
            .find(|d| d.reader.is_some())
            .expect("the CCID key keeps its reader")
            .clone();
        let alone = devs
            .iter()
            .find(|d| d.reader.is_none())
            .expect("the FIDO-only key stands alone")
            .clone();
        (card, alone)
    }

    #[test]
    fn exact_topology_wins_the_reader_in_either_enumeration_order() {
        // A weak name-only guess must never claim a reader ahead of the node that
        // proves, by exact USB bus+address, that it is that reader's own sibling.
        // Binding first-come-first-served made the answer depend on enumeration
        // order: card operations went to one physical key and FIDO operations to
        // another, silently, under a single row.
        for fido_only_first in [true, false] {
            let (card, alone) = nitrokey_pair(fido_only_first);
            assert_eq!(
                card.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw4")),
                "the reader-backed row must carry its OWN FIDO node \
                 (fido_only_first = {fido_only_first})"
            );
            assert_eq!(
                alone.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw3")),
                "the FIDO-only key keeps its own node (fido_only_first = {fido_only_first})"
            );
            assert!(card.caps.has(Caps::OATH) && card.caps.has(Caps::FIDO2));
            assert!(!alone.caps.has(Caps::OATH));
        }
    }

    #[test]
    fn token2_fido_only_key_never_steals_a_sibling_readers_row() {
        // Same shape with Token2 keys, whose reader names also carry the vendor
        // word — and where a mixed row would send the OTP applet to one key and
        // the FIDO reset to another.
        for fido_only_first in [true, false] {
            let probes = [probe(
                "Token2 PIN+ Bio 00 00",
                false,
                true,
                false,
                false,
                None,
                Some(1),
                Some(2),
            )];
            let sibling = hid(
                keyroost_proto::USB_VID,
                0x0031,
                "/dev/hidraw1",
                None,
                Some(1),
                Some(2),
            );
            let fido_only = hid(
                keyroost_proto::USB_VID,
                0x0013,
                "/dev/hidraw2",
                None,
                Some(1),
                Some(5),
            );
            let hids = if fido_only_first {
                [fido_only, sibling]
            } else {
                [sibling, fido_only]
            };
            let devs = correlate(&hids, &probes, &Keyring::default());
            assert_eq!(devs.len(), 2, "two physical keys must stay two devices");
            let card = devs
                .iter()
                .find(|d| d.reader.is_some())
                .expect("reader row");
            assert_eq!(
                card.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw1")),
                "the reader-backed row must carry its OWN FIDO node \
                 (fido_only_first = {fido_only_first})"
            );
            let alone = devs
                .iter()
                .find(|d| d.reader.is_none())
                .expect("FIDO-only row");
            assert_eq!(
                alone.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw2"))
            );
        }
    }

    #[test]
    fn non_yubico_key_without_reported_topology_still_merges() {
        // The Windows/macOS HID backend reports no bus/address, so the vendor-name
        // fallback is the only correlation signal there. One key, one reader whose
        // name carries the vendor word: they must still merge into one device.
        let probes = [probe(
            "Nitrokey 3 [CCID/ICCD Interface] 00 00",
            false,
            true,
            false,
            false,
            None,
            None,
            None,
        )];
        let mut h = hid(0x20a0, 0x42b2, "/dev/hidraw3", None, None, None);
        h.product_name = "Nitrokey 3".into();
        let devs = correlate(&[h], &probes, &Keyring::default());
        assert_eq!(
            devs.len(),
            1,
            "correlation must still work without topology"
        );
        assert_eq!(
            devs[0].hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw3"))
        );
        assert!(devs[0].caps.has(Caps::FIDO2) && devs[0].caps.has(Caps::OATH));
        assert!(devs[0].transport.contains("FIDO HID"));
    }

    /// Two topology-free Yubico nodes and a single Yubico reader — the shape
    /// hidapi reports on macOS (and on Windows when the device tree gave no
    /// node), where `usb_device` is `None`, so
    /// the vendor guess is the only correlation path. One of these nodes is a
    /// FIDO-only key with no card interface at all, but nothing in the reported
    /// data says which. Returned in the given enumeration order.
    fn topology_free_yubico_pair(fido_only_first: bool) -> Vec<Device> {
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        let card_sibling = hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None);
        let fido_only = hid(0x1050, 0x0406, "/dev/hidraw18", None, None, None);
        let hids = if fido_only_first {
            [fido_only, card_sibling]
        } else {
            [card_sibling, fido_only]
        };
        correlate(&hids, &probes, &Keyring::default())
    }

    #[test]
    fn two_topology_free_nodes_contending_for_one_reader_bind_none() {
        // Neither node can be shown to own the reader, and guessing sends every
        // FIDO operation on that row — PIN change, credential deletion,
        // authenticatorReset — to whichever key the backend enumerated first.
        // The reader therefore stays on its own row, the same shape produced
        // when a key's reader is absent. Asserted in BOTH orders: the previous
        // test only checked that the reader was claimed once and that two hidraw
        // paths existed, which is true of the wrong binding too.
        for fido_only_first in [true, false] {
            let devs = topology_free_yubico_pair(fido_only_first);
            assert_eq!(
                devs.len(),
                3,
                "the card and both FIDO nodes each get their own row \
                 (fido_only_first = {fido_only_first})"
            );
            let claimed: Vec<&Device> = devs.iter().filter(|d| d.reader.is_some()).collect();
            assert_eq!(
                claimed.len(),
                1,
                "one reader, one row (fido_only_first = {fido_only_first})"
            );
            assert_eq!(
                claimed[0].hid_path, None,
                "an unresolvable tie must bind no FIDO node to the reader \
                 (fido_only_first = {fido_only_first})"
            );
            let mut paths: Vec<String> = devs
                .iter()
                .filter_map(|d| d.hid_path.as_ref().map(|p| p.display().to_string()))
                .collect();
            paths.sort();
            assert_eq!(
                paths,
                ["/dev/hidraw17", "/dev/hidraw18"],
                "each FIDO node keeps its own hidraw node (fido_only_first = {fido_only_first})"
            );
        }
    }

    #[test]
    fn contended_reader_serial_is_never_stamped_on_a_fido_row() {
        // The reader's CCID serial identifies exactly one physical key. Handing
        // it to both FIDO rows would make them indistinguishable — and would
        // defeat the re-check that a reset ran against the key the user picked.
        for fido_only_first in [true, false] {
            let devs = topology_free_yubico_pair(fido_only_first);
            let holders = devs.iter().filter(|d| d.serial == "11111111").count();
            assert_eq!(
                holders, 1,
                "only the card row may report the CCID serial \
                 (fido_only_first = {fido_only_first})"
            );
            for d in devs.iter().filter(|d| d.hid_path.is_some()) {
                assert!(
                    d.serial.is_empty(),
                    "a FIDO row must not inherit the card's serial \
                     (fido_only_first = {fido_only_first})"
                );
            }
        }
    }

    #[test]
    fn single_topology_free_node_still_merges_with_its_reader() {
        // The common Windows/macOS case, and the one the contention rule must
        // not cost us: one key, one reader, nothing to contend with — they merge
        // into a single row carrying both the reader and the FIDO node.
        let probes = [probe(
            "Yubico YubiKey OTP+FIDO+CCID 00 00",
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1, "one key must still be one row");
        assert_eq!(devs[0].serial, "11111111");
        assert_eq!(
            devs[0].hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw17"))
        );
        assert_eq!(
            devs[0].reader.as_deref(),
            Some("Yubico YubiKey OTP+FIDO+CCID 00 00")
        );
        assert!(devs[0].caps.has(Caps::FIDO2) && devs[0].caps.has(Caps::OATH));
    }

    #[test]
    fn reported_topology_is_unaffected_by_the_contention_rule() {
        // Same two Yubico keys, but on a backend that reports bus+address (the
        // sysfs path): pass 1 settles ownership on hard evidence, so the tie
        // never arises and the card key keeps its own FIDO node in either order.
        for fido_only_first in [true, false] {
            let probes = [probe(
                "Yubico YubiKey OTP+FIDO+CCID 00 00",
                false,
                true,
                false,
                false,
                Some("11111111"),
                Some(9),
                Some(16),
            )];
            let card_sibling = hid(0x1050, 0x0407, "/dev/hidraw17", None, Some(9), Some(16));
            let fido_only = hid(0x1050, 0x0406, "/dev/hidraw18", None, Some(9), Some(20));
            let hids = if fido_only_first {
                [fido_only, card_sibling]
            } else {
                [card_sibling, fido_only]
            };
            let devs = correlate(&hids, &probes, &Keyring::default());
            assert_eq!(devs.len(), 2, "two physical keys must stay two devices");
            let card = devs
                .iter()
                .find(|d| d.reader.is_some())
                .expect("the card key keeps its reader");
            assert_eq!(
                card.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw17")),
                "the reader-backed row must carry its OWN FIDO node \
                 (fido_only_first = {fido_only_first})"
            );
            assert_eq!(card.serial, "11111111");
            let alone = devs
                .iter()
                .find(|d| d.reader.is_none())
                .expect("the FIDO-only key stands alone");
            assert_eq!(
                alone.hid_path.as_deref(),
                Some(std::path::Path::new("/dev/hidraw18"))
            );
            assert!(alone.serial.is_empty());
        }
    }

    const Y: IdScheme = IdScheme::YubicoSerial;
    const S: IdScheme = IdScheme::Solo2Uuid;
    const YK0: &str = "Yubico YubiKey OTP+FIDO+CCID 00 00";
    const YK1: &str = "Yubico YubiKey OTP+FIDO+CCID 01 00";

    fn ids(hid: &[(&str, IdScheme, &str)], reader: &[(&str, IdScheme, &str)]) -> Identities {
        let mut out = Identities::default();
        for (p, s, v) in hid {
            out.hid.insert(
                PathBuf::from(p),
                CanonicalId {
                    scheme: *s,
                    value: v.to_string(),
                },
            );
        }
        for (r, s, v) in reader {
            out.reader.insert(
                r.to_string(),
                CanonicalId {
                    scheme: *s,
                    value: v.to_string(),
                },
            );
        }
        out
    }

    type Row = (
        String,
        String,
        Option<PathBuf>,
        Option<String>,
        Vec<&'static str>,
        String,
    );
    fn rows(devs: &[Device]) -> Vec<Row> {
        let mut v: Vec<Row> = devs
            .iter()
            .map(|d| {
                (
                    d.id.clone(),
                    d.serial.clone(),
                    d.hid_path.clone(),
                    d.reader.clone(),
                    d.cap_badges(),
                    d.transport.clone(),
                )
            })
            .collect();
        v.sort();
        v
    }

    fn yk_pair_probes() -> [ReaderProbe; 2] {
        [
            probe(YK0, false, true, false, false, Some("11111111"), None, None),
            probe(YK1, false, true, false, false, Some("22222222"), None, None),
        ]
    }
    fn yk_pair_hids() -> [HidDevice; 2] {
        [
            hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None),
            hid(0x1050, 0x0407, "/dev/hidraw18", None, None, None),
        ]
    }

    #[test]
    fn identity_matches_two_topology_free_yubikeys() {
        let (hids, probes) = (yk_pair_hids(), yk_pair_probes());
        // Today's #51 shape: nothing can be attributed, four rows.
        assert_eq!(correlate(&hids, &probes, &Keyring::default()).len(), 4);
        let ids = ids(
            &[
                ("/dev/hidraw17", Y, "22222222"),
                ("/dev/hidraw18", Y, "11111111"),
            ],
            &[(YK0, Y, "11111111"), (YK1, Y, "22222222")],
        );
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        );
        assert_eq!(devs.len(), 2, "one physical key = one row");
        let one = devs.iter().find(|d| d.serial == "11111111").unwrap();
        assert_eq!(
            one.hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw18"))
        );
        assert_eq!(one.reader.as_deref(), Some(YK0));
        let two = devs.iter().find(|d| d.serial == "22222222").unwrap();
        assert_eq!(
            two.hid_path.as_deref(),
            Some(std::path::Path::new("/dev/hidraw17"))
        );
        assert_eq!(two.reader.as_deref(), Some(YK1));
    }

    /// One Feitian key on macOS (#334): neither side has a USB position and
    /// the reader's name has no "Feitian" in it, so only the value both sides
    /// report can join them. Different values stay two rows.
    #[test]
    fn a_feitian_keys_halves_join_on_the_value_both_report() {
        const READER: &str = "FS FIDO CCID KB";
        const F: IdScheme = IdScheme::FeitianOtpValue;
        let hids = [hid(0x096e, 0x0853, "DevSrvsID:1", None, None, None)];
        let mut card = probe(READER, false, false, true, true, None, None, None);
        card.has_feitian_otp = true;
        card.serial = Some("00004876".into());
        let probes = [card];
        let join = |on_card: &str| {
            let ids = ids(
                &[("DevSrvsID:1", F, "a1b2c3d4e5f61728")],
                &[(READER, F, on_card)],
            );
            correlate_with(
                &hids,
                &probes,
                &Keyring::default(),
                &ids,
                &MatchOptions::default(),
            )
        };
        let one = join("a1b2c3d4e5f61728");
        assert_eq!(one.len(), 1, "one key, one row");
        assert_eq!(one[0].reader.as_deref(), Some(READER));
        assert!(one[0].hid_path.is_some());
        assert_eq!(one[0].serial, "00004876");
        assert_eq!(one[0].hid_serial, None, "the value is never a serial");
        assert_eq!(
            one[0].cap_badges(),
            vec!["FIDO2", "PGP", "PIV", "FEITIAN-OTP"]
        );
        let two = join("ffeeddccbbaa9988");
        assert_eq!(two.len(), 2, "two keys, two rows");
        let fido = two.iter().find(|d| d.hid_path.is_some()).unwrap();
        assert_eq!((fido.serial.as_str(), &fido.hid_serial), ("", &None));
    }

    #[test]
    fn identity_on_one_side_only_keeps_rows_split() {
        // The HID side never answered: no identity bind, rows as today.
        let (hids, probes) = (yk_pair_hids(), yk_pair_probes());
        let ids = ids(&[], &[(YK0, Y, "11111111"), (YK1, Y, "22222222")]);
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        );
        assert_eq!(
            rows(&devs),
            rows(&correlate(&hids, &probes, &Keyring::default()))
        );
        assert!(devs
            .iter()
            .all(|d| !(d.hid_path.is_some() && d.reader.is_some())));
    }

    #[test]
    fn identical_identities_never_bind_and_stay_distinct() {
        let hids = yk_pair_hids();
        let probes = [
            probe(YK0, false, true, false, false, Some("11111111"), None, None),
            probe(YK1, false, true, false, false, Some("11111111"), None, None),
        ];
        let ids = ids(
            &[
                ("/dev/hidraw17", Y, "11111111"),
                ("/dev/hidraw18", Y, "11111111"),
            ],
            &[(YK0, Y, "11111111"), (YK1, Y, "11111111")],
        );
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        );
        assert_eq!(devs.len(), 4);
        assert!(devs
            .iter()
            .all(|d| !(d.hid_path.is_some() && d.reader.is_some())));
        let mut ids_seen: Vec<&str> = devs.iter().map(|d| d.id.as_str()).collect();
        ids_seen.sort();
        ids_seen.dedup();
        assert_eq!(
            ids_seen.len(),
            4,
            "duplicate identities get #-suffixed ids (KEY-015)"
        );
    }

    #[test]
    fn identity_mismatch_blocks_the_vendor_guess() {
        // One topology-free Yubico node + one Yubico reader: v0.12.0 binds them
        // by vendor; if both answered and the answers differ, they are two keys.
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let probes = [probe(
            YK0,
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        assert_eq!(correlate(&hids, &probes, &Keyring::default()).len(), 1);
        let ids = ids(&[("/dev/hidraw17", Y, "99999999")], &[(YK0, Y, "11111111")]);
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        );
        assert_eq!(devs.len(), 2);
        let fido = devs.iter().find(|d| d.hid_path.is_some()).unwrap();
        assert_eq!(
            fido.serial, "99999999",
            "the node's own report, not the reader's serial"
        );
    }

    #[test]
    fn skip_vendor_fallback_disables_step_three_only() {
        // A lone topology-free Yubico node and a lone Yubico reader: the only
        // link between them is a guess (the reader-by-vendor bind, or the
        // single-reader CCID serial attribution that would let the serial
        // merge join the rows). With the fallback off, neither may happen.
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let probes = [probe(
            YK0,
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        let opts = MatchOptions {
            skip_vendor_fallback: true,
            ..MatchOptions::default()
        };
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &Identities::default(),
            &opts,
        );
        assert_eq!(devs.len(), 2, "no guess joins the two sides");
        assert!(devs
            .iter()
            .all(|d| !(d.hid_path.is_some() && d.reader.is_some())));
        let fido = devs.iter().find(|d| d.hid_path.is_some()).unwrap();
        assert!(
            fido.serial.is_empty(),
            "the reader's serial is not guessed onto the node"
        );
        // Identity still binds with the fallback off (step 2 is untouched).
        let ids = ids(&[("/dev/hidraw17", Y, "11111111")], &[(YK0, Y, "11111111")]);
        let devs = correlate_with(&hids, &probes, &Keyring::default(), &ids, &opts);
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].reader.as_deref(), Some(YK0));
    }

    #[test]
    fn identity_step_alone_reproduces_topology_rows() {
        // Spec F2 in miniature: topology rows == identity-only rows.
        let solo = "SoloKeys Solo 2 [CCID/ICCD Interface] 01 00";
        let probes = [
            probe(
                YK0,
                false,
                true,
                true,
                true,
                Some("11111111"),
                Some(9),
                Some(53),
            ),
            probe(solo, false, true, false, false, None, Some(9), Some(15)),
            probe(
                "TOKEN2 Molto2 00 00",
                true,
                false,
                false,
                false,
                None,
                None,
                None,
            ),
        ];
        let hids = [
            hid(0x1050, 0x0407, "/dev/hidraw16", None, Some(9), Some(53)),
            hid(
                0x1209,
                0xbeee,
                "/dev/hidraw14",
                Some("07A9568FBE31AD5DAD1F2298476CF0D4"),
                Some(9),
                Some(15),
            ),
        ];
        let topo = correlate(&hids, &probes, &Keyring::default());
        let ids = ids(
            &[
                ("/dev/hidraw16", Y, "11111111"),
                ("/dev/hidraw14", S, "07a9568fbe31ad5dad1f2298476cf0d4"),
            ],
            &[
                (YK0, Y, "11111111"),
                (solo, S, "07a9568fbe31ad5dad1f2298476cf0d4"),
            ],
        );
        let opts = MatchOptions {
            skip_topology: true,
            skip_vendor_fallback: true,
            trace: false,
        };
        let only_identity = correlate_with(&hids, &probes, &Keyring::default(), &ids, &opts);
        assert_eq!(rows(&topo), rows(&only_identity));
    }

    #[test]
    fn duplicate_card_serials_never_take_an_identity_serial_by_order() {
        // Two readers report one serial (KEY-015) and a topology-free node's
        // identity read returns that same serial. Step 2 sees two owners and
        // refuses; the serial-only merge must not pick one by enumeration order.
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let probes = [
            probe(YK0, false, true, false, false, Some("11111111"), None, None),
            probe(YK1, false, true, false, false, Some("11111111"), None, None),
        ];
        let ids = ids(
            &[("/dev/hidraw17", Y, "11111111")],
            &[(YK0, Y, "11111111"), (YK1, Y, "11111111")],
        );
        let devs = correlate_with(
            &hids,
            &probes,
            &Keyring::default(),
            &ids,
            &MatchOptions::default(),
        );
        assert_eq!(devs.len(), 3);
        assert!(devs
            .iter()
            .all(|d| !(d.hid_path.is_some() && d.reader.is_some())));
    }

    #[test]
    fn one_sided_identity_serial_never_merges_without_a_bound_reader() {
        // Only the HID side answered; its identity matches the card row's
        // serial, but with the vendor fallback off nothing bound a reader, so
        // the rows stay apart (the serial is still shown on the FIDO row).
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw17", None, None, None)];
        let probes = [probe(
            YK0,
            false,
            true,
            false,
            false,
            Some("11111111"),
            None,
            None,
        )];
        let ids = ids(&[("/dev/hidraw17", Y, "11111111")], &[]);
        let opts = MatchOptions {
            skip_vendor_fallback: true,
            ..MatchOptions::default()
        };
        let devs = correlate_with(&hids, &probes, &Keyring::default(), &ids, &opts);
        assert_eq!(devs.len(), 2);
        assert!(devs
            .iter()
            .all(|d| !(d.hid_path.is_some() && d.reader.is_some())));
        let fido = devs.iter().find(|d| d.hid_path.is_some()).unwrap();
        assert_eq!(fido.serial, "11111111");
    }

    #[cfg(not(feature = "match-test-switch"))]
    #[test]
    fn test_switch_is_compiled_out_of_default_builds() {
        let mut o = MatchOptions::default();
        apply_test_switch(&mut o);
        assert_eq!(o, MatchOptions::default());
    }

    // The only test that touches KEYROOST_MATCH_TEST, so setting it here
    // cannot race another test reading it.
    #[cfg(feature = "match-test-switch")]
    #[test]
    fn test_switch_disables_topology_and_vendor_steps_when_set() {
        std::env::remove_var("KEYROOST_MATCH_TEST");
        let mut o = MatchOptions::default();
        apply_test_switch(&mut o);
        assert_eq!(o, MatchOptions::default(), "unset: options unchanged");

        std::env::set_var("KEYROOST_MATCH_TEST", "identity-only");
        let mut o = MatchOptions {
            trace: true,
            ..MatchOptions::default()
        };
        apply_test_switch(&mut o);
        std::env::remove_var("KEYROOST_MATCH_TEST");
        assert_eq!(
            o,
            MatchOptions {
                skip_topology: true,
                skip_vendor_fallback: true,
                trace: true
            }
        );
    }

    // --- #51 on Windows: device-tree pairing (`UsbDeviceKey::WinNode`) ---
    //
    // Shaped on the v0.13.0 report: two different Token2 keys (PIDs 0014 and
    // 0024), each a FIDO HID node plus a CCID reader, with no bus/address on
    // either side and no identity answer from the HID side.

    const T2_A_NODE: &str = r"USB\VID_349E&PID_0014\6&11223344&0&2";
    const T2_B_NODE: &str = r"USB\VID_349E&PID_0024\6&11223344&0&3";
    const T2_A_HID: &str =
        r"\\?\HID#VID_349E&PID_0014&MI_00#8&1A2B3C4D&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
    const T2_B_HID: &str =
        r"\\?\HID#VID_349E&PID_0024&MI_00#8&5E6F7A8B&0&0000#{4d1e55b2-f16f-11cf-88cb-001111000030}";
    const T2_A_READER: &str = "TOKEN2 FIDO2 Security Key(0014) 0";
    const T2_B_READER: &str = "TOKEN2 FIDO2 Security Key(0024) 0";

    fn win(id: &str) -> Option<UsbDeviceKey> {
        Some(UsbDeviceKey::win_node(id))
    }

    fn win_hid(pid: u16, path: &str, node: Option<UsbDeviceKey>) -> HidDevice {
        let mut h = hid(keyroost_proto::USB_VID, pid, path, None, None, None);
        h.usb_device = node;
        h
    }

    fn win_reader(name: &str, node: Option<UsbDeviceKey>) -> ReaderProbe {
        let mut p = probe(name, false, true, false, false, None, None, None);
        p.usb_device = node;
        p
    }

    fn binds(hids: &[HidDevice], probes: &[ReaderProbe]) -> Vec<Option<(String, MatchStep)>> {
        let refs: Vec<&HidDevice> = hids.iter().collect();
        bind_readers(
            &refs,
            probes,
            &[],
            &Identities::default(),
            &MatchOptions::default(),
        )
    }

    fn bound(reader: &str, step: MatchStep) -> Option<(String, MatchStep)> {
        Some((reader.to_string(), step))
    }

    #[test]
    fn windows_two_token2_keys_without_devnodes_bind_nothing() {
        // Today's Windows behavior, kept as the baseline the devnode fixes:
        // two same-vendor readers, so the vendor guess is ambiguous and every
        // node stays unbound (two rows per key).
        let hids = [
            win_hid(0x0014, T2_A_HID, None),
            win_hid(0x0024, T2_B_HID, None),
        ];
        let probes = [win_reader(T2_A_READER, None), win_reader(T2_B_READER, None)];
        assert_eq!(binds(&hids, &probes), vec![None, None]);
    }

    #[test]
    fn windows_two_token2_keys_bind_by_devnode() {
        let hids = [
            win_hid(0x0014, T2_A_HID, win(T2_A_NODE)),
            win_hid(0x0024, T2_B_HID, win(T2_B_NODE)),
        ];
        // Reader order must not matter.
        for probes in [
            [
                win_reader(T2_A_READER, win(T2_A_NODE)),
                win_reader(T2_B_READER, win(T2_B_NODE)),
            ],
            [
                win_reader(T2_B_READER, win(T2_B_NODE)),
                win_reader(T2_A_READER, win(T2_A_NODE)),
            ],
        ] {
            assert_eq!(
                binds(&hids, &probes),
                vec![
                    bound(T2_A_READER, MatchStep::Topology),
                    bound(T2_B_READER, MatchStep::Topology),
                ]
            );
            let devs = correlate(&hids, &probes, &Keyring::default());
            assert_eq!(devs.len(), 2, "one row per physical key");
            for (path, reader) in [(T2_A_HID, T2_A_READER), (T2_B_HID, T2_B_READER)] {
                let d = devs
                    .iter()
                    .find(|d| d.reader.as_deref() == Some(reader))
                    .expect("reader row");
                assert_eq!(d.hid_path.as_deref(), Some(std::path::Path::new(path)));
            }
        }
    }

    #[test]
    fn windows_devnode_comparison_ignores_case() {
        let hids = [win_hid(
            0x0014,
            T2_A_HID,
            win(&T2_A_NODE.to_ascii_lowercase()),
        )];
        let probes = [win_reader(T2_A_READER, win(T2_A_NODE))];
        assert_eq!(
            binds(&hids, &probes),
            vec![bound(T2_A_READER, MatchStep::Topology)]
        );
    }

    #[test]
    fn windows_same_devnode_binds_by_topology_step() {
        let hids = [win_hid(0x0014, T2_A_HID, win(T2_A_NODE))];
        let probes = [win_reader(T2_A_READER, win(T2_A_NODE))];
        assert_eq!(
            binds(&hids, &probes),
            vec![bound(T2_A_READER, MatchStep::Topology)]
        );
        let refs: Vec<&HidDevice> = hids.iter().collect();
        assert_eq!(
            topology_bound(&refs, &probes),
            vec![Some(T2_A_READER.to_string())]
        );
    }

    #[test]
    fn windows_devnode_on_one_side_only_falls_through_to_todays_steps() {
        // HID side resolved, reader side did not (or the reverse): no topology
        // evidence either way, so the single-vendor guess still applies.
        let one_sided = [(win(T2_A_NODE), None), (None, win(T2_A_NODE)), (None, None)];
        for (hid_node, reader_node) in one_sided {
            let hids = [win_hid(0x0014, T2_A_HID, hid_node.clone())];
            let probes = [win_reader(T2_A_READER, reader_node.clone())];
            assert_eq!(
                binds(&hids, &probes),
                vec![bound(T2_A_READER, MatchStep::Vendor)],
                "hid {hid_node:?} / reader {reader_node:?}"
            );
        }
        // ...and the contention rule still holds: two one-sided nodes guessing
        // the same single reader bind neither.
        let hids = [
            win_hid(0x0014, T2_A_HID, win(T2_A_NODE)),
            win_hid(0x0024, T2_B_HID, win(T2_B_NODE)),
        ];
        let probes = [win_reader(T2_A_READER, None)];
        assert_eq!(binds(&hids, &probes), vec![None, None]);
    }

    #[test]
    fn windows_differing_devnodes_never_guess() {
        // Both sides resolved and they differ: positive evidence that this
        // reader belongs to another device, so no vendor guess either.
        let hids = [win_hid(0x0024, T2_B_HID, win(T2_B_NODE))];
        let probes = [win_reader(T2_A_READER, win(T2_A_NODE))];
        assert_eq!(binds(&hids, &probes), vec![None]);
    }

    #[test]
    fn windows_devnode_never_equals_bus_address() {
        let hids = [win_hid(0x0014, T2_A_HID, win(T2_A_NODE))];
        let probes = [win_reader(
            T2_A_READER,
            UsbDeviceKey::from_bus_addr(Some(9), Some(4)),
        )];
        let refs: Vec<&HidDevice> = hids.iter().collect();
        assert_eq!(topology_bound(&refs, &probes), vec![None]);
        assert!(!binds(&hids, &probes)
            .iter()
            .flatten()
            .any(|(_, step)| *step == MatchStep::Topology));
    }

    #[test]
    fn windows_molto2_sibling_guard_uses_devnodes() {
        let molto = |node: Option<UsbDeviceKey>| {
            let mut p = probe(
                "TOKEN2 Molto2 0",
                true,
                false,
                false,
                false,
                None,
                None,
                None,
            );
            p.usb_device = node;
            p
        };
        // A "Molto2"-named reader on the same devnode as a FIDO HID node is a
        // FIDO key's reader, never a Molto2 token.
        let hids = [win_hid(0x0014, T2_A_HID, win(T2_A_NODE))];
        let devs = correlate(&hids, &[molto(win(T2_A_NODE))], &Keyring::default());
        assert!(devs.iter().all(|d| d.kind != DeviceKind::Token));
        // A Molto2 on its own devnode, next to an unrelated FIDO key, stays a
        // token.
        let devs = correlate(
            &hids,
            &[molto(win(r"USB\VID_349E&PID_0300\5&3A4B5C6D&0&4"))],
            &Keyring::default(),
        );
        assert!(devs.iter().any(|d| d.kind == DeviceKind::Token));
    }

    /// Only FIDO interfaces are ever asked: the HID list on macOS and Windows
    /// holds every HID device (keyboards, mice), and an INIT must never be
    /// sent to those. An interface that answered is asked once per plug-in,
    /// and a scan that may not ask uses only earlier answers.
    #[test]
    fn u2f_check_asks_fido_interfaces_only_and_once() {
        let fido = hid(0x1050, 0x0116, "/dev/hidraw3", None, Some(1), Some(2));
        let mut keyboard = hid(0x05ac, 0x0250, "/dev/hidraw0", None, Some(1), Some(1));
        keyboard.usage_page = 0x0001;
        keyboard.usage = 0x0006;
        let hids = [keyboard, fido];
        let mut cache = FidoProtocolCache::new();
        let mut asked = Vec::new();
        let (found, unknown) = fido_protocols_from(&mut cache, &hids, true, |p| {
            asked.push(p.to_path_buf());
            InitAnswer::Cbor(false) // the INIT answer has no CBOR bit: U2F only
        });
        assert_eq!(asked, vec![PathBuf::from("/dev/hidraw3")]);
        assert!(found.contains(&PathBuf::from("/dev/hidraw3")));
        assert!(unknown.is_empty());
        // Known now: not asked again, and the answer still counts.
        let (found, unknown) =
            fido_protocols_from(&mut cache, &hids, true, |_| panic!("asked twice"));
        assert!(found.contains(&PathBuf::from("/dev/hidraw3")));
        assert!(unknown.is_empty());
        // A scan that may not ask never does, and a key never asked keeps
        // FIDO2: it is in neither set.
        let mut empty = FidoProtocolCache::new();
        let (found, unknown) = fido_protocols_from(&mut empty, &hids, false, |_| panic!("asked"));
        assert!(found.is_empty());
        assert!(unknown.is_empty());
    }

    /// A FIDO interface that speaks only U2F (its CTAPHID INIT answer has no
    /// CBOR bit, like a YubiKey NEO) badges "U2F", not "FIDO2", and has no
    /// FIDO2 reset step (U2F has no reset command). It still counts as a FIDO
    /// interface for pairing and selection.
    #[test]
    fn u2f_only_keys_badge_u2f() {
        let hids = [hid(0x1050, 0x0116, "/dev/hidraw3", None, Some(1), Some(2))];
        let mut devs = correlate(&hids, &[], &Keyring::default());
        let mut u2f = std::collections::HashSet::new();
        u2f.insert(PathBuf::from("/dev/hidraw3"));
        mark_fido_protocol(&mut devs, &u2f, &std::collections::HashSet::new());
        let key = &devs[0];
        assert!(key.caps.has(Caps::FIDO2), "still a FIDO interface");
        assert!(key.caps.has(Caps::U2F_ONLY));
        assert_eq!(key.cap_badges(), vec!["U2F"]);
        assert!(!factory_reset_plan(key.caps).contains(&ResetStep::Fido));

        // Any other FIDO key keeps its FIDO2 badge.
        let mut other = correlate(&hids, &[], &Keyring::default());
        mark_fido_protocol(
            &mut other,
            &std::collections::HashSet::new(),
            &std::collections::HashSet::new(),
        );
        assert_eq!(other[0].cap_badges(), vec!["FIDO2"]);
    }

    /// A reader SELECT of the FIDO applet answering `U2F_V2` doesn't tell a
    /// U2F-only card from one that also speaks CTAP2, so a reader-only row
    /// shows FIDO2 unverified but keeps its FIDO2 reset step (only a HID
    /// interface that gave no proper INIT answer loses it); the HID node's
    /// own INIT answer decides a merged row.
    #[test]
    fn reader_select_does_not_prove_u2f_exclusivity() {
        let mut card = probe(
            "Test reader",
            false,
            true,
            true,
            true,
            None,
            Some(1),
            Some(2),
        );
        card.has_fido = true;
        // U2F_V2 is returned by both U2F-only and dual-protocol cards.
        card.fido_ctap2_confirmed = false;
        let reader_only = correlate(&[], &[card.clone()], &Keyring::default());
        assert!(!reader_only[0].caps.has(Caps::U2F_ONLY));
        assert_eq!(reader_only[0].cap_state(Caps::FIDO2), CapState::Unverified);
        assert_eq!(
            reader_only[0].cap_badge_states().first(),
            Some(&("FIDO2", CapState::Unverified))
        );
        assert!(factory_reset_plan(reader_only[0].caps).contains(&ResetStep::Fido));
        // A FIDO-only card in a reader is still a factory-reset target.
        let mut fido_only = card.clone();
        (fido_only.has_oath, fido_only.has_openpgp, fido_only.has_piv) = (false, false, false);
        let fido_only = correlate(&[], &[fido_only], &Keyring::default());
        assert_eq!(fido_only[0].cap_state(Caps::FIDO2), CapState::Unverified);
        assert_eq!(factory_reset_plan(fido_only[0].caps), vec![ResetStep::Fido]);
        let picked = crate::select::resolve_target(
            &fido_only,
            &crate::select::Selector::default(),
            crate::select::Need::FactoryReset,
            &mut crate::select::NoPicker,
        )
        .expect("a FIDO-only reader card can be factory-reset");
        assert_eq!(picked.device.id, fido_only[0].id);

        // A SELECT that answered FIDO_2_0 proves CTAP2.
        let mut ctap2 = card.clone();
        ctap2.fido_ctap2_confirmed = true;
        let confirmed = correlate(&[], &[ctap2], &Keyring::default());
        assert_eq!(confirmed[0].cap_state(Caps::FIDO2), CapState::Present);
        assert!(factory_reset_plan(confirmed[0].caps).contains(&ResetStep::Fido));

        let hids = [hid(0x1050, 0x0116, "/dev/neo", None, Some(1), Some(2))];
        let mut devs = correlate(&hids, &[card], &Keyring::default());
        let paths = [PathBuf::from("/dev/neo")].into();
        let empty = std::collections::HashSet::new();
        mark_fido_protocol(&mut devs, &empty, &paths);
        assert_eq!(devs[0].cap_state(Caps::FIDO2), CapState::Unverified);
        assert!(!devs[0].caps.has(Caps::U2F_ONLY));
        // The HID interface gave no proper answer: no FIDO2 reset step.
        assert!(!factory_reset_plan(devs[0].caps).contains(&ResetStep::Fido));

        // A later successful CTAP2 INIT clears *both* unknown markers.
        mark_fido_protocol(&mut devs, &empty, &empty);
        assert_eq!(devs[0].cap_state(Caps::FIDO2), CapState::Present);
        assert!(!devs[0].caps.has(Caps::FIDO_PROTOCOL_UNKNOWN));
        assert_eq!(devs[0].cap_badges().first(), Some(&"FIDO2"));
        assert!(factory_reset_plan(devs[0].caps).contains(&ResetStep::Fido));

        mark_fido_protocol(&mut devs, &paths, &empty);
        assert!(devs[0].caps.has(Caps::U2F_ONLY));
        assert!(!factory_reset_plan(devs[0].caps).contains(&ResetStep::Fido));
    }

    #[test]
    fn u2f_only_scan_does_not_try_to_read_a_ctap2_name() {
        let hids = [hid(
            0x1050,
            0x0116,
            "/nonexistent/keyroost-test/neo-no-ctap2",
            None,
            Some(1),
            Some(2),
        )];
        let mut devices = correlate(&hids, &[], &Keyring::default());
        let mut u2f = std::collections::HashSet::new();
        u2f.insert(PathBuf::from("/nonexistent/keyroost-test/neo-no-ctap2"));
        mark_fido_protocol(&mut devices, &u2f, &std::collections::HashSet::new());

        assert!(read_key_labels(&devices, false).is_empty());
    }

    /// A key that opened but gave no proper INIT answer: FIDO2?, no name
    /// read, no FIDO2 reset step.
    #[test]
    fn unanswered_fido_probe_does_not_claim_ctap2_or_read_a_name() {
        let hids = [hid(
            0x1050,
            0x0116,
            "/nonexistent/keyroost-test/neo-unanswered",
            None,
            Some(1),
            Some(2),
        )];
        let mut cache = FidoProtocolCache::new();
        let (u2f, unknown) =
            fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NoProperAnswer);
        let mut devices = correlate(&hids, &[], &Keyring::default());
        mark_fido_protocol(&mut devices, &u2f, &unknown);

        assert_eq!(
            devices[0].cap_badge_states(),
            vec![("FIDO2", CapState::Unverified)]
        );
        assert!(!factory_reset_plan(devices[0].caps).contains(&ResetStep::Fido));
        assert!(read_key_labels(&devices, false).is_empty());
    }

    /// A key keyroost couldn't open at all (no admin rights, no udev rule,
    /// busy in a browser) keeps FIDO2 as before: the badge, the name read
    /// and the FIDO2 reset step.
    #[test]
    fn not_opened_keeps_fido2_and_reset() {
        let path = "/nonexistent/keyroost-test/not-opened";
        let hids = [hid(0x1050, 0x0407, path, None, Some(1), Some(2))];
        let mut cache = FidoProtocolCache::new();
        let (u2f, unknown) =
            fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NotOpened);
        assert!(u2f.is_empty());
        assert!(unknown.is_empty());
        let mut devices = correlate(&hids, &[], &Keyring::default());
        mark_fido_protocol(&mut devices, &u2f, &unknown);

        assert_eq!(
            devices[0].cap_badge_states(),
            vec![("FIDO2", CapState::Present)]
        );
        assert!(factory_reset_plan(devices[0].caps).contains(&ResetStep::Fido));
        // The name read is still tried (this path doesn't exist, so it fails).
        assert_eq!(
            read_key_labels(&devices, false).get(&devices[0].id),
            Some(&KeyLabel::ReadFailed)
        );
    }

    /// A key settled with no model (its read failed or its AAGUID names
    /// none) isn't asked again in the same pass and keeps its USB name. No
    /// HID path is opened: the path doesn't exist, and a settled key never
    /// reaches the open.
    #[test]
    fn a_settled_key_is_not_asked_again() {
        let path = "/nonexistent/keyroost-test/model-settled";
        let hids = [hid(0x1050, 0x0407, path, None, Some(1), Some(2))];
        let mut devices = correlate(&hids, &[], &Keyring::default());
        let before = devices[0].model.clone();
        let key = (PathBuf::from(path), devices[0].serial.clone());
        remember_model(key, std::time::Instant::now(), None);
        add_fido_models(&mut devices, false);
        assert_eq!(devices[0].model, before);
    }

    /// The name read's failed open settles the model step too, so the key
    /// isn't opened twice in one pass.
    #[test]
    fn a_failed_info_read_settles_the_model() {
        let path = "/nonexistent/keyroost-test/model-not-read";
        let hids = [hid(0x1050, 0x0407, path, None, Some(1), Some(2))];
        let devices = correlate(&hids, &[], &Keyring::default());
        assert_eq!(
            read_key_labels(&devices, false).get(&devices[0].id),
            Some(&KeyLabel::ReadFailed)
        );
        let key = (PathBuf::from(path), devices[0].serial.clone());
        let settled = MODEL_CACHE
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _, m)| *k == key && m.is_none());
        assert!(settled, "the failed read is remembered");
    }

    /// Unplugging forgets an interface's answer, and the same path at a new
    /// USB position (a replug) is asked again.
    #[test]
    fn unplug_or_replug_forgets_the_answer() {
        let at = |addr| {
            [hid(
                0x1050,
                0x0407,
                "/dev/hidraw7",
                None,
                Some(1),
                Some(addr),
            )]
        };
        let mut cache = FidoProtocolCache::new();
        fido_protocols_from(&mut cache, &at(2), true, |_| InitAnswer::Cbor(false));
        assert_eq!(cache.len(), 1);

        // Unplugged: the scan sees no interface, and the answer is gone.
        fido_protocols_from(&mut cache, &[], true, |_| panic!("nothing to ask"));
        assert!(cache.is_empty());

        // Back at a new position after an answer: asked again.
        fido_protocols_from(&mut cache, &at(2), true, |_| InitAnswer::Cbor(false));
        let mut asked = 0;
        let (u2f, unknown) = fido_protocols_from(&mut cache, &at(3), true, |_| {
            asked += 1;
            InitAnswer::Cbor(true)
        });
        assert_eq!(asked, 1);
        assert!(u2f.is_empty() && unknown.is_empty());
    }

    /// A key that couldn't be opened last time keeps FIDO2 on a scan that may
    /// not ask: its cached answer is in neither set.
    #[test]
    fn cached_not_opened_is_in_neither_set_when_not_asking() {
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw7", None, Some(1), Some(2))];
        let mut cache = FidoProtocolCache::new();
        fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NotOpened);
        let (u2f, unknown) = fido_protocols_from(&mut cache, &hids, false, |_| panic!("asked"));
        assert!(u2f.is_empty() && unknown.is_empty());
    }

    /// A scan with `skip_protocol_asks` (the app's reset-arm poll) or
    /// `skip_identity_reads` never asks, even an interface whose last
    /// answer was no proper answer; a default scan does ask.
    #[test]
    fn a_may_not_ask_scan_never_asks() {
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw7", None, Some(1), Some(2))];
        let mut cache = FidoProtocolCache::new();
        fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NoProperAnswer);
        for opts in [
            EnumerateOptions {
                skip_protocol_asks: true,
                skip_key_names: true,
                ..Default::default()
            },
            EnumerateOptions {
                skip_identity_reads: true,
                ..Default::default()
            },
        ] {
            assert!(!opts.may_ask_protocol());
            let (_, unknown) =
                fido_protocols_from(&mut cache, &hids, opts.may_ask_protocol(), |_| {
                    panic!("asked on a may-not-ask scan")
                });
            assert!(unknown.contains(&PathBuf::from("/dev/hidraw7")));
        }
        assert!(EnumerateOptions::default().may_ask_protocol());
    }

    /// A failed ask isn't kept until unplug: the next scan that may ask asks
    /// again, and a scan that may not ask uses the last answer.
    #[test]
    fn failed_ask_is_retried_next_scan() {
        let hids = [hid(0x1050, 0x0407, "/dev/hidraw7", None, Some(1), Some(2))];
        let path = PathBuf::from("/dev/hidraw7");
        let mut cache = FidoProtocolCache::new();
        let badge = |u2f: &std::collections::HashSet<PathBuf>,
                     unknown: &std::collections::HashSet<PathBuf>| {
            let mut devices = correlate(&hids, &[], &Keyring::default());
            mark_fido_protocol(&mut devices, u2f, unknown);
            devices[0].cap_badge_states()
        };

        let (u2f, unknown) =
            fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NoProperAnswer);
        assert!(unknown.contains(&path));
        assert_eq!(badge(&u2f, &unknown), vec![("FIDO2", CapState::Unverified)]);

        // A scan that may not ask keeps the cached unknown.
        let (u2f, unknown) = fido_protocols_from(&mut cache, &hids, false, |_| panic!("asked"));
        assert!(unknown.contains(&path));
        assert_eq!(badge(&u2f, &unknown), vec![("FIDO2", CapState::Unverified)]);

        // The next scan that may ask asks again, and the answer counts.
        let mut asked = 0;
        let (u2f, unknown) = fido_protocols_from(&mut cache, &hids, true, |_| {
            asked += 1;
            InitAnswer::Cbor(true)
        });
        assert_eq!(asked, 1);
        assert!(u2f.is_empty() && unknown.is_empty());
        assert_eq!(badge(&u2f, &unknown), vec![("FIDO2", CapState::Present)]);

        // An answer is kept until unplug.
        let (u2f, unknown) =
            fido_protocols_from(&mut cache, &hids, true, |_| panic!("asked twice"));
        assert!(u2f.is_empty() && unknown.is_empty());

        // Couldn't open: asked again next time too.
        let mut cache = FidoProtocolCache::new();
        fido_protocols_from(&mut cache, &hids, true, |_| InitAnswer::NotOpened);
        let mut asked = 0;
        fido_protocols_from(&mut cache, &hids, true, |_| {
            asked += 1;
            InitAnswer::NotOpened
        });
        assert_eq!(asked, 1);
    }

    fn ids_of(devs: &[Device]) -> Vec<&str> {
        devs.iter().map(|d| d.id.as_str()).collect()
    }

    #[test]
    fn a_canokey_on_its_own_reader_takes_the_device_reset_alone() {
        let hids = [canokey_hid(
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        )];
        let probes = [canokey_reader(Some("1a2b3c4d"), Some(1), Some(9))];
        let usb = &correlate(&hids, &probes, &Keyring::default())[0];
        assert!(crate::canokey::takes_device_reset(usb));
        assert_eq!(factory_reset_plan_for(usb), vec![ResetStep::CanoKey]);
        // Its FIDO node alone (no reader to reach the Admin applet): the
        // ordinary plan.
        let fido_only = &correlate(&hids, &[], &Keyring::default())[0];
        assert_eq!(factory_reset_plan_for(fido_only), vec![ResetStep::Fido]);
        // Another key: the ordinary plan.
        let yk = probe(
            "Yubico YubiKey OTP+FIDO+CCID 0",
            false,
            true,
            true,
            true,
            None,
            None,
            None,
        );
        let yk = &correlate(&[], &[yk], &Keyring::default())[0];
        assert_eq!(
            factory_reset_plan_for(yk),
            vec![ResetStep::Oath, ResetStep::OpenPgp, ResetStep::Piv]
        );
    }

    /// A CanoKey's FIDO HID node, as its USB descriptor names it.
    fn canokey_hid(
        path: &str,
        serial: Option<&str>,
        bus: Option<u8>,
        addr: Option<u8>,
    ) -> HidDevice {
        let mut h = hid(0x20a0, 0x42d4, path, serial, bus, addr);
        h.product_name = "CanoKey Canary".into();
        h
    }

    /// A CanoKey's own reader as Windows names it, with its OpenPGP AID
    /// serial in the lower-case hex the probe builds.
    fn canokey_reader(serial: Option<&str>, bus: Option<u8>, addr: Option<u8>) -> ReaderProbe {
        let mut p = probe(
            "canokeys.org OpenPGP PIV OATH 0",
            false,
            true,
            true,
            true,
            None,
            bus,
            addr,
        );
        p.openpgp_manufacturer = Some(0xF1D0);
        p.serial = serial.map(str::to_owned);
        p
    }

    #[test]
    fn a_canokey_in_another_reader_takes_no_model_from_that_readers_name() {
        let mut p = probe(
            "ACS ACR1252 1S CL Reader PICC 0",
            false,
            true,
            true,
            true,
            None,
            None,
            None,
        );
        p.openpgp_manufacturer = Some(0xF1D0);
        p.serial = Some("1a2b3c4d".into());
        let devs = correlate(&[], &[p], &Keyring::default());
        assert_eq!(devs.len(), 1);
        assert_eq!(devs[0].vendor, "CanoKey");
        assert_eq!(devs[0].model, "CanoKey");
        assert_eq!(devs[0].serial, "439041101");
    }

    #[test]
    fn a_canokey_fido_node_is_named_canokey_with_its_decimal_serial() {
        let hids = [canokey_hid(
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        )];
        let devs = correlate(&hids, &[], &Keyring::default());
        assert_eq!(devs.len(), 1);
        let d = &devs[0];
        assert_eq!(d.vendor, "CanoKey");
        assert_eq!(d.model, "Canary");
        assert_eq!(d.serial, "439041101");
        assert_eq!(d.id, "serial:439041101");
        assert_eq!(d.former_serial.as_deref(), Some("1A2B3C4D"));
        assert_eq!(d.hid_serial, None);
    }

    #[test]
    fn a_nitrokey_under_the_same_vendor_id_keeps_its_name_and_serial() {
        let mut h = hid(
            0x20a0,
            0x42b2,
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        );
        h.product_name = "Nitrokey 3".into();
        let d = &correlate(&[h], &[], &Keyring::default())[0];
        assert_eq!(d.vendor, "Nitrokey");
        assert_eq!(d.serial, "1A2B3C4D");
        assert_eq!(d.former_serial, None);
    }

    #[test]
    fn a_canokey_reader_and_fido_node_join_as_one_canokey() {
        let hids = [canokey_hid(
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        )];
        let probes = [canokey_reader(Some("1a2b3c4d"), Some(1), Some(9))];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1, "{:?}", ids_of(&devs));
        let d = &devs[0];
        assert_eq!(d.vendor, "CanoKey");
        // The Windows reader name carries no model; the HID product does.
        assert_eq!(d.model, "Canary");
        assert_eq!(d.serial, "439041101");
        assert_eq!(d.former_serial.as_deref(), Some("1A2B3C4D"));
        // Both sides name the same serial, so none is kept apart.
        assert_eq!(d.hid_serial, None);
        assert!(d.caps.has(Caps::FIDO2) && d.caps.has(Caps::PIV));
    }

    #[test]
    fn a_canokey_with_no_usb_topology_joins_by_its_serial() {
        // macOS reports no USB position: the reader and the FIDO node meet
        // only through the serial, which both sides now give in decimal
        // (before, one gave upper-case and the other lower-case hex).
        let hids = [canokey_hid(
            "DevSrvsID:4294970000",
            Some("1A2B3C4D"),
            None,
            None,
        )];
        let probes = [canokey_reader(Some("1a2b3c4d"), None, None)];
        let devs = correlate(&hids, &probes, &Keyring::default());
        assert_eq!(devs.len(), 1, "{:?}", ids_of(&devs));
        assert_eq!(devs[0].serial, "439041101");
        assert!(devs[0].hid_path.is_some() && devs[0].reader.is_some());
    }

    #[test]
    fn a_canokey_reader_names_its_model_from_a_pcsc_lite_reader_name() {
        let mut p = canokey_reader(Some("1a2b3c4d"), Some(1), Some(9));
        p.reader_name = "canokeys.org CanoKey Canary [OpenPGP PIV OATH] (1A2B3C4D) 00 00".into();
        let d = &correlate(&[], &[p], &Keyring::default())[0];
        assert_eq!((d.vendor.as_str(), d.model.as_str()), ("CanoKey", "Canary"));
    }

    #[test]
    fn a_canokey_with_its_openpgp_applet_off_is_still_named_by_its_reader() {
        let mut p = canokey_reader(None, Some(1), Some(9));
        p.has_openpgp = false;
        p.openpgp_manufacturer = None;
        let hids = [canokey_hid(
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        )];
        let d = &correlate(&hids, &[p], &Keyring::default())[0];
        assert_eq!(d.vendor, "CanoKey");
        // The reader gave no serial; the FIDO node's fills it, in decimal.
        assert_eq!(d.serial, "439041101");
        assert_eq!(d.former_serial.as_deref(), Some("1A2B3C4D"));
    }

    #[test]
    fn a_canokey_with_no_serial_written_has_none() {
        for unset in ["00000000", "FFFFFFFF"] {
            let hids = [canokey_hid("/dev/hidraw3", Some(unset), Some(1), Some(9))];
            let probes = [canokey_reader(
                Some(&unset.to_ascii_lowercase()),
                Some(1),
                Some(9),
            )];
            let devs = correlate(&hids, &probes, &Keyring::default());
            assert_eq!(devs.len(), 1, "{unset}: {:?}", ids_of(&devs));
            assert_eq!(devs[0].serial, "", "{unset}");
            assert_eq!(devs[0].former_serial, None, "{unset}");
        }
    }

    #[test]
    fn a_canokey_name_saved_under_its_hex_serial_still_applies() {
        // keyroost showed a CanoKey's serial in hex before; a name saved
        // then is found through the former serial.
        let mut ring = Keyring::default();
        ring.set_name(
            "1a2b3c4d",
            "Work",
            keyroost_keyring::NameStore::Computer,
            keyroost_keyring::RecordMeta::default(),
        )
        .unwrap();
        let hids = [canokey_hid(
            "/dev/hidraw3",
            Some("1A2B3C4D"),
            Some(1),
            Some(9),
        )];
        let probes = [canokey_reader(Some("1a2b3c4d"), Some(1), Some(9))];
        let devs = correlate(&hids, &probes, &ring);
        assert_eq!(devs[0].name.as_deref(), Some("Work"));
    }
}

#[cfg(test)]
mod plan_tests {
    use super::*;

    fn caps(bits: &[Caps]) -> Caps {
        let mut c = Caps::default();
        for b in bits {
            c.insert(*b);
        }
        c
    }

    #[test]
    fn plan_is_ordered_and_only_present_applets() {
        let full = caps(&[Caps::OATH, Caps::PGP, Caps::PIV, Caps::OTP, Caps::FIDO2]);
        assert_eq!(
            factory_reset_plan(full),
            vec![
                ResetStep::Oath,
                ResetStep::OpenPgp,
                ResetStep::Token2Otp,
                ResetStep::Piv,
                ResetStep::Fido,
            ]
        );
    }

    #[test]
    fn fido_is_always_last_when_present() {
        let c = caps(&[Caps::FIDO2, Caps::OATH]);
        let plan = factory_reset_plan(c);
        assert_eq!(plan.last(), Some(&ResetStep::Fido));
        assert_eq!(plan, vec![ResetStep::Oath, ResetStep::Fido]);
    }

    #[test]
    fn absent_applets_are_omitted() {
        let c = caps(&[Caps::PIV]);
        assert_eq!(factory_reset_plan(c), vec![ResetStep::Piv]);
        // TOTP (Molto2) and PROG are not applet-reset steps here.
        assert_eq!(
            factory_reset_plan(caps(&[Caps::TOTP])),
            Vec::<ResetStep>::new()
        );
        assert_eq!(factory_reset_plan(Caps::default()), Vec::<ResetStep>::new());
    }

    #[test]
    fn piv_sits_immediately_before_fido_not_with_the_other_card_applets() {
        let plan = factory_reset_plan(caps(&[
            Caps::OATH,
            Caps::PGP,
            Caps::PIV,
            Caps::OTP,
            Caps::FIDO2,
        ]));
        let piv_idx = plan.iter().position(|s| *s == ResetStep::Piv).unwrap();
        assert_eq!(plan[piv_idx + 1], ResetStep::Fido);
    }

    #[test]
    fn exclude_unresettable_piv_removes_just_the_piv_step() {
        let mut plan = factory_reset_plan(caps(&[Caps::OATH, Caps::PIV, Caps::FIDO2]));
        exclude_unresettable_piv(&mut plan);
        assert_eq!(plan, vec![ResetStep::Oath, ResetStep::Fido]);
    }

    #[test]
    fn exclude_unresettable_piv_is_a_no_op_without_a_piv_step() {
        let mut plan = factory_reset_plan(caps(&[Caps::OATH, Caps::FIDO2]));
        let before = plan.clone();
        exclude_unresettable_piv(&mut plan);
        assert_eq!(plan, before);
    }

    #[test]
    fn labels_are_stable() {
        assert_eq!(ResetStep::Oath.label(), "OATH");
        assert_eq!(ResetStep::OpenPgp.label(), "OpenPGP");
        assert_eq!(ResetStep::Piv.label(), "PIV");
        assert_eq!(ResetStep::Token2Otp.label(), "OTP");
        assert_eq!(ResetStep::Fido.label(), "FIDO2");
    }

    #[test]
    fn enumerate_options_skip_flags_default_off() {
        let o = EnumerateOptions::default();
        assert!(!o.debug);
        assert!(!o.skip_identity_reads);
        assert!(!o.skip_key_names);
    }

    fn named_scan() -> Vec<Device> {
        let key = |path: &str, serial: &str| HidDevice {
            path: path.into(),
            vendor_id: 0x1209,
            product_id: 0xbeee,
            product_name: "Security Key".into(),
            usage_page: keyroost_hid::HID_USAGE_PAGE_FIDO,
            usage: keyroost_hid::HID_USAGE_FIDO_AUTHENTICATOR,
            serial_number: Some(serial.into()),
            usb_device: None,
        };
        let hids = [
            key("/dev/hidraw1", "12345678"),
            key("/dev/hidraw2", "ABCDEF01"),
        ];
        correlate(&hids, &[], &Keyring::default())
    }

    /// A fresh temp dir for a test's keys.json; removed by the caller.
    fn temp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "keyroost-resolve-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|t| t.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn work_labels(devs: &[Device]) -> HashMap<DeviceId, KeyLabel> {
        [
            (devs[0].id.clone(), KeyLabel::Present("Work".into())),
            (devs[1].id.clone(), KeyLabel::Absent),
        ]
        .into_iter()
        .collect()
    }

    #[test]
    fn learn_names_records_first_seen_and_counts() {
        let dir = temp_dir("learn");
        let path = dir.join("keys.json");
        let mut devs = named_scan();
        let labels = work_labels(&devs);
        let got = learn_names(&mut devs, &Keyring::default(), &labels, Some(&path));
        assert_eq!(
            got,
            Learned {
                read: 2,
                with_name: 1,
                recorded: 1,
                dropped: 0,
                save_error: None,
                unsaved: 0,
                unrecordable: 0,
            }
        );
        assert!(Keyring::load_from(&path).unwrap().holder("Work").is_some());
        // Recorded, and selectable.
        let work = devs.iter().find(|d| d.name.as_deref() == Some("Work"));
        assert!(work.is_some_and(|d| d.naming.selectable));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn learn_names_never_saves_without_a_savable_keyring() {
        // A keys.json that failed to load: rows are still named from the
        // keys and work for this session, and nothing is saved.
        let mut devs = named_scan();
        let labels = work_labels(&devs);
        let got = learn_names(&mut devs, &Keyring::default(), &labels, None);
        assert_eq!((got.recorded, got.dropped), (0, 0));
        assert_eq!(got.unsaved, 1);
        let work = devs.iter().find(|d| d.name.as_deref() == Some("Work"));
        assert!(work.is_some_and(|d| d.naming.selectable));
    }

    #[test]
    fn a_name_that_cant_be_recorded_gets_one_warning_with_the_reason() {
        let w = |l: Learned, dir: bool| unrecorded_names_warning(&l, dir);
        let failed = Learned {
            save_error: Some("disk full".into()),
            ..Learned::default()
        };
        assert_eq!(
            w(failed, true).as_deref(),
            Some(
                "this computer couldn't record names read from keys (disk full); \
                 they work for this session only"
            )
        );
        let no_dir = Learned {
            unsaved: 1,
            ..Learned::default()
        };
        assert!(w(no_dir.clone(), false)
            .unwrap()
            .contains("could not determine config dir"));
        // With a config dir, nothing was saved because keys.json couldn't be
        // loaded, which was already reported on its own.
        assert_eq!(w(no_dir, true), None);
        let serial_less = Learned {
            unrecordable: 1,
            ..Learned::default()
        };
        assert!(w(serial_less, true)
            .unwrap()
            .contains("a key reports no usable serial"));
        assert_eq!(w(Learned::default(), false), None);
    }

    #[test]
    fn a_name_read_before_a_forget_is_never_cached() {
        let mut cache = LabelCache::new();
        let key = (PathBuf::from("/dev/hidraw-t"), "12345678".to_string());
        let now = std::time::Instant::now();
        let before = label_generation();
        forget_key_names();
        assert_ne!(label_generation(), before);
        // A read that started before the forget lands after it: dropped.
        assert!(!cache_label(
            &mut cache,
            before,
            before + 1,
            key.clone(),
            now,
            KeyLabel::Absent
        ));
        assert!(cache.is_empty());
        // A read with no forget in between is kept, replacing older ones.
        assert!(cache_label(
            &mut cache,
            7,
            7,
            key.clone(),
            now,
            KeyLabel::Absent
        ));
        assert!(cache_label(
            &mut cache,
            7,
            7,
            key,
            now,
            KeyLabel::Present("Work".into())
        ));
        assert_eq!(cache.len(), 1);
        assert_eq!(cache[0].2, KeyLabel::Present("Work".into()));
    }

    #[test]
    fn learn_names_reports_a_failed_save_and_never_overwrites_a_damaged_file() {
        let dir = temp_dir("damaged");
        let path = dir.join("keys.json");
        std::fs::write(&path, "{ not json").unwrap();
        let mut devs = named_scan();
        let labels = work_labels(&devs);
        let got = learn_names(&mut devs, &Keyring::default(), &labels, Some(&path));
        assert!(got.save_error.is_some());
        assert_eq!(got.recorded, 0);
        // The sighting still works for this session.
        let work = devs.iter().find(|d| d.name.as_deref() == Some("Work"));
        assert!(work.is_some_and(|d| d.naming.selectable));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ not json");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn concurrent_first_seen_saves_keep_both_records() {
        // Two processes load keys.json, each sees a different key's name,
        // and they save one after the other: neither record is lost.
        let dir = temp_dir("concurrent");
        let path = dir.join("keys.json");
        let mut seed = Keyring::default();
        seed.set_name(
            "00000000",
            "Other",
            keyroost_keyring::NameStore::Computer,
            keyroost_keyring::RecordMeta::default(),
        )
        .unwrap();
        seed.save_to(&path).unwrap();
        let stale_one = Keyring::load_from(&path).unwrap();
        let stale_two = Keyring::load_from(&path).unwrap();

        let mut one = named_scan();
        let l1: HashMap<DeviceId, KeyLabel> =
            [(one[0].id.clone(), KeyLabel::Present("Work".into()))]
                .into_iter()
                .collect();
        assert_eq!(
            learn_names(&mut one, &stale_one, &l1, Some(&path)).recorded,
            1
        );

        let mut two = named_scan();
        let l2: HashMap<DeviceId, KeyLabel> =
            [(two[1].id.clone(), KeyLabel::Present("Home".into()))]
                .into_iter()
                .collect();
        assert_eq!(
            learn_names(&mut two, &stale_two, &l2, Some(&path)).recorded,
            1
        );

        let ring = Keyring::load_from(&path).unwrap();
        for n in ["Other", "Work", "Home"] {
            assert!(ring.holder(n).is_some(), "{n} lost");
        }
        // A second process seeing the same name on another key after the
        // first recorded it: never recorded, shown with the tail.
        let mut three = named_scan();
        let l3: HashMap<DeviceId, KeyLabel> =
            [(three[1].id.clone(), KeyLabel::Present("Work".into()))]
                .into_iter()
                .collect();
        let got = learn_names(&mut three, &stale_one, &l3, Some(&path));
        assert_eq!(got.recorded, 0);
        let b = three.iter().find(|d| d.serial == "ABCDEF01").unwrap();
        assert_eq!(b.name.as_deref(), Some("Work (EF01)"));
        assert!(!b.naming.selectable);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
