//! TrustKey B210H on-key OTP: the `0xBE` info and `0xBF` OTP vendor commands.
//!
//! Pure byte layer, no I/O: request builders and response parsers for the
//! two CTAP2 vendor commands TrustKey Manager sends to a B210H inside
//! `CTAPHID_CBOR` messages, as seen in the issue #314 captures.
//!
//! - `0xBE {1: n}` reads device info without a PIN: `n = 1` the firmware
//!   version (text), `n = 2` the serial (a byte string).
//! - `0xBF` manages the on-key TOTP/HOTP accounts. It is shaped like CTAP 2.1
//!   authenticatorCredentialManagement: `{3: pinUvAuthProtocol, 1:
//!   subCommand, 2: subCommandParams, 4: pinUvAuthParam}`, encoded in that
//!   key order (as captured; not canonical CBOR). PIN protocol 1 only.
//!
//! Only what the captures show is built here: subcommands 1, 2, 3, 4, 6, 7
//! and 8; SHA-1, 6 to 8 digits and a 30-second period on add; Configure
//! Touch's key 12 always -1. The input to the pinUvAuthParam is not
//! confirmed yet and lives only in [`auth_message`]; the hidden probe's
//! other candidates are [`AuthMessageForm`].
//!
//! Every `parse_*` takes the raw response (status byte, then the CBOR body).
//! A non-zero status is [`CtapError::StatusCode`].

use std::ops::RangeInclusive;

use crate::cbor::{self, Value};
use crate::cmd::{split_status, CtapError};
use zeroize::Zeroizing;

/// TrustKey's USB vendor ID. Shared by every TrustKey product, so it alone
/// does not identify a B210H.
pub const USB_VID: u16 = 0x311F;
/// The B210H's USB product ID.
pub const USB_PID_B210H: u16 = 0x4A2A;
/// The AAGUID a B210H reports in getInfo (`361a3082-0278-4583-a16f-
/// 72a527f973e4`). The bundled FIDO metadata lists it as "eWBM eFA500", so
/// other eWBM/TrustKey models may report it too: check the USB IDs as well.
pub const AAGUID_B210H: [u8; 16] = [
    0x36, 0x1a, 0x30, 0x82, 0x02, 0x78, 0x45, 0x83, 0xa1, 0x6f, 0x72, 0xa5, 0x27, 0xf9, 0x73, 0xe4,
];

/// CTAP2 vendor command: device info (no PIN).
pub const CMD_INFO: u8 = 0xBE;
/// CTAP2 vendor command: OTP account management (PIN token required).
pub const CMD_OTP: u8 = 0xBF;

/// Algorithm number for HMAC-SHA-1, the only one seen (account key 4).
pub const ALG_SHA1: u64 = 1;
/// The only period seen (account key 5), sent for HOTP accounts too.
pub const CONFIRMED_PERIOD: u32 = 30;
/// The digit counts seen and offered by TrustKey Manager (account key 6).
pub const DIGITS_SEEN: RangeInclusive<u8> = 6..=8;
/// Calculate's key 9, sent as 10 for every account in both captures. Its
/// meaning is not known (it is neither the period nor the digit count).
pub const CALC_PARAM_9_AS_CAPTURED: u64 = 10;
/// The capacity a B210H reported in list-begin's key 3 in both captures.
pub const SLOTS_SEEN: u64 = 50;
/// The most accounts a list-begin answer may claim: slot indexes are one
/// byte. A larger count is refused rather than walked.
pub const MAX_ACCOUNTS: u64 = 256;

/// The pinUvAuthParam input [`auth_message`] builds, for trace lines.
pub const AUTH_MESSAGE_FORM: &str = "sub||cbor(params)";

// 0xBF outer map keys.
const KEY_SUB_COMMAND: u64 = 1;
const KEY_PARAMS: u64 = 2;
const KEY_PROTOCOL: u64 = 3;
const KEY_AUTH_PARAM: u64 = 4;
/// PIN/UV auth protocol 1, the only one a B210H offers.
const PIN_PROTOCOL_1: u64 = 1;

// Account map keys (add params and list answers).
const ACC_SLOT: u64 = 1;
const ACC_NAME: u64 = 2;
const ACC_TYPE: u64 = 3;
const ACC_ALG: u64 = 4;
const ACC_PERIOD: u64 = 5;
const ACC_DIGITS: u64 = 6;
const ACC_SECRET: u64 = 7;

// Calculate params beyond the slot.
const CALC_TIME: u64 = 8;
const CALC_PARAM_9: u64 = 9;

// Answer keys.
const LIST_ACCOUNT: u64 = 1;
const LIST_TOTAL: u64 = 2;
const LIST_CAPACITY: u64 = 3;
const CALC_CODE: u64 = 4;
const TOUCH_SHORT_READ: u64 = 5;
const TOUCH_KEY6_READ: u64 = 6;
const TOUCH_SHORT_WRITE: u64 = 11;
const TOUCH_KEY12_WRITE: u64 = 12;

/// True for the B210H's USB vendor and product IDs.
pub fn is_b210h_usb(vid: u16, pid: u16) -> bool {
    vid == USB_VID && pid == USB_PID_B210H
}

/// True when a getInfo AAGUID is the B210H's.
pub fn is_b210h_aaguid(aaguid: &[u8; 16]) -> bool {
    *aaguid == AAGUID_B210H
}

/// What a `0xBE` request reads. Other selectors were never sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InfoField {
    /// Selector 1: the firmware version, as text.
    FirmwareVersion,
    /// Selector 2: the serial, as a byte string.
    Serial,
}

impl InfoField {
    fn wire(self) -> u64 {
        match self {
            InfoField::FirmwareVersion => 1,
            InfoField::Serial => 2,
        }
    }
}

/// The `0xBE {1: field}` request: command byte, then the CBOR map.
pub fn info_request(field: InfoField) -> Vec<u8> {
    let mut out = vec![CMD_INFO];
    out.extend_from_slice(&cbor::encode(&Value::Map(vec![(
        Value::UInt(1),
        Value::UInt(field.wire()),
    )])));
    out
}

/// The firmware version from a `0xBE {1: 1}` answer (text under key 1).
pub fn parse_firmware_version(resp: &[u8]) -> Result<String, CtapError> {
    let body = body_map(resp)?;
    body.get_uint_key(InfoField::FirmwareVersion.wire())
        .and_then(Value::as_text)
        .map(str::to_owned)
        .ok_or(CtapError::InvalidResponseShape(
            "TrustKey info: no firmware version text",
        ))
}

/// The serial from a `0xBE {1: 2}` answer (a byte string under key 2).
/// Printable ASCII without spaces reads as text; anything else as uppercase
/// hex. An empty serial is refused.
pub fn parse_serial(resp: &[u8]) -> Result<String, CtapError> {
    let body = body_map(resp)?;
    let bytes = body
        .get_uint_key(InfoField::Serial.wire())
        .and_then(Value::as_bytes)
        .ok_or(CtapError::InvalidResponseShape(
            "TrustKey info: no serial byte string",
        ))?;
    if bytes.is_empty() {
        return Err(CtapError::InvalidResponseShape(
            "TrustKey info: empty serial",
        ));
    }
    if bytes.iter().all(u8::is_ascii_graphic) {
        Ok(bytes.iter().map(|&b| b as char).collect())
    } else {
        Ok(bytes.iter().map(|b| format!("{b:02X}")).collect())
    }
}

/// The `0xBF` subcommands keyroost sends (5 was never seen and is not here).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubCommand {
    ListBegin = 1,
    ListNext = 2,
    Delete = 3,
    Add = 4,
    GetTouch = 6,
    SetTouch = 7,
    Calculate = 8,
}

impl SubCommand {
    /// A short name for trace lines.
    pub fn label(self) -> &'static str {
        match self {
            SubCommand::ListBegin => "list-begin",
            SubCommand::ListNext => "list-next",
            SubCommand::Delete => "delete",
            SubCommand::Add => "add",
            SubCommand::GetTouch => "get-touch",
            SubCommand::SetTouch => "set-touch",
            SubCommand::Calculate => "calculate",
        }
    }
}

/// An account's type (account key 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OtpKind {
    /// Wire 1.
    Hotp,
    /// Wire 2.
    Totp,
    /// Any other number a key reports. Never written.
    Other(u64),
}

impl OtpKind {
    fn from_wire(n: u64) -> Self {
        match n {
            1 => OtpKind::Hotp,
            2 => OtpKind::Totp,
            other => OtpKind::Other(other),
        }
    }
}

/// One account as a list answer reports it. The seed is never returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub slot: u8,
    pub name: String,
    pub kind: OtpKind,
    pub algorithm: u64,
    /// `None` when the key leaves key 5 out.
    pub period: Option<u32>,
    pub digits: u8,
}

/// An account to add. The algorithm (SHA-1) and the period (30 s) are always
/// the confirmed constants, so this type cannot ask for any other. No
/// `Debug`, so the seed cannot end up in a log line.
#[derive(Clone, Copy)]
pub struct NewAccount<'a> {
    pub slot: u8,
    pub name: &'a str,
    pub kind: OtpKind,
    pub digits: u8,
    /// The raw seed bytes. They go to the key inside the add request.
    pub secret: &'a [u8],
}

/// List-begin and list-next take an empty map (`02 a0`), as captured.
pub fn list_params() -> Value {
    Value::Map(Vec::new())
}

/// Delete params: `{1: slot}`.
pub fn delete_params(slot: u8) -> Value {
    Value::Map(vec![(Value::UInt(ACC_SLOT), Value::UInt(slot.into()))])
}

/// Calculate params: `{1: slot, 8: unix seconds, 9: 10}`. The key works out
/// the TOTP step from the time itself; HOTP accounts get a time too.
pub fn calculate_params(slot: u8, unix_time: u64) -> Value {
    Value::Map(vec![
        (Value::UInt(ACC_SLOT), Value::UInt(slot.into())),
        (Value::UInt(CALC_TIME), Value::UInt(unix_time)),
        (
            Value::UInt(CALC_PARAM_9),
            Value::UInt(CALC_PARAM_9_AS_CAPTURED),
        ),
    ])
}

/// Add params, keys 1 to 7 in order: slot, name, type, SHA-1, 30, digits,
/// seed. Refuses (`InvalidArgument`) a type other than TOTP or HOTP, digits
/// outside [`DIGITS_SEEN`], an empty name or an empty seed.
pub fn add_params(a: &NewAccount<'_>) -> Result<Value, CtapError> {
    let kind = match a.kind {
        OtpKind::Hotp => 1,
        OtpKind::Totp => 2,
        OtpKind::Other(_) => {
            return Err(CtapError::InvalidArgument(
                "TrustKey accounts are TOTP or HOTP",
            ))
        }
    };
    if !DIGITS_SEEN.contains(&a.digits) {
        return Err(CtapError::InvalidArgument(
            "TrustKey accounts take 6 to 8 digits",
        ));
    }
    if a.name.is_empty() {
        return Err(CtapError::InvalidArgument("TrustKey account name is empty"));
    }
    if a.secret.is_empty() {
        return Err(CtapError::InvalidArgument("TrustKey account seed is empty"));
    }
    Ok(Value::Map(vec![
        (Value::UInt(ACC_SLOT), Value::UInt(a.slot.into())),
        (Value::UInt(ACC_NAME), Value::Text(a.name.to_owned())),
        (Value::UInt(ACC_TYPE), Value::UInt(kind)),
        (Value::UInt(ACC_ALG), Value::UInt(ALG_SHA1)),
        (
            Value::UInt(ACC_PERIOD),
            Value::UInt(CONFIRMED_PERIOD.into()),
        ),
        (Value::UInt(ACC_DIGITS), Value::UInt(a.digits.into())),
        // The seed stays the last field: `cbor::encode` grows its buffer as
        // it goes, and `otp_request` / `auth_message` leave no unwiped copy
        // only because nothing is encoded after the seed. A field added
        // after it would leave a copy in a freed, unwiped buffer.
        (Value::UInt(ACC_SECRET), Value::Bytes(a.secret.to_vec())),
    ]))
}

/// Configure Touch assignments, as sub 6 reads them. Each is a slot index or
/// `None` (-1 on the wire).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct TouchAssignments {
    /// Key 5: the HOTP account the key types on a short touch.
    pub short_touch: Option<u8>,
    /// Key 6: a second assignment of the same shape whose meaning is not
    /// known (-1 throughout both captures). keyroost never writes it.
    pub key6_unknown: Option<u8>,
}

/// Parse a sub 6 answer `{5: slot | -1, 6: slot | -1}`. Either key missing,
/// or a value that is neither -1 nor 0 to 255, is `InvalidResponseShape`.
pub fn parse_touch(resp: &[u8]) -> Result<TouchAssignments, CtapError> {
    let body = body_map(resp)?;
    let read = |key| match body.get_uint_key(key) {
        Some(Value::NInt(0)) => Ok(None),
        Some(Value::UInt(n)) => u8::try_from(*n)
            .map(Some)
            .map_err(|_| CtapError::InvalidResponseShape("TrustKey touch: slot past 255")),
        Some(_) => Err(CtapError::InvalidResponseShape(
            "TrustKey touch: value is not a slot or -1",
        )),
        None => Err(CtapError::InvalidResponseShape(
            "TrustKey touch: assignment missing",
        )),
    };
    Ok(TouchAssignments {
        short_touch: read(TOUCH_SHORT_READ)?,
        key6_unknown: read(TOUCH_KEY6_READ)?,
    })
}

/// Sub 7 params `{11: slot | -1, 12: -1}`: set or clear the short-touch
/// account. Key 12 is always -1, the only value seen; this signature cannot
/// express another.
pub fn set_touch_params(short_touch: Option<u8>) -> Value {
    let short = match short_touch {
        Some(slot) => Value::UInt(slot.into()),
        None => Value::NInt(0),
    };
    Value::Map(vec![
        (Value::UInt(TOUCH_SHORT_WRITE), short),
        (Value::UInt(TOUCH_KEY12_WRITE), Value::NInt(0)),
    ])
}

/// The message the pinUvAuthParam is computed over: the subcommand byte,
/// then the CBOR of the params when there are any ([`AUTH_MESSAGE_FORM`]),
/// as `CredentialManager::build_request` does for credential management.
///
/// **Unconfirmed.** The token only crossed the wire encrypted in the
/// captures, so this form could not be checked offline. It is the
/// hypothesis that fits what was seen (identical requests carry identical
/// MACs; sub 1 and sub 2 with the same empty params carry different ones,
/// so the subcommand is part of the input). If a key rejects it
/// (`CTAP2_ERR_PIN_AUTH_INVALID`), the other candidates are the params alone,
/// or `0xFF × 32 || 0xBF || sub || params` as authenticatorConfig uses. This
/// is the only place the form lives: a swap changes this function, its test
/// and [`AUTH_MESSAGE_FORM`]. The caller wipes the message: an add's carries
/// the seed.
pub fn auth_message(sub: SubCommand, params: Option<&Value>) -> Vec<u8> {
    // An add's params carry the seed: no copy is left behind unwiped.
    let params = params.map(|p| Zeroizing::new(cbor::encode(p)));
    let mut out = Vec::with_capacity(1 + params.as_ref().map_or(0, |p| p.len()));
    out.push(sub as u8);
    if let Some(p) = &params {
        out.extend_from_slice(p);
    }
    out
}

/// The pinUvAuthParam inputs the hidden `keyroostctl trustkey probe` tries,
/// one list-begin each, to find the one a B210H accepts. Only
/// [`AuthMessageForm::SubParams`] is what [`auth_message`] builds; the rest
/// are other plausible inputs, none confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthMessageForm {
    /// a. `sub || CBOR(params)`: [`auth_message`]'s form.
    SubParams,
    /// b. `sub` alone.
    SubOnly,
    /// c. `CBOR(params)` alone (empty with no params).
    ParamsOnly,
    /// d. `0xBF || sub || CBOR(params)`.
    CommandSubParams,
    /// e. `0xFF × 32 || 0xBF || sub || CBOR(params)`, as CTAP 2.1
    /// authenticatorConfig builds its input.
    ConfigStyle,
    /// f. The CBOR of the request map without key 4, as sent: `{3: 1, 1:
    /// sub, 2: params}` in that key order (key 2 left out with no params).
    RequestMap,
    /// g. `0x00 × 32 || sub || CBOR(params)`.
    ZerosSubParams,
    /// h. `0xBF ||` [`AuthMessageForm::RequestMap`]: the request as sent,
    /// command byte included, without key 4.
    CommandRequestMap,
}

impl AuthMessageForm {
    /// Every form, in the order the probe tries them.
    pub const ALL: [AuthMessageForm; 8] = [
        AuthMessageForm::SubParams,
        AuthMessageForm::SubOnly,
        AuthMessageForm::ParamsOnly,
        AuthMessageForm::CommandSubParams,
        AuthMessageForm::ConfigStyle,
        AuthMessageForm::RequestMap,
        AuthMessageForm::ZerosSubParams,
        AuthMessageForm::CommandRequestMap,
    ];

    /// The form's letter in the probe's output, `a` to `h`.
    pub fn letter(self) -> char {
        match self {
            AuthMessageForm::SubParams => 'a',
            AuthMessageForm::SubOnly => 'b',
            AuthMessageForm::ParamsOnly => 'c',
            AuthMessageForm::CommandSubParams => 'd',
            AuthMessageForm::ConfigStyle => 'e',
            AuthMessageForm::RequestMap => 'f',
            AuthMessageForm::ZerosSubParams => 'g',
            AuthMessageForm::CommandRequestMap => 'h',
        }
    }

    /// A short name for trace lines; the first is [`AUTH_MESSAGE_FORM`].
    pub fn label(self) -> &'static str {
        match self {
            AuthMessageForm::SubParams => AUTH_MESSAGE_FORM,
            AuthMessageForm::SubOnly => "sub",
            AuthMessageForm::ParamsOnly => "cbor(params)",
            AuthMessageForm::CommandSubParams => "bf||sub||cbor(params)",
            AuthMessageForm::ConfigStyle => "ff*32||bf||sub||cbor(params)",
            AuthMessageForm::RequestMap => "cbor(request without key 4)",
            AuthMessageForm::ZerosSubParams => "00*32||sub||cbor(params)",
            AuthMessageForm::CommandRequestMap => "bf||cbor(request without key 4)",
        }
    }

    /// The form in words, for the probe's output.
    pub fn describe(self) -> &'static str {
        match self {
            AuthMessageForm::SubParams => "subcommand, then the params' CBOR (keyroost's today)",
            AuthMessageForm::SubOnly => "subcommand only",
            AuthMessageForm::ParamsOnly => "the params' CBOR only",
            AuthMessageForm::CommandSubParams => "0xBF, subcommand, then the params' CBOR",
            AuthMessageForm::ConfigStyle => {
                "32 bytes of 0xFF, 0xBF, subcommand, then the params' CBOR \
                 (authenticatorConfig style)"
            }
            AuthMessageForm::RequestMap => "the request's CBOR map without key 4, as sent",
            AuthMessageForm::ZerosSubParams => "32 zero bytes, subcommand, then the params' CBOR",
            AuthMessageForm::CommandRequestMap => {
                "0xBF, then the request's CBOR map without key 4, as sent"
            }
        }
    }
}

/// The message `form` computes the pinUvAuthParam over, for `sub` and
/// `params`. [`AuthMessageForm::SubParams`] is [`auth_message`]'s bytes. The
/// caller wipes the message.
pub fn auth_message_candidate(
    form: AuthMessageForm,
    sub: SubCommand,
    params: Option<&Value>,
) -> Vec<u8> {
    let encoded = params.map(|p| Zeroizing::new(cbor::encode(p)));
    let encoded = encoded.as_deref().map(|p| p.as_slice());
    let params = encoded.unwrap_or(&[]);
    let mut out = Vec::with_capacity(34 + params.len());
    match form {
        AuthMessageForm::SubParams => {
            out.push(sub as u8);
            out.extend_from_slice(params);
        }
        AuthMessageForm::SubOnly => out.push(sub as u8),
        AuthMessageForm::ParamsOnly => out.extend_from_slice(params),
        AuthMessageForm::CommandSubParams => {
            out.extend_from_slice(&[CMD_OTP, sub as u8]);
            out.extend_from_slice(params);
        }
        AuthMessageForm::ConfigStyle => {
            out.extend_from_slice(&[0xFF; 32]);
            out.extend_from_slice(&[CMD_OTP, sub as u8]);
            out.extend_from_slice(params);
        }
        AuthMessageForm::RequestMap => {
            // Same bytes as the request after its command byte, without
            // key 4 (and its map header counts one entry fewer).
            let map = request_map(sub, encoded, None);
            out.extend_from_slice(&map);
        }
        AuthMessageForm::CommandRequestMap => {
            out.push(CMD_OTP);
            out.extend_from_slice(&request_map(sub, encoded, None));
        }
        AuthMessageForm::ZerosSubParams => {
            out.extend_from_slice(&[0x00; 32]);
            out.push(sub as u8);
            out.extend_from_slice(params);
        }
    }
    out
}

/// The full `0xBF` request: command byte, then `{3: 1, 1: sub, 2: params,
/// 4: pinUvAuthParam}` in that order. `params: None` leaves key 2 out, as
/// the captured sub 6 does. The caller wipes the request: an add's carries
/// the seed.
pub fn otp_request(sub: SubCommand, params: Option<&Value>, pin_uv_auth_param: &[u8]) -> Vec<u8> {
    // Encoded piece by piece (not as one `Value::Map`) so the params, and
    // the seed in them, are not cloned into a copy that drops unwiped.
    let params = params.map(|p| Zeroizing::new(cbor::encode(p)));
    let map = request_map(
        sub,
        params.as_deref().map(|p| p.as_slice()),
        Some(pin_uv_auth_param),
    );
    let mut out = Vec::with_capacity(1 + map.len());
    out.push(CMD_OTP);
    out.extend_from_slice(&map);
    out
}

/// The `0xBF` request map `{3: 1, 1: sub, 2: params, 4: auth}` in that key
/// order, from the params' CBOR; `None` leaves key 2 or key 4 out. Returned
/// in a wiping buffer: the params may carry a seed.
fn request_map(sub: SubCommand, params: Option<&[u8]>, auth: Option<&[u8]>) -> Zeroizing<Vec<u8>> {
    let auth = auth.map(|a| cbor::encode(&Value::Bytes(a.to_vec())));
    let entries = 2 + u8::from(params.is_some()) + u8::from(auth.is_some());
    let mut out = Zeroizing::new(Vec::with_capacity(
        16 + params.map_or(0, <[u8]>::len) + auth.as_ref().map_or(0, Vec::len),
    ));
    out.push(0xA0 | entries); // CBOR map header; fewer than 24 entries.
    out.extend_from_slice(&cbor::encode(&Value::UInt(KEY_PROTOCOL)));
    out.extend_from_slice(&cbor::encode(&Value::UInt(PIN_PROTOCOL_1)));
    out.extend_from_slice(&cbor::encode(&Value::UInt(KEY_SUB_COMMAND)));
    out.extend_from_slice(&cbor::encode(&Value::UInt(sub as u64)));
    if let Some(p) = params {
        out.extend_from_slice(&cbor::encode(&Value::UInt(KEY_PARAMS)));
        out.extend_from_slice(p);
    }
    if let Some(a) = &auth {
        out.extend_from_slice(&cbor::encode(&Value::UInt(KEY_AUTH_PARAM)));
        out.extend_from_slice(a);
    }
    out
}

/// A list-begin answer: the first account (if any), the account count the
/// key claims, and its capacity (key 3, 50 on the captured key).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListPage {
    pub account: Option<Account>,
    pub total: u64,
    pub capacity: Option<u64>,
}

/// Parse a list-begin answer `{1: account, 2: total, 3: capacity}`. Refuses
/// a total past [`MAX_ACCOUNTS`], a non-zero total with no account, and an
/// account with a total of zero, so a caller walks at most `total - 1`
/// list-next requests and never trusts a count it cannot hold.
pub fn parse_list_begin(resp: &[u8]) -> Result<ListPage, CtapError> {
    let body = body_map(resp)?;
    let total = body
        .get_uint_key(LIST_TOTAL)
        .and_then(Value::as_uint)
        .ok_or(CtapError::InvalidResponseShape(
            "TrustKey list: no account count",
        ))?;
    if total > MAX_ACCOUNTS {
        return Err(CtapError::InvalidResponseShape(
            "TrustKey list: more accounts than slots",
        ));
    }
    let capacity = match body.get_uint_key(LIST_CAPACITY) {
        None => None,
        Some(v) => Some(v.as_uint().ok_or(CtapError::InvalidResponseShape(
            "TrustKey list: capacity is not a number",
        ))?),
    };
    let account = body
        .get_uint_key(LIST_ACCOUNT)
        .map(parse_account)
        .transpose()?;
    match (total, &account) {
        (0, Some(_)) => Err(CtapError::InvalidResponseShape(
            "TrustKey list: an account with a count of zero",
        )),
        (1.., None) => Err(CtapError::InvalidResponseShape(
            "TrustKey list: a count with no account",
        )),
        _ => Ok(ListPage {
            account,
            total,
            capacity,
        }),
    }
}

/// Parse a list-next answer `{1: account}`. No account is `InvalidResponseShape`.
pub fn parse_list_next(resp: &[u8]) -> Result<Account, CtapError> {
    let body = body_map(resp)?;
    let account = body
        .get_uint_key(LIST_ACCOUNT)
        .ok_or(CtapError::InvalidResponseShape("TrustKey list: no account"))?;
    parse_account(account)
}

/// Parse an account map `{1: slot, 2: name, 3: type, 4: algorithm,
/// 5: period, 6: digits}`. Every key but the period is required, and each
/// number must fit its field.
pub fn parse_account(v: &Value) -> Result<Account, CtapError> {
    if v.as_map().is_none() {
        return Err(CtapError::InvalidResponseShape(
            "TrustKey account is not a map",
        ));
    }
    let uint = |key, what| {
        v.get_uint_key(key)
            .and_then(Value::as_uint)
            .ok_or(CtapError::InvalidResponseShape(what))
    };
    let slot = u8::try_from(uint(ACC_SLOT, "TrustKey account: no slot")?)
        .map_err(|_| CtapError::InvalidResponseShape("TrustKey account: slot past 255"))?;
    let name = v
        .get_uint_key(ACC_NAME)
        .and_then(Value::as_text)
        .ok_or(CtapError::InvalidResponseShape("TrustKey account: no name"))?
        .to_owned();
    let kind = OtpKind::from_wire(uint(ACC_TYPE, "TrustKey account: no type")?);
    let algorithm = uint(ACC_ALG, "TrustKey account: no algorithm")?;
    let period = match v.get_uint_key(ACC_PERIOD) {
        None => None,
        Some(p) => Some(p.as_uint().and_then(|n| u32::try_from(n).ok()).ok_or(
            CtapError::InvalidResponseShape("TrustKey account: period is not a 32-bit number"),
        )?),
    };
    let digits = u8::try_from(uint(ACC_DIGITS, "TrustKey account: no digits")?)
        .map_err(|_| CtapError::InvalidResponseShape("TrustKey account: digits past 255"))?;
    Ok(Account {
        slot,
        name,
        kind,
        algorithm,
        period,
        digits,
    })
}

/// The code from a calculate answer `{4: code}`, zero-padded to `digits`.
/// The key returns the code already reduced to the account's digits; one
/// that does not fit them is `InvalidResponseShape`.
pub fn parse_calculate(resp: &[u8], digits: u8) -> Result<String, CtapError> {
    let body = body_map(resp)?;
    let code = body
        .get_uint_key(CALC_CODE)
        .and_then(Value::as_uint)
        .ok_or(CtapError::InvalidResponseShape(
            "TrustKey calculate: no code",
        ))?;
    format_code(code, digits).ok_or(CtapError::InvalidResponseShape(
        "TrustKey calculate: code does not fit the account's digits",
    ))
}

/// `code` zero-padded to `digits`. `None` when `digits` is 0 or above 10, or
/// the code has more digits than that.
pub fn format_code(code: u64, digits: u8) -> Option<String> {
    if digits == 0 || digits > 10 {
        return None;
    }
    if code >= 10u64.pow(digits.into()) {
        return None;
    }
    Some(format!("{code:0width$}", width = usize::from(digits)))
}

/// A status-only answer (add, delete, set-touch): `Ok` for status 0.
pub fn parse_status_only(resp: &[u8]) -> Result<(), CtapError> {
    let (status, _) = split_status(resp)?;
    if status != 0 {
        return Err(CtapError::StatusCode(status));
    }
    Ok(())
}

/// The lowest slot below `min(capacity, 256)` that no account uses, or
/// `None` when every one is taken.
pub fn first_free_slot(accounts: &[Account], capacity: u64) -> Option<u8> {
    let limit = capacity.min(MAX_ACCOUNTS);
    (0..limit)
        .find(|i| !accounts.iter().any(|a| u64::from(a.slot) == *i))
        .map(|i| i as u8)
}

/// The status-checked CBOR body of a response, which must be a map. An
/// empty body reads as an empty map, so a missing field is reported as such.
fn body_map(resp: &[u8]) -> Result<Value, CtapError> {
    let (status, body) = split_status(resp)?;
    if status != 0 {
        return Err(CtapError::StatusCode(status));
    }
    if body.is_empty() {
        return Ok(Value::Map(Vec::new()));
    }
    let (value, _) = cbor::decode(body)?;
    if value.as_map().is_none() {
        return Err(CtapError::InvalidResponseShape(
            "TrustKey answer is not a map",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Hex to bytes; whitespace is skipped so a request can show its MAC apart.
    fn h(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    /// The captured 16-byte pinUvAuthParam: the last 32 hex digits of a request.
    const fn mac(request: &str) -> [u8; 16] {
        const fn nibble(c: u8) -> u8 {
            match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => panic!("not lowercase hex"),
            }
        }
        let b = request.as_bytes();
        let start = b.len() - 32;
        let mut out = [0u8; 16];
        let mut i = 0;
        while i < 16 {
            out[i] = (nibble(b[start + 2 * i]) << 4) | nibble(b[start + 2 * i + 1]);
            i += 1;
        }
        out
    }

    // Requests and answers from the issue #314 captures. The serial answer is
    // synthetic ("TKTEST000000000042"); the seed is the captures' throwaway one.
    const INFO_VER_REQ: &str = "bea10101";
    const INFO_VER_RESP: &str = "00a1016a3230322e32312e313337";
    const INFO_SER_REQ: &str = "bea10102";
    const INFO_SER_RESP: &str = "00a10252544b54455354303030303030303030303432";
    const LIST_BEGIN: &str = "bfa40301010102a00450 7d489041b1d2f14a9ec00dccd624f575";
    const LIST_NEXT: &str = "bfa40301010202a00450 99d960ce81f982c3a403f59530bd59e0";
    const BEGIN_EMPTY: &str = "00a20200031832";
    const BEGIN_TWO: &str = "00a301a601000269544f545020546573740302040105181e06060202031832";
    const NEXT_HOTP: &str = "00a101a601010269484f545020546573740301040105181e0606";
    const ADD_TOTP: &str = "bfa40301010402a701000269544f545020546573740302040105181e0606074a48656c6c6f21deadbeef0450 4a2db0c335ed95a1c08bf488200c12a9";
    const ADD_HOTP: &str = "bfa40301010402a701010269484f545020546573740301040105181e0606074a48656c6c6f21deadbeef0450 b71632378aa7dd8e6d90437b020db86d";
    const DELETE_0: &str = "bfa40301010302a101000450 4f8aefbd422f54727a1158f1cf86754b";
    const CALC_TOTP: &str =
        "bfa40301010802a30100081a6b17ada1090a0450 f3dadc2f9a6ca07fc50ca03b737c470a";
    const CALC_HOTP: &str =
        "bfa40301010802a30101081a6b17adbc090a0450 d935645d6b5349b775a8b36577fc909c";
    const CALC_TOTP_R: &str = "00a1041a0007a789";
    const CALC_HOTP_R: &str = "00a1041a00045088";
    const STATUS_OK: &str = "00";
    const SECRET: &str = "48656c6c6f21deadbeef";
    // Second capture (7 and 8 digits): its own session token, so its own MACs.
    const ADD_TOTP7: &str = "bfa40301010402a70100026d544f54502037206469676974730302040105181e0607074a48656c6c6f21deadbeef0450 4218142db73233418ec4be111808f2ff";
    const ADD_TOTP8: &str = "bfa40301010402a70101026d544f54502038206469676974730302040105181e0608074a48656c6c6f21deadbeef0450 9f7c061a69e37d6293107cf41e6c0620";
    const BEGIN_7: &str = "00a301a60100026d544f54502037206469676974730302040105181e06070202031832";
    const NEXT_8: &str = "00a101a60101026d544f54502038206469676974730302040105181e0608";
    const CALC_7: &str =
        "bfa40301010802a30100081a6b1a431d090a0450 f381f0bd6c482403693a35422b405838";
    const CALC_8: &str =
        "bfa40301010802a30101081a6b1a4323090a0450 301bbaa18ed23cf2e27512671ef1b017";
    const CALC_7_R: &str = "00a1041a006d9cf3";
    const CALC_8_R: &str = "00a1041a02376073";
    // First capture, Configure Touch.
    const TOUCH_SET_1: &str = "bfa40301010702a20b010c200450 5f43c1a29988940df3cfed08e53c32d1";
    const TOUCH_CLEAR: &str = "bfa40301010702a20b200c200450 247aaa82a0215b738dfb67e2ca782737";
    const TOUCH_GET: &str = "bfa3030101060450 944c9a7e85ebc97a01f60930ca80f954";
    const TOUCH_GET_R0: &str = "00a205200620";
    const TOUCH_GET_R1: &str = "00a205010620";

    const MAC_LIST_BEGIN: [u8; 16] = mac(LIST_BEGIN);
    const MAC_LIST_NEXT: [u8; 16] = mac(LIST_NEXT);
    const MAC_ADD_TOTP: [u8; 16] = mac(ADD_TOTP);
    const MAC_ADD_HOTP: [u8; 16] = mac(ADD_HOTP);
    const MAC_DELETE_0: [u8; 16] = mac(DELETE_0);
    const MAC_CALC_TOTP: [u8; 16] = mac(CALC_TOTP);
    const MAC_CALC_HOTP: [u8; 16] = mac(CALC_HOTP);
    const MAC_ADD_TOTP7: [u8; 16] = mac(ADD_TOTP7);
    const MAC_ADD_TOTP8: [u8; 16] = mac(ADD_TOTP8);
    const MAC_CALC_7: [u8; 16] = mac(CALC_7);
    const MAC_CALC_8: [u8; 16] = mac(CALC_8);
    const MAC_TOUCH_SET_1: [u8; 16] = mac(TOUCH_SET_1);
    const MAC_TOUCH_CLEAR: [u8; 16] = mac(TOUCH_CLEAR);
    const MAC_TOUCH_GET: [u8; 16] = mac(TOUCH_GET);

    #[test]
    fn requests_match_the_captured_bytes() {
        assert_eq!(
            otp_request(SubCommand::ListBegin, Some(&list_params()), &MAC_LIST_BEGIN),
            h(LIST_BEGIN)
        );
        assert_eq!(
            otp_request(SubCommand::ListNext, Some(&list_params()), &MAC_LIST_NEXT),
            h(LIST_NEXT)
        );
        let totp = NewAccount {
            slot: 0,
            name: "TOTP Test",
            kind: OtpKind::Totp,
            digits: 6,
            secret: &h(SECRET),
        };
        assert_eq!(
            otp_request(
                SubCommand::Add,
                Some(&add_params(&totp).unwrap()),
                &MAC_ADD_TOTP
            ),
            h(ADD_TOTP)
        );
        let hotp = NewAccount {
            slot: 1,
            name: "HOTP Test",
            kind: OtpKind::Hotp,
            digits: 6,
            secret: &h(SECRET),
        };
        assert_eq!(
            otp_request(
                SubCommand::Add,
                Some(&add_params(&hotp).unwrap()),
                &MAC_ADD_HOTP
            ),
            h(ADD_HOTP)
        );
        assert_eq!(
            otp_request(SubCommand::Delete, Some(&delete_params(0)), &MAC_DELETE_0),
            h(DELETE_0)
        );
        assert_eq!(
            otp_request(
                SubCommand::Calculate,
                Some(&calculate_params(0, 1_796_713_889)),
                &MAC_CALC_TOTP
            ),
            h(CALC_TOTP)
        );
        assert_eq!(
            otp_request(
                SubCommand::Calculate,
                Some(&calculate_params(1, 1_796_713_916)),
                &MAC_CALC_HOTP
            ),
            h(CALC_HOTP)
        );
        let t7 = NewAccount {
            slot: 0,
            name: "TOTP 7 digits",
            kind: OtpKind::Totp,
            digits: 7,
            secret: &h(SECRET),
        };
        assert_eq!(
            otp_request(
                SubCommand::Add,
                Some(&add_params(&t7).unwrap()),
                &MAC_ADD_TOTP7
            ),
            h(ADD_TOTP7)
        );
        let t8 = NewAccount {
            slot: 1,
            name: "TOTP 8 digits",
            kind: OtpKind::Totp,
            digits: 8,
            secret: &h(SECRET),
        };
        assert_eq!(
            otp_request(
                SubCommand::Add,
                Some(&add_params(&t8).unwrap()),
                &MAC_ADD_TOTP8
            ),
            h(ADD_TOTP8)
        );
        assert_eq!(
            otp_request(
                SubCommand::Calculate,
                Some(&calculate_params(0, 1_796_883_229)),
                &MAC_CALC_7
            ),
            h(CALC_7)
        );
        assert_eq!(
            otp_request(
                SubCommand::Calculate,
                Some(&calculate_params(1, 1_796_883_235)),
                &MAC_CALC_8
            ),
            h(CALC_8)
        );
        assert_eq!(
            otp_request(SubCommand::GetTouch, None, &MAC_TOUCH_GET),
            h(TOUCH_GET)
        );
        assert_eq!(
            otp_request(
                SubCommand::SetTouch,
                Some(&set_touch_params(Some(1))),
                &MAC_TOUCH_SET_1
            ),
            h(TOUCH_SET_1)
        );
        assert_eq!(
            otp_request(
                SubCommand::SetTouch,
                Some(&set_touch_params(None)),
                &MAC_TOUCH_CLEAR
            ),
            h(TOUCH_CLEAR)
        );
        assert_eq!(info_request(InfoField::FirmwareVersion), h(INFO_VER_REQ));
        assert_eq!(info_request(InfoField::Serial), h(INFO_SER_REQ));
    }

    #[test]
    fn auth_message_is_subcommand_then_params_cbor() {
        assert_eq!(
            auth_message(SubCommand::ListBegin, Some(&list_params())),
            [0x01, 0xA0]
        );
        assert_eq!(
            auth_message(SubCommand::ListNext, Some(&list_params())),
            [0x02, 0xA0]
        );
        assert_eq!(
            auth_message(SubCommand::Delete, Some(&delete_params(0))),
            h("03a10100")
        );
        assert_eq!(
            auth_message(
                SubCommand::Calculate,
                Some(&calculate_params(0, 1_796_713_889))
            ),
            h("08a30100081a6b17ada1090a")
        );
        assert_eq!(auth_message(SubCommand::GetTouch, None), [0x06]);
        assert_eq!(
            auth_message(SubCommand::SetTouch, Some(&set_touch_params(Some(1)))),
            h("07a20b010c20")
        );
        assert_eq!(AUTH_MESSAGE_FORM, "sub||cbor(params)");
    }

    #[test]
    fn auth_message_candidates_are_byte_exact() {
        use AuthMessageForm as F;
        let list = |form| auth_message_candidate(form, SubCommand::ListBegin, Some(&list_params()));
        let ff = "ff".repeat(32);
        let zeros = "00".repeat(32);
        assert_eq!(list(F::SubParams), h("01a0"));
        assert_eq!(list(F::SubOnly), h("01"));
        assert_eq!(list(F::ParamsOnly), h("a0"));
        assert_eq!(list(F::CommandSubParams), h("bf01a0"));
        assert_eq!(list(F::ConfigStyle), h(&format!("{ff}bf01a0")));
        assert_eq!(list(F::RequestMap), h("a30301010102a0"));
        assert_eq!(list(F::ZerosSubParams), h(&format!("{zeros}01a0")));
        assert_eq!(list(F::CommandRequestMap), h("bfa30301010102a0"));

        // With real params, and with none (sub 6).
        let del = |form| auth_message_candidate(form, SubCommand::Delete, Some(&delete_params(0)));
        assert_eq!(del(F::ParamsOnly), h("a10100"));
        assert_eq!(del(F::RequestMap), h("a30301010302a10100"));
        let touch = |form| auth_message_candidate(form, SubCommand::GetTouch, None);
        assert_eq!(touch(F::SubParams), h("06"));
        assert_eq!(touch(F::ParamsOnly), Vec::<u8>::new());
        assert_eq!(touch(F::CommandSubParams), h("bf06"));
        assert_eq!(touch(F::RequestMap), h("a203010106"));
        assert_eq!(del(F::CommandRequestMap), h("bfa30301010302a10100"));
        assert_eq!(touch(F::CommandRequestMap), h("bfa203010106"));
        // Form h is the sent request minus key 4 (map header one entry fewer).
        let sent = h(LIST_BEGIN);
        assert_eq!(list(F::CommandRequestMap)[0], sent[0]);
        assert_eq!(list(F::CommandRequestMap)[2..], sent[2..sent.len() - 18]);

        // The request map is the sent request's map minus key 4.
        assert_eq!(
            list(F::RequestMap)[1..],
            h(LIST_BEGIN)[2..h(LIST_BEGIN).len() - 18]
        );
        // Form a is what `auth_message` sends today.
        for (sub, params) in [
            (SubCommand::ListBegin, Some(list_params())),
            (SubCommand::Delete, Some(delete_params(3))),
            (SubCommand::GetTouch, None),
            (SubCommand::SetTouch, Some(set_touch_params(None))),
        ] {
            assert_eq!(
                auth_message_candidate(F::SubParams, sub, params.as_ref()),
                auth_message(sub, params.as_ref())
            );
        }
    }

    #[test]
    fn auth_message_forms_are_listed_in_probe_order() {
        let letters: String = AuthMessageForm::ALL.iter().map(|f| f.letter()).collect();
        assert_eq!(letters, "abcdefgh");
        assert_eq!(AuthMessageForm::SubParams.label(), AUTH_MESSAGE_FORM);
        let mut labels: Vec<_> = AuthMessageForm::ALL.iter().map(|f| f.label()).collect();
        labels.sort();
        labels.dedup();
        assert_eq!(
            labels.len(),
            AuthMessageForm::ALL.len(),
            "labels are distinct"
        );
    }

    #[test]
    fn info_answers_parse() {
        assert_eq!(
            parse_firmware_version(&h(INFO_VER_RESP)).unwrap(),
            "202.21.137"
        );
        assert_eq!(
            parse_serial(&h(INFO_SER_RESP)).unwrap(),
            "TKTEST000000000042"
        );
        assert_eq!(parse_serial(&h("00a1024301ff7f")).unwrap(), "01FF7F");
    }

    #[test]
    fn list_answers_parse() {
        assert_eq!(
            parse_list_begin(&h(BEGIN_EMPTY)).unwrap(),
            ListPage {
                account: None,
                total: 0,
                capacity: Some(50)
            }
        );
        let two = parse_list_begin(&h(BEGIN_TWO)).unwrap();
        assert_eq!((two.total, two.capacity), (2, Some(50)));
        assert_eq!(
            two.account.unwrap(),
            Account {
                slot: 0,
                name: "TOTP Test".into(),
                kind: OtpKind::Totp,
                algorithm: 1,
                period: Some(30),
                digits: 6
            }
        );
        assert_eq!(parse_list_next(&h(NEXT_HOTP)).unwrap().kind, OtpKind::Hotp);
        assert_eq!(
            parse_list_begin(&h(BEGIN_7))
                .unwrap()
                .account
                .unwrap()
                .digits,
            7
        );
        assert_eq!(parse_list_next(&h(NEXT_8)).unwrap().digits, 8);
        // NEXT_HOTP without key 5: the period reads as absent.
        assert_eq!(
            parse_list_next(&h("00a101a501010269484f54502054657374030104010606"))
                .unwrap()
                .period,
            None
        );
    }

    #[test]
    fn touch_assignments_parse() {
        assert_eq!(
            parse_touch(&h(TOUCH_GET_R0)).unwrap(),
            TouchAssignments {
                short_touch: None,
                key6_unknown: None
            }
        );
        assert_eq!(
            parse_touch(&h(TOUCH_GET_R1)).unwrap(),
            TouchAssignments {
                short_touch: Some(1),
                key6_unknown: None
            }
        );
        assert_eq!(
            parse_touch(&h("00a205200601")).unwrap().key6_unknown,
            Some(1)
        );
        // Key 6 missing.
        assert!(matches!(
            parse_touch(&h("00a1051820")),
            Err(CtapError::InvalidResponseShape(_))
        ));
        // Key 5 = -2, neither a slot nor -1.
        assert!(matches!(
            parse_touch(&h("00a205210620")),
            Err(CtapError::InvalidResponseShape(_))
        ));
        // Key 5 = 300, past any slot.
        assert!(matches!(
            parse_touch(&h("00a20519012c0620")),
            Err(CtapError::InvalidResponseShape(_))
        ));
    }

    #[test]
    fn list_begin_refuses_a_count_past_the_slot_range() {
        // Total 300 (0x19012c), no account.
        assert!(matches!(
            parse_list_begin(&h("00a20219012c031832")),
            Err(CtapError::InvalidResponseShape(_))
        ));
        // Total 2, but no account in the answer.
        assert!(matches!(
            parse_list_begin(&h("00a20202031832")),
            Err(CtapError::InvalidResponseShape(_))
        ));
        // An account, but a total of 0.
        assert!(matches!(
            parse_list_begin(&h(
                "00a301a601000269544f545020546573740302040105181e06060200031832"
            )),
            Err(CtapError::InvalidResponseShape(_))
        ));
    }

    #[test]
    fn codes_are_zero_padded_to_the_account_digits() {
        assert_eq!(parse_calculate(&h(CALC_TOTP_R), 6).unwrap(), "501641");
        assert_eq!(parse_calculate(&h(CALC_HOTP_R), 6).unwrap(), "282760");
        assert_eq!(parse_calculate(&h(CALC_7_R), 7).unwrap(), "7183603");
        assert_eq!(parse_calculate(&h(CALC_8_R), 8).unwrap(), "37183603");
        assert_eq!(format_code(42, 8).as_deref(), Some("00000042"));
        assert_eq!(format_code(4321, 6).as_deref(), Some("004321"));
        assert_eq!(format_code(1_000_000, 6), None);
        assert_eq!(format_code(1, 0), None);
        assert_eq!(format_code(1, 11), None);
    }

    #[test]
    fn statuses_map_to_ctap_errors() {
        assert!(parse_status_only(&h(STATUS_OK)).is_ok());
        assert!(matches!(
            parse_status_only(&[0x33]),
            Err(CtapError::StatusCode(0x33))
        ));
        assert!(matches!(
            parse_status_only(&[]),
            Err(CtapError::EmptyResponse)
        ));
        // A non-zero status reaches the parsers that read a body too.
        assert!(matches!(
            parse_calculate(&[0x33], 6),
            Err(CtapError::StatusCode(0x33))
        ));
        // A body that is not a map.
        assert!(matches!(
            parse_firmware_version(&h("0001")),
            Err(CtapError::InvalidResponseShape(_))
        ));
    }

    #[test]
    fn add_params_refuse_what_was_not_seen() {
        let s = h(SECRET);
        let n = |name, kind, digits, secret| NewAccount {
            slot: 0,
            name,
            kind,
            digits,
            secret,
        };
        assert!(matches!(
            add_params(&n("x", OtpKind::Other(3), 6, &s)),
            Err(CtapError::InvalidArgument(_))
        ));
        assert!(matches!(
            add_params(&n("", OtpKind::Totp, 6, &s)),
            Err(CtapError::InvalidArgument(_))
        ));
        assert!(matches!(
            add_params(&n("x", OtpKind::Totp, 6, &[])),
            Err(CtapError::InvalidArgument(_))
        ));
        assert!(matches!(
            add_params(&n("x", OtpKind::Totp, 5, &s)),
            Err(CtapError::InvalidArgument(_))
        ));
        assert!(matches!(
            add_params(&n("x", OtpKind::Totp, 9, &s)),
            Err(CtapError::InvalidArgument(_))
        ));
        assert!(add_params(&n("x", OtpKind::Hotp, 8, &s)).is_ok());
    }

    #[test]
    fn first_free_slot_fills_gaps() {
        let a = |slot| Account {
            slot,
            name: "a".into(),
            kind: OtpKind::Totp,
            algorithm: 1,
            period: Some(30),
            digits: 6,
        };
        assert_eq!(first_free_slot(&[a(0), a(2)], 50), Some(1));
        assert_eq!(first_free_slot(&[], 50), Some(0));
        assert_eq!(
            first_free_slot(&(0..50).map(a).collect::<Vec<_>>(), 50),
            None
        );
    }

    #[test]
    fn only_the_b210h_ids_match() {
        assert!(is_b210h_usb(0x311F, 0x4A2A));
        assert!(!is_b210h_usb(0x311F, 0x4A2B));
        assert!(is_b210h_aaguid(&AAGUID_B210H));
        assert!(!is_b210h_aaguid(&[0; 16]));
    }
}
