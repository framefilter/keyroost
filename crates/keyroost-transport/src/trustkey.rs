//! TrustKey B210H on-key OTP: a session over the key's FIDO HID interface.
//!
//! Drives the `0xBE` info and `0xBF` OTP vendor commands with the pure-byte
//! builders and parsers in [`keyroost_ctap::trustkey`]. A session first reads
//! getInfo and goes no further unless the key reports the B210H's AAGUID;
//! nothing else is sent before that check. The info reads need no PIN; every
//! OTP command needs a PIN token ([`TrustKeySession::unlock`]) and carries a
//! pinUvAuthParam computed in one place ([`TrustKeySession::dispatch`]).
//!
//! The input to that pinUvAuthParam is chosen in one place
//! ([`keyroost_ctap::trustkey::auth_message`]): the subcommand alone for
//! absent or empty params, the subcommand then the params' CBOR otherwise,
//! as a B210H accepted for every request keyroost sends (issue #314). A key
//! that rejects it answers
//! `CTAP2_ERR_PIN_AUTH_INVALID`, which is [`TrustKeyError::AuthRejected`];
//! nothing is retried with another form. Only the hidden diagnostic
//! [`TrustKeySession::probe_auth_forms`] tries others, on the read-only
//! list-begin and calculate.

use std::path::Path;

use keyroost_ctap::cbor::Value;
use keyroost_ctap::client_pin::{self, PinUvAuthToken};
use keyroost_ctap::cred_mgmt::CredentialManager;
use keyroost_ctap::hid::{CtapHidDevice, CTAPHID_CBOR};
use keyroost_ctap::transport::CtapTransport;
use keyroost_ctap::trustkey::{
    self as tk, Account, AuthMessageForm, InfoField, NewAccount, OtpKind, SubCommand,
    TouchAssignments,
};
use keyroost_ctap::{AuthenticatorInfo, CtapError};
use keyroost_proto::trace::{format_line, Dir};
use zeroize::{Zeroize, Zeroizing};

/// CTAP2_ERR_PIN_AUTH_INVALID: the key refused the pinUvAuthParam.
const PIN_AUTH_INVALID: u8 = 0x33;

/// Why a TrustKey operation didn't happen.
#[derive(Debug)]
pub enum TrustKeyError {
    /// getInfo's AAGUID isn't the B210H's; no vendor command was sent.
    NotB210H,
    /// The key has no FIDO2 PIN set, and every OTP command needs a token.
    NoPin,
    /// An OTP command was asked for before [`TrustKeySession::unlock`].
    Locked,
    /// The key answered an OTP command `CTAP2_ERR_PIN_AUTH_INVALID`.
    AuthRejected,
    /// Every account slot is taken (an import's job to say).
    NoFreeSlot { capacity: u64 },
    /// Configure Touch's second assignment (key 6) is set, to `slot`.
    /// keyroost can't write the short-touch account without also writing
    /// that one, so it writes neither.
    UnknownTouchSetting { slot: u8 },
    /// A CTAP error: a status the key returned, or an answer that couldn't
    /// be read.
    Ctap(CtapError),
    /// The HID interface couldn't be opened.
    Hid(String),
}

impl std::fmt::Display for TrustKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotB210H => write!(
                f,
                "this key isn't a TrustKey B210H as keyroost knows it (its FIDO AAGUID \
                 differs), so no TrustKey command was sent"
            ),
            Self::NoPin => write!(
                f,
                "this key has no FIDO2 PIN; TrustKey OTP needs one (set it with keyroostctl \
                 fido pin set)"
            ),
            Self::Locked => write!(
                f,
                "internal error: a TrustKey OTP command before the PIN was given"
            ),
            Self::AuthRejected => write!(
                f,
                "the key refused keyroost's signed TrustKey request (CTAP2_ERR_PIN_AUTH_INVALID)"
            ),
            Self::NoFreeSlot { capacity } => {
                write!(f, "the key has no free account slot ({capacity} in use)")
            }
            Self::UnknownTouchSetting { slot } => write!(
                f,
                "this key has a touch setting keyroost doesn't know yet (on slot {slot}, set in \
                 TrustKey Manager); keyroost changes no touch setting so it isn't cleared"
            ),
            Self::Ctap(e) => write!(f, "{e}"),
            Self::Hid(s) => write!(f, "{s}"),
        }
    }
}

impl std::error::Error for TrustKeyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Ctap(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CtapError> for TrustKeyError {
    fn from(e: CtapError) -> Self {
        Self::Ctap(e)
    }
}

/// The accounts on a key, and the capacity list-begin reported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustKeyListing {
    pub accounts: Vec<Account>,
    pub capacity: Option<u64>,
}

/// What the key answered one request of
/// [`TrustKeySession::probe_auth_forms`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// Status `0x00`.
    Accepted,
    /// Any other status: for a candidate always `0x33`
    /// (`CTAP2_ERR_PIN_AUTH_INVALID`); the control reports any status here.
    Refused(u8),
    /// A candidate answered neither `0x00` nor `0x33`: no further form of
    /// that request is tried.
    Stopped(u8),
}

/// Why [`TrustKeySession::probe_auth_forms`] sent no calculate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalculateSkip {
    /// No list-begin form was accepted, so no account could be found.
    NoListForm,
    /// The key holds no account.
    NoAccount,
    /// Every account is HOTP (or a type keyroost doesn't know): a calculate
    /// may move an HOTP counter, so none is sent.
    NoTotpAccount,
}

/// One line of [`TrustKeySession::probe_auth_forms`]'s report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeStep {
    /// The control: standard credential management getCredsMetadata.
    Control(ProbeOutcome),
    /// A list-begin (empty params) signed with one candidate form.
    List(AuthMessageForm, ProbeOutcome),
    /// A calculate (non-empty params) signed with one candidate form.
    Calculate(AuthMessageForm, ProbeOutcome),
    /// No calculate was sent, and why.
    CalculateSkipped(CalculateSkip),
}

/// The forms [`TrustKeySession::probe_auth_forms`] found accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeReport {
    /// The forms accepted on list-begin.
    pub list: Vec<AuthMessageForm>,
    /// The forms accepted on calculate; `None` when none was sent.
    pub calculate: Option<Vec<AuthMessageForm>>,
}

/// An open TrustKey OTP session on one B210H.
pub struct TrustKeySession<T: CtapTransport = CtapHidDevice> {
    dev: T,
    info: AuthenticatorInfo,
    /// Set by [`Self::unlock`]; every OTP command needs it.
    token: Option<PinUvAuthToken>,
}

impl TrustKeySession<CtapHidDevice> {
    /// Open the FIDO HID interface at `path` (CTAPHID INIT), then
    /// [`Self::with_transport`]. Exchanges get the time the Feitian HID path
    /// allows, which is longer than the CTAP layer's default.
    pub fn open(path: &Path) -> Result<Self, TrustKeyError> {
        let (mut dev, _) =
            CtapHidDevice::open(path).map_err(|e| TrustKeyError::Hid(e.to_string()))?;
        dev.set_timeout(crate::feitianotp::HID_EXCHANGE_TIMEOUT);
        Self::with_transport(dev)
    }
}

impl<T: CtapTransport> TrustKeySession<T> {
    /// Read getInfo over `dev` and keep the session only for a key that
    /// reports the B210H's AAGUID ([`TrustKeyError::NotB210H`] otherwise).
    /// getInfo is the only command sent.
    pub fn with_transport(mut dev: T) -> Result<Self, TrustKeyError> {
        let info = keyroost_ctap::get_info(&mut dev)?;
        if !tk::is_b210h_aaguid(&info.aaguid) {
            return Err(TrustKeyError::NotB210H);
        }
        Ok(Self {
            dev,
            info,
            token: None,
        })
    }

    /// The getInfo the session was opened with.
    pub fn info(&self) -> &AuthenticatorInfo {
        &self.info
    }

    /// The firmware version (`0xBE {1: 1}`, no PIN).
    pub fn firmware_version(&mut self) -> Result<String, TrustKeyError> {
        let resp = self
            .dev
            .transact(CTAPHID_CBOR, &tk::info_request(InfoField::FirmwareVersion))?;
        Ok(tk::parse_firmware_version(&resp)?)
    }

    /// The key's own serial (`0xBE {1: 2}`, no PIN).
    pub fn serial(&mut self) -> Result<String, TrustKeyError> {
        let resp = self
            .dev
            .transact(CTAPHID_CBOR, &tk::info_request(InfoField::Serial))?;
        Ok(tk::parse_serial(&resp)?)
    }

    /// Get a PIN token with `pin` (legacy getPinToken). A key whose getInfo
    /// says no PIN is set is [`TrustKeyError::NoPin`], with nothing sent.
    pub fn unlock(&mut self, pin: &str) -> Result<(), TrustKeyError> {
        if self.info.option("clientPin") != Some(true) {
            return Err(TrustKeyError::NoPin);
        }
        self.token = Some(client_pin::get_pin_token(&mut self.dev, pin)?);
        Ok(())
    }

    /// The hidden signature probe (`keyroostctl trustkey probe`): which
    /// pinUvAuthParam input does this key accept, for a request with empty
    /// params and for one with params?
    ///
    /// 1. A control: a fresh PIN token signs the key's own credential
    ///    management getCredsMetadata (the preview `0x41` on a B210H), whose
    ///    signature is the standard one; its answer is only told apart as
    ///    accepted or refused, never read (it holds a passkey count).
    /// 2. For each [`AuthMessageForm`], a fresh PIN token signs one `0xBF`
    ///    list-begin (empty params) with that form.
    /// 3. With the first form list-begin accepted, one fresh token lists the
    ///    accounts (list-begin, then list-next) until the first TOTP account.
    ///    Only its slot is kept; names are never reported.
    /// 4. For each form, a fresh PIN token signs one calculate for that slot
    ///    at `unix_time`, the params `trustkey code` sends. The code in the
    ///    answer is wiped unread. With no accepted list form, no account or
    ///    no TOTP account (a calculate may move an HOTP counter), no
    ///    calculate is sent ([`ProbeStep::CalculateSkipped`]).
    ///
    /// Every step goes to `report` as it is answered. A candidate answered
    /// neither `0x00` nor `0x33` is [`ProbeOutcome::Stopped`]: no further
    /// form of that request is sent. A PIN the key refuses stops the probe
    /// at that getPinToken, with its error. Nothing is written. Each token
    /// is wiped when its step is done.
    pub fn probe_auth_forms(
        &mut self,
        pin: &str,
        unix_time: u64,
        report: impl FnMut(ProbeStep),
    ) -> Result<ProbeReport, TrustKeyError> {
        self.probe_with(|dev| client_pin::get_pin_token(dev, pin), unix_time, report)
    }

    /// [`Self::probe_auth_forms`] with the token source given.
    fn probe_with(
        &mut self,
        mut fresh_token: impl FnMut(&mut T) -> Result<PinUvAuthToken, CtapError>,
        unix_time: u64,
        mut report: impl FnMut(ProbeStep),
    ) -> Result<ProbeReport, TrustKeyError> {
        if self.info.option("clientPin") != Some(true) {
            return Err(TrustKeyError::NoPin);
        }
        let token = fresh_token(&mut self.dev)?;
        let control = match CredentialManager::new(&mut self.dev, token, &self.info)?.metadata() {
            // Dropped unread: it holds the passkey count.
            Ok(_) => ProbeOutcome::Accepted,
            Err(CtapError::StatusCode(status)) => ProbeOutcome::Refused(status),
            Err(e) => return Err(e.into()),
        };
        report(ProbeStep::Control(control));

        let list_params = tk::list_params();
        let list = self.probe_forms(
            &mut fresh_token,
            SubCommand::ListBegin,
            &list_params,
            |form, outcome| report(ProbeStep::List(form, outcome)),
        )?;

        let slot = match list.first() {
            None => Err(CalculateSkip::NoListForm),
            Some(&form) => {
                let token = fresh_token(&mut self.dev)?;
                self.probe_first_totp_slot(&token, form)?
            }
        };
        let slot = match slot {
            Ok(slot) => slot,
            Err(skip) => {
                report(ProbeStep::CalculateSkipped(skip));
                return Ok(ProbeReport {
                    list,
                    calculate: None,
                });
            }
        };

        let calculate = self.probe_forms(
            &mut fresh_token,
            SubCommand::Calculate,
            &tk::calculate_params(slot, unix_time),
            |form, outcome| report(ProbeStep::Calculate(form, outcome)),
        )?;
        Ok(ProbeReport {
            list,
            calculate: Some(calculate),
        })
    }

    /// `sub` with `params`, once per [`AuthMessageForm`], each signed with a
    /// fresh token; each outcome goes to `report`. The answers are wiped
    /// unread. Returns the accepted forms; stops at a status that is neither
    /// `0x00` nor `0x33`.
    fn probe_forms(
        &mut self,
        fresh_token: &mut impl FnMut(&mut T) -> Result<PinUvAuthToken, CtapError>,
        sub: SubCommand,
        params: &Value,
        mut report: impl FnMut(AuthMessageForm, ProbeOutcome),
    ) -> Result<Vec<AuthMessageForm>, TrustKeyError> {
        let mut accepted = Vec::new();
        for form in AuthMessageForm::ALL {
            let token = fresh_token(&mut self.dev)?;
            // The answer names an account or holds a code: wiped, never read.
            let resp = self.probe_exchange(&token, form, sub, params)?;
            drop(token);
            let outcome = match resp[0] {
                0x00 => ProbeOutcome::Accepted,
                PIN_AUTH_INVALID => ProbeOutcome::Refused(PIN_AUTH_INVALID),
                other => ProbeOutcome::Stopped(other),
            };
            report(form, outcome);
            match outcome {
                ProbeOutcome::Accepted => accepted.push(form),
                ProbeOutcome::Refused(_) => {}
                ProbeOutcome::Stopped(_) => break,
            }
        }
        Ok(accepted)
    }

    /// The slot of the first TOTP account, read with `token` over `form`:
    /// list-begin, then list-next until one is found (as [`Self::list`]
    /// walks, with one token). Names are dropped unreported.
    fn probe_first_totp_slot(
        &mut self,
        token: &PinUvAuthToken,
        form: AuthMessageForm,
    ) -> Result<Result<u8, CalculateSkip>, TrustKeyError> {
        let params = tk::list_params();
        let resp = self.probe_exchange(token, form, SubCommand::ListBegin, &params)?;
        let page = tk::parse_list_begin(&resp)?;
        let mut account = match page.account {
            None => return Ok(Err(CalculateSkip::NoAccount)),
            Some(a) => a,
        };
        let mut seen = 1;
        loop {
            if account.kind == OtpKind::Totp {
                return Ok(Ok(account.slot));
            }
            if seen >= page.total {
                return Ok(Err(CalculateSkip::NoTotpAccount));
            }
            let resp = self.probe_exchange(token, form, SubCommand::ListNext, &params)?;
            account = tk::parse_list_next(&resp)?;
            seen += 1;
        }
    }

    /// One probe exchange: `sub` with `params`, signed with `token` over
    /// `form`'s input. Returns the answer (wiped on drop), which has a
    /// status byte; leaves a trace note with that status, or with why there
    /// is none.
    fn probe_exchange(
        &mut self,
        token: &PinUvAuthToken,
        form: AuthMessageForm,
        sub: SubCommand,
        params: &Value,
    ) -> Result<Zeroizing<Vec<u8>>, TrustKeyError> {
        let message = Zeroizing::new(tk::auth_message_candidate(form, sub, Some(params)));
        let mac = Zeroizing::new(token.authenticate(&message));
        let request = Zeroizing::new(tk::otp_request(sub, Some(params), &mac));
        let resp = match self.dev.transact(CTAPHID_CBOR, &request) {
            Ok(resp) => Zeroizing::new(resp),
            Err(e) => {
                keyroost_ctap::hid::trace_line(|| {
                    otp_trace_note_without_status(sub, form.label(), &e.to_string())
                });
                return Err(e.into());
            }
        };
        let Some(&status) = resp.first() else {
            keyroost_ctap::hid::trace_line(|| {
                otp_trace_note_without_status(sub, form.label(), "empty answer")
            });
            return Err(CtapError::EmptyResponse.into());
        };
        keyroost_ctap::hid::trace_line(|| otp_trace_note(sub, form.label(), status));
        Ok(resp)
    }

    /// Use `token` as the session's PIN token (this crate's tests).
    #[cfg(test)]
    pub(crate) fn unlock_with_token(&mut self, token: PinUvAuthToken) {
        self.token = Some(token);
    }

    /// Every account on the key: list-begin, then one list-next for each
    /// further account it claims. A count past the slot range is refused by
    /// the parser, so at most [`tk::MAX_ACCOUNTS`] requests are sent.
    pub fn list(&mut self) -> Result<TrustKeyListing, TrustKeyError> {
        let resp = self.dispatch(SubCommand::ListBegin, Some(tk::list_params()))?;
        let page = tk::parse_list_begin(&resp)?;
        let mut accounts: Vec<Account> = page.account.into_iter().collect();
        for _ in 1..page.total {
            let resp = self.dispatch(SubCommand::ListNext, Some(tk::list_params()))?;
            accounts.push(tk::parse_list_next(&resp)?);
        }
        Ok(TrustKeyListing {
            accounts,
            capacity: page.capacity,
        })
    }

    /// Add `account` (sub 4). The seed goes to the key inside the add
    /// command.
    pub fn add(&mut self, account: &NewAccount<'_>) -> Result<(), TrustKeyError> {
        let params = tk::add_params(account)?;
        let resp = self.dispatch(SubCommand::Add, Some(params))?;
        Ok(tk::parse_status_only(&resp)?)
    }

    /// Delete the account in `slot` (sub 3).
    pub fn delete(&mut self, slot: u8) -> Result<(), TrustKeyError> {
        let resp = self.dispatch(SubCommand::Delete, Some(tk::delete_params(slot)))?;
        Ok(tk::parse_status_only(&resp)?)
    }

    /// The code of the account in `slot` for `unix_time` (sub 8), padded to
    /// `digits`. The caller picks the time: it needs that same time for the
    /// code's window.
    pub fn calculate_at(
        &mut self,
        slot: u8,
        unix_time: u64,
        digits: u8,
    ) -> Result<String, TrustKeyError> {
        let resp = self.dispatch(
            SubCommand::Calculate,
            Some(tk::calculate_params(slot, unix_time)),
        )?;
        Ok(tk::parse_calculate(&resp, digits)?)
    }

    /// Configure Touch's assignments (sub 6).
    pub fn touch(&mut self) -> Result<TouchAssignments, TrustKeyError> {
        let resp = self.dispatch(SubCommand::GetTouch, None)?;
        Ok(tk::parse_touch(&resp)?)
    }

    /// Set (`Some(slot)`) or clear (`None`) the account the key types on a
    /// short touch. Reads the assignments first: when the second one is set
    /// ([`TrustKeyError::UnknownTouchSetting`]), nothing is written, since
    /// the write would clear it. Whether `slot` holds an HOTP account is the
    /// caller's to check (it holds the listing).
    pub fn set_short_touch(&mut self, slot: Option<u8>) -> Result<(), TrustKeyError> {
        if let Some(other) = self.touch()?.key6_unknown {
            return Err(TrustKeyError::UnknownTouchSetting { slot: other });
        }
        let resp = self.dispatch(SubCommand::SetTouch, Some(tk::set_touch_params(slot)))?;
        Ok(tk::parse_status_only(&resp)?)
    }

    /// Send one `0xBF` subcommand with its pinUvAuthParam and return the
    /// raw answer (wiped on drop). The only caller of
    /// [`tk::auth_message`]. `params` (an add's carry the seed), the MAC
    /// input and the request are wiped once sent; a trace note gives the
    /// subcommand, the MAC-input form and the status byte, never the bytes.
    fn dispatch(
        &mut self,
        sub: SubCommand,
        mut params: Option<Value>,
    ) -> Result<Zeroizing<Vec<u8>>, TrustKeyError> {
        let form = tk::auth_form(params.as_ref()).label();
        let sent = self.send(sub, params.as_ref());
        if let Some(p) = &mut params {
            wipe(p);
        }
        // One note per exchange, whatever came back: a refused signature's
        // `--debug` line names the input form it was computed over.
        let resp = match sent {
            Ok(resp) => resp,
            // Refused before anything was sent: no exchange to note.
            Err(TrustKeyError::Locked) => return Err(TrustKeyError::Locked),
            Err(e) => {
                keyroost_ctap::hid::trace_line(|| {
                    otp_trace_note_without_status(sub, form, &e.to_string())
                });
                return Err(e);
            }
        };
        match resp.first() {
            Some(&status) => {
                keyroost_ctap::hid::trace_line(|| otp_trace_note(sub, form, status));
                if status == PIN_AUTH_INVALID {
                    return Err(TrustKeyError::AuthRejected);
                }
            }
            None => keyroost_ctap::hid::trace_line(|| {
                otp_trace_note_without_status(sub, form, "empty answer")
            }),
        }
        Ok(resp)
    }

    fn send(
        &mut self,
        sub: SubCommand,
        params: Option<&Value>,
    ) -> Result<Zeroizing<Vec<u8>>, TrustKeyError> {
        let token = self.token.as_ref().ok_or(TrustKeyError::Locked)?;
        let message = Zeroizing::new(tk::auth_message(sub, params));
        let mac = token.authenticate(&message);
        let request = Zeroizing::new(tk::otp_request(sub, params, &mac));
        Ok(Zeroizing::new(self.dev.transact(CTAPHID_CBOR, &request)?))
    }
}

/// The trace line for one `0xBF` exchange: the subcommand, the MAC-input
/// form (`form`, a [`AuthMessageForm::label`]) and the status byte. Nothing
/// the key holds.
pub(crate) fn otp_trace_note(sub: SubCommand, form: &str, status: u8) -> String {
    format_line(
        Dir::Note,
        "trustkey",
        &format!("otp {} auth {form} -> status 0x{status:02x}", sub.label()),
    )
}

/// [`otp_trace_note`] for an exchange that returned no status byte: an
/// empty answer, or a transport error (`why`).
pub(crate) fn otp_trace_note_without_status(sub: SubCommand, form: &str, why: &str) -> String {
    format_line(
        Dir::Note,
        "trustkey",
        &format!("otp {} auth {form} -> no status ({why})", sub.label()),
    )
}

/// Wipe the byte and text strings in a request's params: an add's carry the
/// seed and the account name.
fn wipe(v: &mut Value) {
    match v {
        Value::Bytes(b) => b.zeroize(),
        Value::Text(t) => t.zeroize(),
        Value::Array(items) => items.iter_mut().for_each(wipe),
        Value::Map(entries) => entries.iter_mut().for_each(|(k, v)| {
            wipe(k);
            wipe(v);
        }),
        Value::UInt(_) | Value::NInt(_) | Value::Bool(_) | Value::Null => {}
    }
}

/// The captured B210H getInfo answer (status byte first), for the tests
/// here and in the import adapter's.
#[cfg(test)]
pub(crate) const B210H_GET_INFO_HEX: &str = "00a90183665532465f5632684649444f5f325f306c4649444f5f325f315f50524502826b6372656450726f746563746b686d61632d7365637265740350361a308202784583a16f72a527f973e404a762726bf5627570f5627576f564706c6174f469636c69656e7450696ef57563726564656e7469616c4d676d7450726576696577f5781b75736572566572696669636174696f6e4d676d7450726576696577f50519080006810107060818c0098163757362";

#[cfg(test)]
mod tests {
    use super::*;
    use keyroost_ctap::client_pin::PinUvAuthToken;
    use keyroost_ctap::trustkey::SubCommand;
    use keyroost_ctap::CtapError;
    use std::collections::VecDeque;

    /// Hex to bytes; whitespace is skipped so a request can show its MAC apart.
    fn h(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        digits
            .chunks(2)
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect()
    }

    // From the issue #314 captures (keyroost-ctap's trustkey tests carry the
    // full set). The serial answer is synthetic.
    const GET_INFO: &str = super::B210H_GET_INFO_HEX;
    const INFO_VER_REQ: &str = "bea10101";
    const INFO_VER_RESP: &str = "00a1016a3230322e32312e313337";
    const INFO_SER_REQ: &str = "bea10102";
    const INFO_SER_RESP: &str = "00a10252544b54455354303030303030303030303432";
    const LIST_BEGIN: &str = "bfa40301010102a00450 7d489041b1d2f14a9ec00dccd624f575";
    const LIST_NEXT: &str = "bfa40301010202a00450 99d960ce81f982c3a403f59530bd59e0";
    const BEGIN_TWO: &str = "00a301a601000269544f545020546573740302040105181e06060202031832";
    const NEXT_HOTP: &str = "00a101a601010269484f545020546573740301040105181e0606";
    const CALC_HOTP: &str =
        "bfa40301010802a30101081a6b17adbc090a0450 d935645d6b5349b775a8b36577fc909c";
    const CALC_HOTP_R: &str = "00a1041a00045088";
    const STATUS_OK: &str = "00";
    const TOUCH_SET_1: &str = "bfa40301010702a20b010c200450 5f43c1a29988940df3cfed08e53c32d1";
    const TOUCH_CLEAR: &str = "bfa40301010702a20b200c200450 247aaa82a0215b738dfb67e2ca782737";
    const TOUCH_GET: &str = "bfa3030101060450 944c9a7e85ebc97a01f60930ca80f954";
    const TOUCH_GET_R0: &str = "00a205200620";
    const TOUCH_GET_R1: &str = "00a205010620";

    fn token() -> PinUvAuthToken {
        PinUvAuthToken {
            protocol: 1,
            token: vec![7; 32],
        }
    }

    /// Answers the scripted responses in order and records each request
    /// payload. Every request must be a `CTAPHID_CBOR` message.
    struct Script {
        answers: VecDeque<Vec<u8>>,
        sent: std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>,
    }

    impl CtapTransport for Script {
        fn transact(&mut self, cmd: u8, payload: &[u8]) -> Result<Vec<u8>, CtapError> {
            assert_eq!(cmd, keyroost_ctap::hid::CTAPHID_CBOR);
            self.sent.borrow_mut().push(payload.to_vec());
            self.answers
                .pop_front()
                .ok_or(CtapError::Transport("script ran out".into()))
        }
    }

    /// Run `f` over a script answering getInfo with `GET_INFO` (unless the
    /// first answer is given), then `answers`; return its result and every
    /// request sent.
    fn run<R>(answers: Vec<Vec<u8>>, f: impl FnOnce(Script) -> R) -> (R, Vec<Vec<u8>>) {
        let sent = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let script = Script {
            answers: answers.into(),
            sent: sent.clone(),
        };
        let r = f(script);
        let sent = sent.borrow().clone();
        (r, sent)
    }

    /// A session opened on `GET_INFO` and unlocked with [`token`], then run
    /// against `answers`.
    fn unlocked<R>(
        answers: &[&str],
        f: impl FnOnce(&mut TrustKeySession<Script>) -> R,
    ) -> (R, Vec<Vec<u8>>) {
        let mut all = vec![h(GET_INFO)];
        all.extend(answers.iter().map(|a| h(a)));
        run(all, |d| {
            let mut s = TrustKeySession::with_transport(d).expect("a B210H");
            s.unlock_with_token(token());
            f(&mut s)
        })
    }

    #[test]
    fn open_refuses_a_key_whose_aaguid_is_not_the_b210h() {
        let mut other = h(GET_INFO);
        // GET_INFO[61..77] is the AAGUID.
        assert_eq!(other[61..77], keyroost_ctap::trustkey::AAGUID_B210H);
        other[61] ^= 1;
        let (r, sent) = run(vec![other], |d| {
            TrustKeySession::with_transport(d).map(|_| ())
        });
        assert!(matches!(r, Err(TrustKeyError::NotB210H)), "{r:?}");
        assert_eq!(sent, vec![vec![0x04]], "getInfo only");
    }

    #[test]
    fn info_reads_firmware_and_serial_without_a_pin() {
        let (r, sent) = run(vec![h(GET_INFO), h(INFO_VER_RESP), h(INFO_SER_RESP)], |d| {
            let mut s = TrustKeySession::with_transport(d)?;
            assert!(keyroost_ctap::trustkey::is_b210h_aaguid(&s.info().aaguid));
            Ok::<_, TrustKeyError>((s.firmware_version()?, s.serial()?))
        });
        let (fw, serial) = r.expect("both read");
        assert_eq!(fw, "202.21.137");
        assert_eq!(serial, "TKTEST000000000042");
        assert_eq!(sent, vec![vec![0x04], h(INFO_VER_REQ), h(INFO_SER_REQ)]);
    }

    #[test]
    fn otp_commands_need_the_pin_first() {
        let (r, sent) = run(vec![h(GET_INFO)], |d| {
            TrustKeySession::with_transport(d).and_then(|mut s| s.list())
        });
        assert!(matches!(r, Err(TrustKeyError::Locked)), "{r:?}");
        assert_eq!(sent, vec![vec![0x04]]);
    }

    #[test]
    fn no_pin_on_the_key_is_said_before_any_pin_traffic() {
        let mut no_pin = h(GET_INFO);
        // GET_INFO[107] is clientPin's value: f5 (true) on the captured key.
        assert_eq!(no_pin[107], 0xf5);
        no_pin[107] = 0xf4;
        let (r, sent) = run(vec![no_pin], |d| {
            TrustKeySession::with_transport(d).and_then(|mut s| s.unlock("1234"))
        });
        assert!(matches!(r, Err(TrustKeyError::NoPin)), "{r:?}");
        assert_eq!(sent, vec![vec![0x04]]);
    }

    #[test]
    fn list_walks_begin_then_next_for_each_account() {
        let (r, sent) = unlocked(&[BEGIN_TWO, NEXT_HOTP], |s| s.list());
        let listing = r.expect("listed");
        assert_eq!(listing.accounts.len(), 2);
        assert_eq!(
            listing.accounts.iter().map(|a| a.slot).collect::<Vec<_>>(),
            [0, 1]
        );
        assert_eq!(listing.capacity, Some(50));
        assert_eq!(sent.len(), 3);
        // bf a4 03 01 01 01 02 a0 04
        assert_eq!(sent[1][..9], h(LIST_BEGIN)[..9]);
        assert_eq!(sent[2][..9], h(LIST_NEXT)[..9]);
        // Signed over the subcommand alone, as a B210H accepted.
        assert_eq!(sent[1][10..], token().authenticate(&[0x01])[..]);
        assert_eq!(sent[2][10..], token().authenticate(&[0x02])[..]);
    }

    /// Non-empty params are signed over the subcommand, then the params'
    /// CBOR, as a B210H accepted for calculate.
    #[test]
    fn non_empty_params_are_signed_over_the_subcommand_and_params() {
        let (r, sent) = unlocked(&[STATUS_OK, CALC_HOTP_R], |s| {
            s.delete(0)?;
            s.calculate_at(1, 1_796_713_916, 6)
        });
        r.expect("deleted and calculated");
        let mac = |sub, params: Value| {
            token().authenticate(&tk::auth_message_candidate(
                tk::AuthMessageForm::SubParams,
                sub,
                Some(&params),
            ))
        };
        assert_eq!(
            sent[1][12..],
            mac(SubCommand::Delete, tk::delete_params(0))[..]
        );
        assert_eq!(
            sent[2][20..],
            mac(
                SubCommand::Calculate,
                tk::calculate_params(1, 1_796_713_916)
            )[..]
        );
    }

    #[test]
    fn list_of_an_empty_key_sends_no_next() {
        let (r, sent) = unlocked(&["00a20200031832"], |s| s.list());
        let listing = r.expect("listed");
        assert!(listing.accounts.is_empty());
        assert_eq!(listing.capacity, Some(50));
        assert_eq!(sent.len(), 2);
    }

    #[test]
    fn list_stops_when_a_next_answer_has_no_account() {
        let (r, sent) = unlocked(&[BEGIN_TWO, "00a0"], |s| s.list());
        assert!(
            matches!(
                r,
                Err(TrustKeyError::Ctap(CtapError::InvalidResponseShape(_)))
            ),
            "{r:?}"
        );
        assert_eq!(sent.len(), 3);
    }

    #[test]
    fn a_rejected_signature_is_auth_rejected_and_sends_nothing_more() {
        let (r, sent) = unlocked(&["33"], |s| s.list());
        let e = r.expect_err("rejected");
        assert!(matches!(e, TrustKeyError::AuthRejected), "{e:?}");
        assert!(e.to_string().contains("CTAP2_ERR_PIN_AUTH_INVALID"));
        assert_eq!(sent.len(), 2);
    }

    #[test]
    fn another_status_is_the_keys_status_code() {
        let (r, _) = unlocked(&["31"], |s| s.delete(0));
        assert!(
            matches!(r, Err(TrustKeyError::Ctap(CtapError::StatusCode(0x31)))),
            "{r:?}"
        );
    }

    #[test]
    fn calculate_sends_unix_time_and_pads_the_code() {
        let (r, sent) = unlocked(&[CALC_HOTP_R], |s| s.calculate_at(1, 1_796_713_916, 6));
        assert_eq!(r.expect("calculated"), "282760");
        assert_eq!(sent[1][..19], h(CALC_HOTP)[..19]);
    }

    #[test]
    fn add_and_delete_send_the_captured_shape() {
        use keyroost_ctap::trustkey::{NewAccount, OtpKind};
        let secret = h("48656c6c6f21deadbeef");
        let account = NewAccount {
            slot: 0,
            name: "TOTP Test",
            kind: OtpKind::Totp,
            digits: 6,
            secret: &secret,
        };
        let (r, sent) = unlocked(&[STATUS_OK, STATUS_OK], |s| {
            s.add(&account)?;
            s.delete(0)
        });
        r.expect("added and deleted");
        let add = h("bfa40301010402a701000269544f545020546573740302040105181e0606074a48656c6c6f21deadbeef0450");
        assert_eq!(sent[1][..add.len()], add[..]);
        // Signed over the subcommand, then the add params (seed included).
        assert_eq!(
            sent[1][add.len()..],
            token().authenticate(&h(
                "04a701000269544f545020546573740302040105181e0606074a48656c6c6f21deadbeef"
            ))[..]
        );
        assert_eq!(sent[2][..12], h("bfa40301010302a101000450")[..]);
    }

    #[test]
    fn short_touch_reads_then_writes_the_captured_shape() {
        let (r, sent) = unlocked(&[TOUCH_GET_R0, STATUS_OK], |s| s.set_short_touch(Some(1)));
        r.expect("set");
        assert_eq!(sent.len(), 3);
        // bf a3 03 01 01 06 04 50
        assert_eq!(sent[1][..8], h(TOUCH_GET)[..8]);
        // ... 02 a2 0b 01 0c 20 04 50
        assert_eq!(sent[2][..14], h(TOUCH_SET_1)[..14]);

        let (r, sent) = unlocked(&[TOUCH_GET_R1, STATUS_OK], |s| s.set_short_touch(None));
        r.expect("cleared");
        assert_eq!(sent[2][..14], h(TOUCH_CLEAR)[..14]);
    }

    #[test]
    fn touch_reads_the_assignments() {
        let (r, _) = unlocked(&[TOUCH_GET_R1], |s| s.touch());
        assert_eq!(r.expect("read").short_touch, Some(1));
    }

    #[test]
    fn a_second_touch_setting_blocks_any_touch_write() {
        let (r, sent) = unlocked(&["00a205200601"], |s| s.set_short_touch(Some(1)));
        assert!(
            matches!(r, Err(TrustKeyError::UnknownTouchSetting { slot: 1 })),
            "{r:?}"
        );
        assert_eq!(sent.len(), 2, "getInfo and sub 6 only");
    }

    #[test]
    fn the_trace_note_names_the_subcommand_form_and_status_only() {
        let line = otp_trace_note(SubCommand::Add, "sub", 0x33);
        assert!(line.contains("otp add auth sub -> status 0x33"), "{line}");
    }

    /// Run `f` on an unlocked session and return the trace lines it left.
    fn traced<R>(
        answers: &[&str],
        f: impl FnOnce(&mut TrustKeySession<Script>) -> R,
    ) -> (R, Vec<String>) {
        keyroost_proto::trace::begin();
        let (r, _) = unlocked(answers, f);
        let lines = keyroost_proto::trace::take().unwrap_or_default();
        let notes = lines
            .into_iter()
            .filter(|l| l.contains("trustkey") && l.contains(" otp "))
            .collect();
        (r, notes)
    }

    #[test]
    fn every_otp_exchange_leaves_one_note_with_its_status() {
        let (r, notes) = traced(&[BEGIN_TWO, NEXT_HOTP], |s| s.list());
        r.expect("listed");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(notes[0].contains("otp list-begin auth sub -> status 0x00"));
        assert!(notes[1].contains("otp list-next auth sub -> status 0x00"));
    }

    #[test]
    fn an_empty_answer_still_leaves_a_note() {
        let (r, notes) = traced(&[""], |s| s.list());
        assert!(
            matches!(r, Err(TrustKeyError::Ctap(CtapError::EmptyResponse))),
            "{r:?}"
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("otp list-begin auth sub -> no status (empty answer)"),
            "{}",
            notes[0]
        );
    }

    #[test]
    fn a_failed_exchange_still_leaves_a_note_naming_the_error() {
        // The script has no answer left: the transport fails.
        let (r, notes) = traced(&[], |s| s.delete(0));
        assert!(
            matches!(r, Err(TrustKeyError::Ctap(CtapError::Transport(_)))),
            "{r:?}"
        );
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("otp delete")
                && notes[0].contains("no status (")
                && notes[0].contains("script ran out"),
            "{}",
            notes[0]
        );
    }

    #[test]
    fn a_command_refused_before_any_exchange_leaves_no_note() {
        keyroost_proto::trace::begin();
        let (r, _) = run(vec![h(GET_INFO)], |d| {
            TrustKeySession::with_transport(d).and_then(|mut s| s.list())
        });
        let lines = keyroost_proto::trace::take().unwrap_or_default();
        assert!(matches!(r, Err(TrustKeyError::Locked)), "{r:?}");
        assert!(!lines.iter().any(|l| l.contains(" otp ")), "{lines:?}");
    }

    /// The Unix time the probe tests calculate at.
    const PROBE_TIME: u64 = 1_796_713_889;
    /// A list-begin answer whose first of two accounts is the HOTP one.
    const BEGIN_HOTP_FIRST: &str = "00a301a601010269484f545020546573740301040105181e06060202031832";
    /// A list-next answer: the TOTP account, slot 0.
    const NEXT_TOTP: &str = "00a101a601000269544f545020546573740302040105181e0606";
    /// A list-begin answer: one HOTP account only.
    const BEGIN_HOTP_ONLY: &str = "00a301a601010269484f545020546573740301040105181e06060201031832";
    const BEGIN_EMPTY: &str = "00a20200031832";
    const CALC_TOTP_R: &str = "00a1041a0007a789";

    /// Run the probe on a session opened on `GET_INFO`, each token
    /// [`token`] (nothing sent for it), against `answers`; return its
    /// result, its report and every request sent.
    #[allow(clippy::type_complexity)]
    fn probed(
        answers: &[&str],
    ) -> (
        Result<ProbeReport, TrustKeyError>,
        Vec<ProbeStep>,
        Vec<Vec<u8>>,
    ) {
        let mut all = vec![h(GET_INFO)];
        all.extend(answers.iter().map(|a| h(a)));
        let mut steps = Vec::new();
        let (r, sent) = run(all, |d| {
            let mut s = TrustKeySession::with_transport(d).expect("a B210H");
            s.probe_with(|_| Ok(token()), PROBE_TIME, |step| steps.push(step))
        });
        (r, steps, sent)
    }

    /// `sub` with `params` as the probe sends it, signed with [`token`] over
    /// `form`.
    fn probe_request(form: AuthMessageForm, sub: SubCommand, params: &Value) -> Vec<u8> {
        let mac = token().authenticate(&tk::auth_message_candidate(form, sub, Some(params)));
        tk::otp_request(sub, Some(params), &mac)
    }

    #[test]
    fn probe_tries_list_then_calculate_on_the_first_totp_account() {
        use AuthMessageForm as F;
        let (r, steps, sent) = probed(&[
            "00a201000205",   // control
            BEGIN_TWO,        // list-begin, b
            "33",             // list-begin, a
            BEGIN_HOTP_FIRST, // the walk: an HOTP account first...
            NEXT_TOTP,        // ...then the TOTP one, slot 0
            CALC_TOTP_R,      // calculate, b
            "33",             // calculate, a
        ]);
        assert_eq!(
            r.expect("probed"),
            ProbeReport {
                list: vec![F::SubOnly],
                calculate: Some(vec![F::SubOnly]),
            }
        );
        assert_eq!(
            steps,
            [
                ProbeStep::Control(ProbeOutcome::Accepted),
                ProbeStep::List(F::SubOnly, ProbeOutcome::Accepted),
                ProbeStep::List(F::SubParams, ProbeOutcome::Refused(0x33)),
                ProbeStep::Calculate(F::SubOnly, ProbeOutcome::Accepted),
                ProbeStep::Calculate(F::SubParams, ProbeOutcome::Refused(0x33)),
            ]
        );
        assert_eq!(sent.len(), 8);
        // The control: preview credential management getCredsMetadata,
        // standard signature over the subcommand byte.
        let mut control = h("41a3010103010450");
        control.extend(token().authenticate(&[0x01]));
        assert_eq!(sent[1], control);
        let list = tk::list_params();
        assert_eq!(
            sent[2],
            probe_request(F::SubOnly, SubCommand::ListBegin, &list)
        );
        assert_eq!(
            sent[3],
            probe_request(F::SubParams, SubCommand::ListBegin, &list)
        );
        // The walk, with the form list-begin accepted.
        assert_eq!(
            sent[4],
            probe_request(F::SubOnly, SubCommand::ListBegin, &list)
        );
        assert_eq!(
            sent[5],
            probe_request(F::SubOnly, SubCommand::ListNext, &list)
        );
        // Calculate for the TOTP account's slot, as `trustkey code` sends it.
        let calc = tk::calculate_params(0, PROBE_TIME);
        assert_eq!(
            sent[6],
            probe_request(F::SubOnly, SubCommand::Calculate, &calc)
        );
        assert_eq!(
            sent[7],
            probe_request(F::SubParams, SubCommand::Calculate, &calc)
        );
        assert_eq!(
            sent[7][..20],
            h("bfa40301010802a30100081a6b17ada1090a0450")[..]
        );
    }

    #[test]
    fn probe_sends_no_calculate_to_a_key_without_accounts() {
        let (r, steps, sent) = probed(&["00", BEGIN_EMPTY, "33", BEGIN_EMPTY]);
        assert_eq!(
            r.expect("probed"),
            ProbeReport {
                list: vec![AuthMessageForm::SubOnly],
                calculate: None,
            }
        );
        assert_eq!(
            steps.last(),
            Some(&ProbeStep::CalculateSkipped(CalculateSkip::NoAccount))
        );
        assert_eq!(sent.len(), 5, "getInfo, control, two list-begins, the walk");
    }

    #[test]
    fn probe_sends_no_calculate_when_every_account_is_hotp() {
        let (r, steps, sent) = probed(&["00", BEGIN_TWO, "33", BEGIN_HOTP_ONLY]);
        assert_eq!(r.expect("probed").calculate, None);
        assert_eq!(
            steps.last(),
            Some(&ProbeStep::CalculateSkipped(CalculateSkip::NoTotpAccount))
        );
        assert_eq!(sent.len(), 5);
        let (r, steps, sent) = probed(&["00", BEGIN_TWO, "33", BEGIN_HOTP_FIRST, NEXT_HOTP]);
        assert_eq!(r.expect("probed").calculate, None);
        assert_eq!(
            steps.last(),
            Some(&ProbeStep::CalculateSkipped(CalculateSkip::NoTotpAccount))
        );
        assert_eq!(sent.len(), 6, "the walk read both accounts");
    }

    #[test]
    fn probe_sends_no_calculate_when_no_list_form_is_accepted() {
        let (r, steps, sent) = probed(&["00", "33", "33"]);
        assert_eq!(
            r.expect("probed"),
            ProbeReport {
                list: vec![],
                calculate: None,
            }
        );
        assert_eq!(
            steps.last(),
            Some(&ProbeStep::CalculateSkipped(CalculateSkip::NoListForm))
        );
        assert_eq!(sent.len(), 4);
    }

    #[test]
    fn probe_stops_at_a_status_that_is_not_a_signature_refusal() {
        let (r, steps, sent) = probed(&["33", "34"]);
        assert_eq!(r.expect("probed").list, []);
        assert_eq!(
            steps,
            [
                ProbeStep::Control(ProbeOutcome::Refused(0x33)),
                ProbeStep::List(AuthMessageForm::SubOnly, ProbeOutcome::Stopped(0x34)),
                ProbeStep::CalculateSkipped(CalculateSkip::NoListForm),
            ]
        );
        assert_eq!(sent.len(), 3, "getInfo, control and one list-begin only");

        // The same on calculate: its second form is not sent.
        let (r, steps, sent) = probed(&["00", BEGIN_TWO, "33", BEGIN_TWO, "36"]);
        assert_eq!(r.expect("probed").calculate, Some(vec![]));
        assert_eq!(
            steps.last(),
            Some(&ProbeStep::Calculate(
                AuthMessageForm::SubOnly,
                ProbeOutcome::Stopped(0x36)
            ))
        );
        assert_eq!(sent.len(), 6);
    }

    #[test]
    fn probe_stops_when_a_token_is_refused() {
        let mut calls = 0;
        let (r, sent) = run(vec![h(GET_INFO), h("00")], |d| {
            let mut s = TrustKeySession::with_transport(d).expect("a B210H");
            s.probe_with(
                |_| {
                    calls += 1;
                    if calls == 1 {
                        Ok(token())
                    } else {
                        Err(CtapError::StatusCode(0x31))
                    }
                },
                PROBE_TIME,
                |_| {},
            )
        });
        assert!(
            matches!(r, Err(TrustKeyError::Ctap(CtapError::StatusCode(0x31)))),
            "{r:?}"
        );
        assert_eq!(sent.len(), 2, "getInfo and the control only");
    }

    #[test]
    fn probe_on_a_key_without_a_pin_sends_nothing() {
        let mut no_pin = h(GET_INFO);
        no_pin[107] = 0xf4;
        let (r, sent) = run(vec![no_pin], |d| {
            let mut s = TrustKeySession::with_transport(d).expect("a B210H");
            s.probe_with(
                |_| -> Result<PinUvAuthToken, CtapError> { panic!("a token") },
                PROBE_TIME,
                |_| {},
            )
        });
        assert!(matches!(r, Err(TrustKeyError::NoPin)), "{r:?}");
        assert_eq!(sent, vec![vec![0x04]]);
    }

    /// The notes name each exchange's subcommand, form and status, and
    /// nothing the key holds: no account name, no code.
    #[test]
    fn probe_notes_name_each_form_and_nothing_the_key_holds() {
        keyroost_proto::trace::begin();
        let (r, _, _) = probed(&[
            "00",
            BEGIN_TWO,
            "33",
            BEGIN_HOTP_FIRST,
            NEXT_TOTP,
            "33",
            CALC_TOTP_R,
        ]);
        let lines = keyroost_proto::trace::take().unwrap_or_default();
        assert_eq!(
            r.expect("probed").calculate,
            Some(vec![AuthMessageForm::SubParams])
        );
        let notes: Vec<_> = lines.iter().filter(|l| l.contains(" otp ")).collect();
        let want = [
            "otp list-begin auth sub -> status 0x00",
            "otp list-begin auth sub||cbor(params) -> status 0x33",
            "otp list-begin auth sub -> status 0x00",
            "otp list-next auth sub -> status 0x00",
            "otp calculate auth sub -> status 0x33",
            "otp calculate auth sub||cbor(params) -> status 0x00",
        ];
        assert_eq!(notes.len(), want.len(), "{notes:?}");
        for (note, want) in notes.iter().zip(want) {
            assert!(note.contains(want), "{note} / {want}");
        }
        for line in &lines {
            assert!(
                !line.contains("TOTP Test") && !line.contains("HOTP Test"),
                "{line}"
            );
            // The code (0x0007a789 = 501641) is never traced.
            assert!(
                !line.contains("501641") && !line.contains("07a789"),
                "{line}"
            );
        }
    }

    #[test]
    fn errors_read_as_the_brief_words_them() {
        assert_eq!(
            TrustKeyError::NoFreeSlot { capacity: 50 }.to_string(),
            "the key has no free account slot (50 in use)"
        );
        assert_eq!(
            TrustKeyError::UnknownTouchSetting { slot: 3 }.to_string(),
            "this key has a touch setting keyroost doesn't know yet (on slot 3, set in \
             TrustKey Manager); keyroost changes no touch setting so it isn't cleared"
        );
        assert_eq!(
            TrustKeyError::NotB210H.to_string(),
            "this key isn't a TrustKey B210H as keyroost knows it (its FIDO AAGUID \
             differs), so no TrustKey command was sent"
        );
        assert_eq!(
            TrustKeyError::from(CtapError::StatusCode(0x31)).to_string(),
            CtapError::StatusCode(0x31).to_string()
        );
    }
}
