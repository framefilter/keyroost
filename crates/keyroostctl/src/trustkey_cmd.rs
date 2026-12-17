//! `keyroostctl trustkey`: the OTP accounts on a TrustKey B210H.
//! `keyroost_transport::TrustKeySession` talks to the key over its FIDO USB
//! (HID) interface; this module reads the secrets, asks the questions and
//! prints.
//!
//! Every command but `info` needs the key's FIDO2 PIN. Each OTP exchange
//! writes its own `--debug` note (the subcommand, the signature's input form
//! and the key's status); nothing here adds a seed, a name or a code to it.

use std::error::Error;
use std::path::{Path, PathBuf};

use clap::Subcommand;
use keyroost_ctap::trustkey::{self as tk, Account, OtpKind, TouchAssignments};
use keyroost_import::entry::HashAlg;
use keyroost_import::plan::{
    limits, trustkey_account, trustkey_checked_name, trustkey_name, trustkey_refusal, Skip, Store,
};
use keyroost_resolve::{Caps, Device, Need};
use keyroost_transport::{
    CalculateSkip, ProbeOutcome, ProbeReport, ProbeStep, TrustKeyError, TrustKeyListing,
    TrustKeySession,
};
use zeroize::Zeroizing;

use crate::output::{emit_json, json_output};
use crate::prompt::{key_label, refuse_unaskable, RealTerm};
use crate::secrets::{SecretSource, Secrets, Source};
use crate::{
    json_out, sanitize_terminal, OathAlgoArg, OathTypeArg, SecretPair, SeedEncoding, FIDO_PIN,
};

/// `--pin` on every `trustkey` command that takes it. No final period, like
/// every help clap takes from a doc comment.
const PIN_HELP: &str = "The key's FIDO2 PIN: env:NAME reads that environment variable, stdin reads one line (hidden when typed at a terminal; second line after --seed or --file-password on stdin). With neither, a terminal asks";

/// Said after the error when the key refuses keyroost's signed request.
const AUTH_REJECTED_HINT: &str = "keyroost's signature for TrustKey requests was confirmed on one B210H; please repeat the step with `keyroostctl --debug trustkey …`, then run `keyroostctl --debug trustkey probe`, and share both outputs.";

/// `keyroostctl trustkey` subcommands.
#[derive(Subcommand)]
pub(crate) enum TrustKeyCmd {
    /// Show the key's firmware version and serial number (no PIN).
    Info,
    /// List the accounts stored on the key.
    List {
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
    },
    /// Print the current code for one account, identified by app and
    /// account.
    ///
    /// The code is printed alone on stdout. A TOTP code is followed on
    /// stderr by how long it is valid (`valid for 24s`).
    Code {
        /// Application/issuer name as stored (may be empty).
        #[arg(long, default_value = "")]
        app: String,
        /// Account name as stored (`--json` list output shows the app and the
        /// account apart, for a name that has a colon in it).
        #[arg(long)]
        account: String,
        /// The slot the account is in, as `trustkey list` shows it; only
        /// needed to tell apart two accounts with the same name.
        #[arg(long, short = 's')]
        slot: Option<u8>,
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
    },
    /// Add a TOTP or HOTP account to the key.
    ///
    /// The seed comes from an environment variable, stdin or, with neither,
    /// a hidden prompt — never argv; --encoding says how it is written
    /// (base32 unless --encoding hex). The key stores the account in its
    /// lowest free slot, named "app:account" (the account alone when there
    /// is no app). Only SHA-1, 6 to 8 digits and a 30-second period are
    /// confirmed on TrustKey keys so far; other choices are refused.
    Add {
        /// Application/issuer name (may be empty).
        #[arg(long, default_value = "")]
        app: String,
        /// Account name (the login at the service).
        #[arg(long)]
        account: String,
        /// Account type: time-based (TOTP) or counter-based (HOTP). An HOTP
        /// account starts its counter at 0.
        #[arg(long = "type", value_enum, default_value_t = OathTypeArg::Totp)]
        oath_type: OathTypeArg,
        /// The seed: env:NAME reads that environment variable, stdin reads
        /// one line (first line; hidden when typed at a terminal). With
        /// neither, a terminal asks.
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true)]
        seed: Option<SecretSource>,
        /// How --seed is written.
        #[arg(long, value_enum, default_value_t = SeedEncoding::Base32)]
        encoding: SeedEncoding,
        /// HMAC algorithm (only SHA-1 is confirmed on TrustKey keys so far).
        #[arg(long, value_enum, default_value_t = OathAlgoArg::Sha1)]
        algorithm: OathAlgoArg,
        /// OTP digit count (6, 7 or 8).
        #[arg(long, default_value_t = 6)]
        digits: u8,
        /// TOTP period in seconds (only 30 is confirmed on TrustKey keys so
        /// far). Ignored for HOTP.
        #[arg(long, default_value_t = 30)]
        period: u32,
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
    },
    /// Add every code in an authenticator export to the key.
    ///
    /// FILE is an Aegis export (plain or encrypted), a 2FAS export, a list of
    /// otpauth:// URIs, or a QR screenshot (including a Google Authenticator
    /// export). keyroost reads the key first and shows what each code becomes:
    /// codes already on the key with the same name are skipped unless
    /// --replace, and codes the key can't store are listed with the reason.
    /// Asks once before writing (`--yes` to skip); with --dry-run nothing is
    /// written.
    Import {
        /// The export to read.
        #[arg(long = "in", short = 'i', value_name = "FILE")]
        file: PathBuf,
        /// The password of an encrypted Aegis export: env:NAME or stdin
        /// (first line, before the PIN; hidden when typed at a terminal).
        /// With neither, a terminal asks when the file needs one.
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true)]
        file_password: Option<SecretSource>,
        /// Replace codes already on the key that have the same name. The old
        /// code is removed first; if adding the new one then fails, the old
        /// one is gone.
        #[arg(long)]
        replace: bool,
        /// Show what would be added, replaced or skipped; nothing is written.
        #[arg(long)]
        dry_run: bool,
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
        /// Confirm without asking (required when not run from a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Delete one account by app and account. Irreversible: asks first
    /// (`--yes` to skip).
    ///
    /// A name the key doesn't hold is refused before anything is changed;
    /// two accounts with the same name are told apart with --slot.
    Delete {
        /// Application/issuer name as stored (may be empty).
        #[arg(long, default_value = "")]
        app: String,
        /// Account name as stored (`--json` list output shows the app and the
        /// account apart, for a name that has a colon in it).
        #[arg(long)]
        account: String,
        /// The slot the account is in, as `trustkey list` shows it; only
        /// needed to tell apart two accounts with the same name.
        #[arg(long, short = 's')]
        slot: Option<u8>,
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
        /// Confirm without asking (required when not run from a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Set or clear the HOTP account the key types on a short touch.
    Button {
        #[command(subcommand)]
        cmd: TrustKeyButtonCmd,
    },
    /// Find the signature input the key accepts: a credential management
    /// control, then a read-only account list and a code calculation for
    /// the first TOTP account, each signed each candidate way.
    ///
    /// Each step gets a fresh PIN token. Prints accepted or refused per
    /// step, never the key's answers (no account name, no code). Nothing
    /// is written.
    #[command(hide = true)]
    Probe {
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
    },
}

/// `trustkey button`: TrustKey Manager's Configure Touch, short touch only.
#[derive(Subcommand)]
pub(crate) enum TrustKeyButtonCmd {
    /// Put an HOTP account on HOTP-on-touch: a short touch types its code
    /// (TrustKey Manager's Configure Touch). Asks first (`--yes` to skip).
    Set {
        /// Application/issuer name as stored (may be empty).
        #[arg(long, default_value = "")]
        app: String,
        /// Account name as stored (`--json` list output shows the app and the
        /// account apart, for a name that has a colon in it).
        #[arg(long)]
        account: String,
        /// The slot the account is in, as `trustkey list` shows it; only
        /// needed to tell apart two accounts with the same name.
        #[arg(long, short = 's')]
        slot: Option<u8>,
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
        /// Confirm without asking (required when not run from a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Clear HOTP-on-touch, so a short touch types no code. Asks first
    /// (`--yes` to skip).
    Clear {
        #[arg(long, value_name = "SOURCE", value_parser = crate::secrets::parse_source, allow_hyphen_values = true, help = PIN_HELP)]
        pin: Option<SecretSource>,
        /// Confirm without asking (required when not run from a terminal).
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

/// The two secrets of a `trustkey` command that reads two, in stdin line
/// order: `add` the seed, then the PIN; `import` the file password, then
/// the PIN.
pub(crate) fn trustkey_secret_pair(cmd: &TrustKeyCmd) -> Option<SecretPair<'_>> {
    Some(match cmd {
        TrustKeyCmd::Add {
            seed,
            pin,
            encoding,
            ..
        } => crate::secret_pair((crate::seed_spec(*encoding), seed), (&FIDO_PIN, pin)),
        TrustKeyCmd::Import {
            file_password, pin, ..
        } => crate::secret_pair((&crate::FILE_PASSWORD, file_password), (&FIDO_PIN, pin)),
        _ => return None,
    })
}

/// `keyroostctl trustkey`. `path` is the group's `--path`. When the key
/// refuses keyroost's signed request, the error is followed by the line
/// asking for the `trustkey probe` output ([`hint_for`]).
pub(crate) fn run_trustkey(path: Option<&Path>, cmd: &TrustKeyCmd) -> Result<(), Box<dyn Error>> {
    run(path, cmd).map_err(with_hint)
}

/// `e`, followed on its own line by [`hint_for`]'s line when it has one.
fn with_hint(e: Box<dyn Error>) -> Box<dyn Error> {
    match e.downcast_ref::<TrustKeyError>().and_then(hint_for) {
        Some(_) => followed_by_auth_hint(e),
        None => e,
    }
}

/// `e`, followed on its own line by the request for `trustkey probe`
/// output: for an error that comes from a refused signature but no longer
/// carries its type (an import's stop line).
pub(crate) fn followed_by_auth_hint(e: Box<dyn Error>) -> Box<dyn Error> {
    format!("{e}\n{AUTH_REJECTED_HINT}").into()
}

/// The line said after a TrustKey error, when there is one: only a refused
/// signature, which asks for the failing step's `--debug` trace and the
/// probe's output.
fn hint_for(e: &TrustKeyError) -> Option<&'static str> {
    matches!(e, TrustKeyError::AuthRejected).then_some(AUTH_REJECTED_HINT)
}

fn run(path: Option<&Path>, cmd: &TrustKeyCmd) -> Result<(), Box<dyn Error>> {
    match cmd {
        TrustKeyCmd::Info => {
            let dev = select(path)?;
            let mut session = open_on(&dev)?;
            // Display only: the key's own serial is never its identity here
            // (the USB serial is).
            let firmware = session.firmware_version().ok();
            let serial = session.serial().ok();
            if json_output() {
                return emit_json(&json_out::TrustKeyInfoJson { firmware, serial });
            }
            let shown = |v: Option<String>| {
                v.map(|v| sanitize_terminal(&v))
                    .unwrap_or_else(|| "(unavailable)".to_owned())
            };
            let rows = [("Firmware", shown(firmware)), ("Serial", shown(serial))];
            outln!("{}", crate::output::kv_block(&rows));
        }
        TrustKeyCmd::List { pin } => {
            let (dev, pin) = select_with_pin(path, pin.as_ref())?;
            let mut session = open_unlocked(&dev, &pin)?;
            let listing = session.list()?;
            // The accounts are shown even when the touch setting can't be
            // read; that read's error goes to stderr.
            let touch = match session.touch() {
                Ok(t) => Some(t),
                Err(e) => {
                    crate::output::warn(&format!(
                        "the touch setting couldn't be read: {}",
                        with_hint(e.into())
                    ));
                    None
                }
            };
            print_list(&listing, touch.as_ref())?;
        }
        TrustKeyCmd::Code {
            app,
            account,
            slot,
            pin,
        } => {
            let (dev, pin) = select_with_pin(path, pin.as_ref())?;
            let mut session = open_unlocked(&dev, &pin)?;
            let listing = session.list()?;
            let found = find_account(&listing, app, account, *slot)?;
            // The key computes the code for the time keyroost sends, with no
            // touch: a TOTP code's window starts from that time.
            let plan =
                (found.kind == OtpKind::Totp).then_some((u64::from(tk::CONFIRMED_PERIOD), false));
            let (code, window) = crate::read_otp_code(plan, crate::now_secs, |at| {
                Ok((session.calculate_at(found.slot, at, found.digits)?, plan))
            })?;
            crate::print_otp_code(
                &code,
                window,
                json_out::OtpCodeJson {
                    app: app.clone(),
                    account: account.clone(),
                    code: code.clone(),
                },
            )?;
        }
        TrustKeyCmd::Add {
            app,
            account,
            oath_type,
            encoding,
            algorithm,
            digits,
            period,
            ..
        } => {
            let kind = match oath_type {
                OathTypeArg::Totp => OtpKind::Totp,
                OathTypeArg::Hotp => OtpKind::Hotp,
            };
            // Every choice is checked before any key is looked at.
            let totp_period = (kind == OtpKind::Totp).then_some(*period);
            if let Some(refusal) = trustkey_refusal(hash_of(*algorithm), *digits, totp_period) {
                return Err(refusal.into());
            }
            let name =
                trustkey_checked_name(app, account).map_err(|s| s.reason(Store::TrustKeyOtp))?;
            let mut sec = Secrets::real();
            let pair = crate::pair_of(trustkey_secret_pair(cmd))?;
            pair.check(&sec)?;
            let dev = select(path)?;
            // The seed first (stdin line 1), the PIN second.
            let (seed_text, pin) = pair.read_first(&mut sec)?;
            let secret = crate::decode_seed(&seed_text.text()?, *encoding)?;
            let max = limits(Store::TrustKeyOtp).secret_max.unwrap_or(usize::MAX);
            if secret.len() > max {
                let len = secret.len();
                return Err(Skip::SecretLength { len, max }
                    .reason(Store::TrustKeyOtp)
                    .into());
            }
            let pin = pin.read(&mut sec)?.text()?;
            crate::prompt::reverify_if_asked(&dev, sec.prompted())?;
            let mut session = open_unlocked(&dev, &pin)?;
            let listing = session.list()?;
            if let Some(refusal) = add_refusal(&listing, app, account) {
                return Err(refusal.into());
            }
            let capacity = listing.capacity.unwrap_or(tk::SLOTS_SEEN);
            let slot = tk::first_free_slot(&listing.accounts, capacity)
                .ok_or(TrustKeyError::NoFreeSlot { capacity })?;
            session.add(&tk::NewAccount {
                slot,
                name: &name,
                kind,
                digits: *digits,
                secret: &secret,
            })?;
            outln!(
                "Added TrustKey OTP {} account {:?} (slot {slot}).",
                kind_str(kind),
                name
            );
        }
        TrustKeyCmd::Import {
            file,
            replace,
            dry_run,
            yes,
            ..
        } => {
            return crate::code_import::run_trustkey_import(
                path,
                file,
                crate::pair_of(trustkey_secret_pair(cmd))?,
                *replace,
                *dry_run,
                *yes,
            )
        }
        TrustKeyCmd::Delete {
            app,
            account,
            slot,
            pin,
            yes,
        } => {
            let label = trustkey_name(app, account);
            let action = format!("delete TrustKey OTP account {label:?}");
            let (dev, pin) = select_with_pin_asking(path, pin.as_ref(), *yes, &action)?;
            let mut session = open_unlocked(&dev, &pin)?;
            // The key is read before the question: a name it doesn't hold is
            // refused without asking, and the question says when the account
            // is on HOTP-on-touch. A touch setting that can't be read only
            // leaves that out.
            let listing = session.list()?;
            let found = find_account(&listing, app, account, *slot)?;
            let on_touch = session
                .touch()
                .ok()
                .as_ref()
                .is_some_and(|t| is_on_touch(found, t));
            let key = key_label(&dev);
            crate::prompt::confirm_statement(
                &mut RealTerm,
                *yes,
                &delete_statement(&label, on_touch, &key),
                &action,
                &key,
            )?;
            session.delete(found.slot)?;
            outln!("Deleted TrustKey OTP account {label:?}.");
        }
        TrustKeyCmd::Button {
            cmd:
                TrustKeyButtonCmd::Set {
                    app,
                    account,
                    slot,
                    pin,
                    yes,
                },
        } => {
            let (dev, pin) =
                select_with_pin_asking(path, pin.as_ref(), *yes, "change HOTP-on-touch")?;
            let mut session = open_unlocked(&dev, &pin)?;
            let listing = session.list()?;
            let target = button_target(&listing, app, account, *slot)?;
            let label = shown_name(target);
            let touch = session.touch()?;
            if touch.short_touch == Some(target.slot) {
                outln!("Touch HOTP configured: {label:?} is typed on a short touch.");
                return Ok(());
            }
            if let Some(other) = touch.key6_unknown {
                return Err(TrustKeyError::UnknownTouchSetting { slot: other }.into());
            }
            let question = match touch.short_touch {
                None => format!("put {label:?} on HOTP-on-touch"),
                Some(old) => format!(
                    "replace HOTP-on-touch {:?} with {label:?}",
                    slot_name(&listing, old)
                ),
            };
            crate::prompt::confirm_on_held(&dev, *yes, &question)?;
            session.set_short_touch(Some(target.slot))?;
            outln!("Touch HOTP configured: {label:?} is typed on a short touch.");
        }
        TrustKeyCmd::Button {
            cmd: TrustKeyButtonCmd::Clear { pin, yes },
        } => {
            let (dev, pin) =
                select_with_pin_asking(path, pin.as_ref(), *yes, "change HOTP-on-touch")?;
            let mut session = open_unlocked(&dev, &pin)?;
            let touch = session.touch()?;
            let Some(old) = touch.short_touch else {
                outln!("HOTP-on-touch: (none)");
                return Ok(());
            };
            if let Some(other) = touch.key6_unknown {
                return Err(TrustKeyError::UnknownTouchSetting { slot: other }.into());
            }
            let listing = session.list()?;
            crate::prompt::confirm_on_held(
                &dev,
                *yes,
                &format!("clear HOTP-on-touch {:?}", slot_name(&listing, old)),
            )?;
            session.set_short_touch(None)?;
            outln!("Touch HOTP cleared.");
        }
        TrustKeyCmd::Probe { pin } => {
            let (dev, pin) = select_with_pin(path, pin.as_ref())?;
            let mut session = open_on(&dev)?;
            let report = session.probe_auth_forms(&pin, crate::now_secs(), |step| {
                outln!("{}", probe_line(step))
            })?;
            outln!("{}", probe_summary(&report));
        }
    }
    Ok(())
}

/// One `trustkey probe` line: the step and what the key answered. Never
/// an account name or a code: the steps carry neither.
fn probe_line(step: ProbeStep) -> String {
    let status = |s: u8| {
        keyroost_ctap::cmd::ctap_status_name(s)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("status 0x{s:02X}"))
    };
    let outcome = |o: ProbeOutcome| match o {
        ProbeOutcome::Accepted => "accepted".to_owned(),
        ProbeOutcome::Refused(s) => format!("refused ({})", status(s)),
        ProbeOutcome::Stopped(s) => format!(
            "answered {} (0x{s:02X}), not a signature refusal; stopped here",
            status(s)
        ),
    };
    let form = |f: tk::AuthMessageForm| format!("form {} ({})", f.letter(), f.describe());
    match step {
        ProbeStep::Control(o) => format!(
            "control (credential management, standard signature): {}",
            outcome(o)
        ),
        ProbeStep::List(f, o) => format!("list-begin, {}: {}", form(f), outcome(o)),
        ProbeStep::Calculate(f, o) => format!("calculate, {}: {}", form(f), outcome(o)),
        ProbeStep::CalculateSkipped(why) => format!(
            "calculate: not tried, {}",
            match why {
                CalculateSkip::NoListForm => "since no list-begin form was accepted",
                CalculateSkip::NoAccount => "since the key holds no account",
                CalculateSkip::NoTotpAccount => {
                    "since the key holds no TOTP account (a calculate may move an HOTP \
                     counter); add a TOTP account and run this again"
                }
            }
        ),
    }
}

/// `trustkey probe`'s last line: the forms accepted for list-begin and for
/// calculate, by letter.
fn probe_summary(report: &ProbeReport) -> String {
    let letters = |forms: &[tk::AuthMessageForm]| {
        if forms.is_empty() {
            return "none".to_owned();
        }
        let letters: Vec<String> = forms.iter().map(|f| f.letter().to_string()).collect();
        letters.join(", ")
    };
    let calculate = match &report.calculate {
        Some(forms) => letters(forms),
        None => "not tried".to_owned(),
    };
    format!(
        "accepted: list-begin {}; calculate {calculate}",
        letters(&report.list)
    )
}

/// The B210H the command is for: `--path`, `-d`, or the one plugged in. A
/// `--path` that isn't a B210H is refused here, before any secret is read
/// ([`require_b210h`]).
pub(crate) fn select(path: Option<&Path>) -> Result<Device, Box<dyn Error>> {
    let dev = crate::target::select(Need::TrustKeyOtp, None, path)?;
    require_b210h(&dev)?;
    Ok(dev)
}

/// Open the key's FIDO HID interface. Nothing but getInfo is sent until it
/// reports the B210H's AAGUID.
pub(crate) fn open_on(dev: &Device) -> Result<TrustKeySession, Box<dyn Error>> {
    open_with(dev, |path| Ok(TrustKeySession::open(path)?))
}

/// [`open_on`] with the opener given. A row without
/// [`Caps::TRUSTKEY_OTP`] (USB 311F:4A2A) is refused before `open` is
/// called: `--path` hands over the row it names, or a stand-in for a path
/// the scan didn't find, without the USB-ID check `-d` makes, and the
/// AAGUID alone isn't enough to send a TrustKey request.
fn open_with<S>(
    dev: &Device,
    open: impl FnOnce(&Path) -> Result<S, Box<dyn Error>>,
) -> Result<S, Box<dyn Error>> {
    require_b210h(dev)?;
    let path = dev
        .hid_path
        .as_deref()
        .ok_or("internal error: a TrustKey OTP row with no USB HID path")?;
    open(path)
}

/// Refuse a row without [`Caps::TRUSTKEY_OTP`]: only a B210H by its USB
/// IDs is sent a TrustKey request.
fn require_b210h(dev: &Device) -> Result<(), &'static str> {
    if dev.caps.has(Caps::TRUSTKEY_OTP) {
        Ok(())
    } else {
        Err(NOT_A_B210H)
    }
}

/// [`require_b210h`]'s refusal of a key that isn't a B210H by its USB IDs.
const NOT_A_B210H: &str = "this key does not offer TrustKey OTP: it is not a TrustKey B210H \
                           (USB 311F:4A2A); no TrustKey request was sent";

/// [`open_on`], then a PIN token for `pin`.
pub(crate) fn open_unlocked(dev: &Device, pin: &str) -> Result<TrustKeySession, Box<dyn Error>> {
    let mut session = open_on(dev)?;
    session.unlock(pin)?;
    Ok(session)
}

/// The key and its PIN, for a command whose only secret is the PIN: its
/// source is checked before any key is looked at, the PIN read once the key
/// is chosen, and the key found again when a person typed it.
fn select_with_pin(
    path: Option<&Path>,
    pin: Option<&SecretSource>,
) -> Result<(Device, Zeroizing<String>), Box<dyn Error>> {
    let mut sec = Secrets::real();
    let src = Source::from_flag(pin);
    sec.check(&FIDO_PIN, src)?;
    let dev = select(path)?;
    let pin = sec.read(&FIDO_PIN, src)?;
    crate::prompt::reverify_if_asked(&dev, sec.prompted())?;
    Ok((dev, pin))
}

/// [`select_with_pin`] for a command that asks its question only after
/// reading the key: a script with no terminal and no `--yes` is refused
/// (named by `action`) before the PIN is used.
fn select_with_pin_asking(
    path: Option<&Path>,
    pin: Option<&SecretSource>,
    yes: bool,
    action: &str,
) -> Result<(Device, Zeroizing<String>), Box<dyn Error>> {
    let mut sec = Secrets::real();
    let src = Source::from_flag(pin);
    sec.check(&FIDO_PIN, src)?;
    let dev = select(path)?;
    refuse_unaskable(&RealTerm, yes, action, &key_label(&dev))?;
    let pin = sec.read(&FIDO_PIN, src)?;
    crate::prompt::reverify_if_asked(&dev, sec.prompted())?;
    Ok((dev, pin))
}

fn hash_of(a: OathAlgoArg) -> HashAlg {
    match a {
        OathAlgoArg::Sha1 => HashAlg::Sha1,
        OathAlgoArg::Sha256 => HashAlg::Sha256,
        OathAlgoArg::Sha512 => HashAlg::Sha512,
    }
}

/// "TOTP", "HOTP", or the number the key reported for another type.
fn kind_str(k: OtpKind) -> String {
    match k {
        OtpKind::Totp => "TOTP".to_owned(),
        OtpKind::Hotp => "HOTP".to_owned(),
        OtpKind::Other(n) => format!("type {n}"),
    }
}

/// `(human, json)` names of an account's algorithm: SHA-1 is the one known.
fn algo_strs(algorithm: u64) -> (String, Option<&'static str>) {
    if algorithm == tk::ALG_SHA1 {
        ("SHA1".to_owned(), Some("sha1"))
    } else {
        (format!("algorithm {algorithm}"), None)
    }
}

/// An account's name as the terminal shows it: escapes stripped.
fn shown_name(a: &Account) -> String {
    sanitize_terminal(&a.name)
}

/// The name of the account in `slot`, or the slot when the listing has none
/// there.
fn slot_name(l: &TrustKeyListing, slot: u8) -> String {
    l.accounts
        .iter()
        .find(|a| a.slot == slot)
        .map(shown_name)
        .unwrap_or_else(|| format!("slot {slot}"))
}

/// One `trustkey list` line, in the `feitian list` shape:
/// `GitHub:me  [TOTP/SHA1]  30s  (slot 0)`, with `  (HOTP-on-touch)` after
/// the account the key types on a short touch.
fn list_line(a: &Account, touch: &TouchAssignments) -> String {
    let mut line = format!(
        "{}  [{}/{}]",
        shown_name(a),
        kind_str(a.kind),
        algo_strs(a.algorithm).0
    );
    if let (OtpKind::Totp, Some(p)) = (a.kind, a.period) {
        line.push_str(&format!("  {p}s"));
    }
    line.push_str(&format!("  (slot {})", a.slot));
    match touch_word(a, touch) {
        "short-touch" => line.push_str("  (HOTP-on-touch)"),
        "unknown-setting" => line.push_str("  (touch setting unknown to keyroost)"),
        _ => {}
    }
    line
}

/// Whether `a` is the account the key types on a short touch.
fn is_on_touch(a: &Account, touch: &TouchAssignments) -> bool {
    touch.short_touch == Some(a.slot)
}

/// `trustkey delete`'s question, before " Continue? [y/N]": it says when the
/// account is on HOTP-on-touch. Nothing is cleared with it: what the key
/// does with that setting when its account goes is not known yet.
fn delete_statement(label: &str, on_touch: bool, key: &str) -> String {
    let mut s = format!("This deletes TrustKey OTP account {label:?} on {key}.");
    if on_touch {
        s.push_str(" It is on HOTP-on-touch.");
    }
    s
}

/// The JSON `hotp_on_touch` word for `a`: "short-touch" (the account the key
/// types on a short touch), "unknown-setting" (Configure Touch's other
/// assignment, which keyroost doesn't know), or "none".
fn touch_word(a: &Account, touch: &TouchAssignments) -> &'static str {
    if is_on_touch(a, touch) {
        "short-touch"
    } else if touch.key6_unknown == Some(a.slot) {
        "unknown-setting"
    } else {
        "none"
    }
}

/// `trustkey list`'s output. `touch` is `None` when the touch setting
/// couldn't be read: the accounts are listed without a touch marker, then
/// `HOTP-on-touch: (unavailable)` (in JSON, `hotp_on_touch` is `null`).
fn print_list(
    listing: &TrustKeyListing,
    touch: Option<&TouchAssignments>,
) -> Result<(), Box<dyn Error>> {
    if json_output() {
        let accounts = listing
            .accounts
            .iter()
            .map(|a| {
                let (app, account) = trustkey_account(&a.name);
                json_out::TrustKeyAccountJson {
                    name: a.name.clone(),
                    slot: a.slot,
                    app: app.to_owned(),
                    account: account.to_owned(),
                    oath_type: kind_str(a.kind),
                    algorithm: algo_strs(a.algorithm).1,
                    period: if a.kind == OtpKind::Hotp {
                        None
                    } else {
                        a.period
                    },
                    digits: a.digits,
                    hotp_on_touch: touch.map(|t| touch_word(a, t)),
                }
            })
            .collect();
        return emit_json(&json_out::AccountsJson { accounts });
    }
    for line in list_lines(listing, touch) {
        outln!("{line}");
    }
    Ok(())
}

/// `trustkey list`'s text lines (see [`print_list`]).
fn list_lines(listing: &TrustKeyListing, touch: Option<&TouchAssignments>) -> Vec<String> {
    let mut lines: Vec<String> = listing
        .accounts
        .iter()
        .map(|a| list_line(a, touch.unwrap_or(&TouchAssignments::default())))
        .collect();
    if lines.is_empty() {
        lines.push("(no TrustKey OTP accounts)".to_owned());
    }
    if touch.is_none() {
        lines.push("HOTP-on-touch: (unavailable)".to_owned());
    }
    lines
}

/// The account `--app` / `--account` names, narrowed by `--slot`. The name
/// on the key is matched whole: `app:account`, or the account alone with no
/// app (a name TrustKey Manager wrote, such as `TOTP Test`). Two accounts
/// with that name are refused and named by slot, never guessed between.
fn find_account<'a>(
    l: &'a TrustKeyListing,
    app: &str,
    account: &str,
    slot: Option<u8>,
) -> Result<&'a Account, String> {
    let label = trustkey_name(app, account);
    let found: Vec<&Account> = l
        .accounts
        .iter()
        .filter(|a| a.name == label && slot.is_none_or(|s| a.slot == s))
        .collect();
    match found[..] {
        [one] => Ok(one),
        [] => Err(format!(
            "no TrustKey OTP account {label:?} {}",
            match slot {
                Some(s) => format!("in slot {s}"),
                None => "on this key".to_owned(),
            }
        )),
        _ => {
            let slots = found
                .iter()
                .map(|a| a.slot.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            Err(format!(
                "{} TrustKey OTP accounts match {label:?} (slots {slots}); use --slot to pick one",
                found.len()
            ))
        }
    }
}

/// The account `trustkey button set` puts on HOTP-on-touch: found as
/// [`find_account`] finds it, and refused unless it is HOTP.
fn button_target<'a>(
    l: &'a TrustKeyListing,
    app: &str,
    account: &str,
    slot: Option<u8>,
) -> Result<&'a Account, String> {
    let a = find_account(l, app, account, slot)?;
    if a.kind != OtpKind::Hotp {
        return Err(format!(
            "HOTP-on-touch takes an HOTP account; {:?} is {}",
            shown_name(a),
            kind_str(a.kind)
        ));
    }
    Ok(a)
}

/// Why `trustkey add` refuses `app` / `account`: an account of that name is
/// already on the key. Says how to delete the old one.
fn add_refusal(l: &TrustKeyListing, app: &str, account: &str) -> Option<String> {
    let name = trustkey_name(app, account);
    l.accounts.iter().any(|a| a.name == name).then(|| {
        let app_flag = if app.is_empty() {
            String::new()
        } else {
            format!(" --app {app:?}")
        };
        format!(
            "an account {name:?} is already on the key; nothing was added (delete it first: \
             keyroostctl trustkey delete{app_flag} --account {account:?})"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(slot: u8, name: &str, kind: OtpKind) -> Account {
        Account {
            slot,
            name: name.to_owned(),
            kind,
            algorithm: tk::ALG_SHA1,
            period: Some(30),
            digits: 6,
        }
    }

    fn totp(slot: u8, name: &str) -> Account {
        account(slot, name, OtpKind::Totp)
    }

    fn hotp(slot: u8, name: &str) -> Account {
        account(slot, name, OtpKind::Hotp)
    }

    fn listing(accounts: Vec<Account>) -> TrustKeyListing {
        TrustKeyListing {
            accounts,
            capacity: Some(50),
        }
    }

    #[test]
    fn list_lines_match_the_feitian_shape() {
        let none = TouchAssignments::default();
        assert_eq!(
            list_line(&totp(0, "GitHub:me"), &none),
            "GitHub:me  [TOTP/SHA1]  30s  (slot 0)"
        );
        assert_eq!(
            list_line(&hotp(1, "HOTP Test"), &none),
            "HOTP Test  [HOTP/SHA1]  (slot 1)"
        );
        let on = TouchAssignments {
            short_touch: Some(1),
            key6_unknown: None,
        };
        assert_eq!(
            list_line(&hotp(1, "HOTP Test"), &on),
            "HOTP Test  [HOTP/SHA1]  (slot 1)  (HOTP-on-touch)"
        );
        let other = TouchAssignments {
            short_touch: None,
            key6_unknown: Some(1),
        };
        assert_eq!(
            list_line(&hotp(1, "HOTP Test"), &other),
            "HOTP Test  [HOTP/SHA1]  (slot 1)  (touch setting unknown to keyroost)"
        );
        assert_eq!(touch_word(&hotp(1, "x"), &on), "short-touch");
        assert_eq!(touch_word(&hotp(1, "x"), &other), "unknown-setting");
        assert_eq!(touch_word(&hotp(2, "x"), &on), "none");
    }

    #[test]
    fn list_shows_the_accounts_when_the_touch_setting_is_unread() {
        let l = listing(vec![hotp(1, "HOTP Test")]);
        let on = TouchAssignments {
            short_touch: Some(1),
            key6_unknown: None,
        };
        assert_eq!(
            list_lines(&l, Some(&on)),
            ["HOTP Test  [HOTP/SHA1]  (slot 1)  (HOTP-on-touch)"]
        );
        assert_eq!(
            list_lines(&l, None),
            [
                "HOTP Test  [HOTP/SHA1]  (slot 1)",
                "HOTP-on-touch: (unavailable)"
            ]
        );
        assert_eq!(
            list_lines(&listing(vec![]), Some(&on)),
            ["(no TrustKey OTP accounts)"]
        );
    }

    #[test]
    fn manager_written_names_list_and_match_as_accounts() {
        let l = listing(vec![
            totp(0, "TOTP Test"),
            totp(1, "GitHub:me"),
            totp(2, "\u{1b}[2Jx"),
            totp(3, "Bänk"),
        ]);
        let none = TouchAssignments::default();
        assert_eq!(find_account(&l, "", "TOTP Test", None).unwrap().slot, 0);
        assert_eq!(find_account(&l, "GitHub", "me", None).unwrap().slot, 1);
        assert!(!list_line(&l.accounts[2], &none).contains('\u{1b}'));
        // A non-ASCII name lists unchanged and is found as an account.
        assert_eq!(find_account(&l, "", "Bänk", None).unwrap().slot, 3);
        assert_eq!(
            list_line(&l.accounts[3], &none),
            "Bänk  [TOTP/SHA1]  30s  (slot 3)"
        );
    }

    #[test]
    fn duplicate_names_ask_for_the_slot() {
        let l = listing(vec![totp(0, "x"), totp(1, "x")]);
        let e = find_account(&l, "", "x", None).unwrap_err();
        assert!(e.contains("use --slot"), "{e}");
        assert!(e.contains("slots 0, 1"), "{e}");
        assert_eq!(find_account(&l, "", "x", Some(1)).unwrap().slot, 1);
        assert_eq!(
            find_account(&listing(vec![]), "", "x", None).unwrap_err(),
            "no TrustKey OTP account \"x\" on this key"
        );
        assert_eq!(
            find_account(&l, "", "x", Some(4)).unwrap_err(),
            "no TrustKey OTP account \"x\" in slot 4"
        );
    }

    #[test]
    fn button_set_takes_only_an_hotp_account() {
        let l = listing(vec![totp(0, "GitHub:me"), hotp(1, "HOTP Test")]);
        // A pure check on the listing: nothing reaches the key before it.
        let e = button_target(&l, "GitHub", "me", None).unwrap_err();
        assert!(e.contains("is TOTP"), "{e}");
        assert_eq!(
            e,
            "HOTP-on-touch takes an HOTP account; \"GitHub:me\" is TOTP"
        );
        assert_eq!(button_target(&l, "", "HOTP Test", None).unwrap().slot, 1);
    }

    /// A row as `--path` hands it over: `caps` and an HID path.
    fn path_row(caps: Caps, model: &str) -> Device {
        Device {
            id: "path:/dev/hidraw9".into(),
            name: None,
            vendor: String::new(),
            model: model.into(),
            serial: String::new(),
            transport: String::new(),
            firmware: String::new(),
            caps,
            unverified: Caps::default(),
            kind: keyroost_resolve::DeviceKind::Key,
            hid_path: Some(PathBuf::from("/dev/hidraw9")),
            reader: None,
            hid_serial: None,
            former_serial: None,
            naming: Default::default(),
            smart_card_unlisted: false,
            key_serial: None,
        }
    }

    /// `--path` skips the USB-ID check `-d` makes: a detected key that isn't
    /// a B210H (another PID, same AAGUID) and a path the scan didn't find
    /// are both refused before the key is opened, so no 0xBE / 0xBF can be
    /// sent to them.
    #[test]
    fn a_path_that_is_not_a_b210h_is_never_opened() {
        let mut fido = Caps::default();
        fido.insert(Caps::FIDO2);
        for row in [
            path_row(fido, "eFA500"),
            path_row(Caps::default(), "key not detected"),
        ] {
            assert_eq!(require_b210h(&row), Err(NOT_A_B210H));
            let r = open_with(&row, |_| -> Result<(), Box<dyn Error>> {
                panic!("opened a key without TRUSTKEY_OTP")
            });
            assert_eq!(r.unwrap_err().to_string(), NOT_A_B210H);
        }
        let mut b210h = Caps::default();
        b210h.insert(Caps::FIDO2);
        b210h.insert(Caps::TRUSTKEY_OTP);
        let row = path_row(b210h, "B210H");
        assert_eq!(require_b210h(&row), Ok(()));
        let opened = open_with(&row, |p| Ok(p.to_path_buf())).expect("opened");
        assert_eq!(opened, PathBuf::from("/dev/hidraw9"));
    }

    /// The delete question says when the account is on HOTP-on-touch, and
    /// only then.
    #[test]
    fn delete_question_names_hotp_on_touch() {
        let a = hotp(3, "Bank:me");
        let on = TouchAssignments {
            short_touch: Some(3),
            ..TouchAssignments::default()
        };
        let other = TouchAssignments {
            short_touch: Some(4),
            ..TouchAssignments::default()
        };
        assert!(is_on_touch(&a, &on));
        assert!(!is_on_touch(&a, &other));
        assert!(!is_on_touch(&a, &TouchAssignments::default()));
        assert_eq!(
            delete_statement("Bank:me", true, "B210H"),
            "This deletes TrustKey OTP account \"Bank:me\" on B210H. It is on HOTP-on-touch."
        );
        assert_eq!(
            delete_statement("Bank:me", false, "B210H"),
            "This deletes TrustKey OTP account \"Bank:me\" on B210H."
        );
    }

    #[test]
    fn auth_rejected_asks_for_the_probe() {
        let hint = hint_for(&TrustKeyError::AuthRejected).expect("a hint");
        assert!(
            hint.contains("keyroostctl --debug trustkey probe"),
            "{hint}"
        );
        assert_eq!(hint_for(&TrustKeyError::NoPin), None);
        assert_eq!(hint_for(&TrustKeyError::Locked), None);
        // The hint follows the error on its own line.
        let e = with_hint(TrustKeyError::AuthRejected.into()).to_string();
        assert!(e.ends_with(&format!("\n{AUTH_REJECTED_HINT}")), "{e}");
        assert!(e.contains("CTAP2_ERR_PIN_AUTH_INVALID"), "{e}");
        let other = with_hint(TrustKeyError::NoPin.into()).to_string();
        assert_eq!(other, TrustKeyError::NoPin.to_string());
    }

    #[test]
    fn probe_lines_say_accepted_or_refused_only() {
        use tk::AuthMessageForm as F;
        assert_eq!(
            probe_line(ProbeStep::Control(ProbeOutcome::Accepted)),
            "control (credential management, standard signature): accepted"
        );
        assert_eq!(
            probe_line(ProbeStep::Control(ProbeOutcome::Refused(0x33))),
            "control (credential management, standard signature): refused \
             (CTAP2_ERR_PIN_AUTH_INVALID)"
        );
        assert_eq!(
            probe_line(ProbeStep::Control(ProbeOutcome::Refused(0x7F))),
            "control (credential management, standard signature): refused (status 0x7F)"
        );
        assert_eq!(
            probe_line(ProbeStep::List(F::SubOnly, ProbeOutcome::Accepted)),
            "list-begin, form b (subcommand only): accepted"
        );
        assert_eq!(
            probe_line(ProbeStep::List(F::SubParams, ProbeOutcome::Refused(0x33))),
            "list-begin, form a (subcommand, then the params' CBOR): refused \
             (CTAP2_ERR_PIN_AUTH_INVALID)"
        );
        assert_eq!(
            probe_line(ProbeStep::Calculate(F::SubOnly, ProbeOutcome::Accepted)),
            "calculate, form b (subcommand only): accepted"
        );
        assert_eq!(
            probe_line(ProbeStep::Calculate(
                F::SubParams,
                ProbeOutcome::Refused(0x33)
            )),
            "calculate, form a (subcommand, then the params' CBOR): refused \
             (CTAP2_ERR_PIN_AUTH_INVALID)"
        );
        assert_eq!(
            probe_line(ProbeStep::Calculate(
                F::SubOnly,
                ProbeOutcome::Stopped(0x34)
            )),
            "calculate, form b (subcommand only): answered CTAP2_ERR_PIN_AUTH_BLOCKED (0x34), \
             not a signature refusal; stopped here"
        );
    }

    #[test]
    fn probe_says_why_no_calculate_was_tried() {
        assert_eq!(
            probe_line(ProbeStep::CalculateSkipped(CalculateSkip::NoAccount)),
            "calculate: not tried, since the key holds no account"
        );
        assert_eq!(
            probe_line(ProbeStep::CalculateSkipped(CalculateSkip::NoListForm)),
            "calculate: not tried, since no list-begin form was accepted"
        );
        assert_eq!(
            probe_line(ProbeStep::CalculateSkipped(CalculateSkip::NoTotpAccount)),
            "calculate: not tried, since the key holds no TOTP account (a calculate may move \
             an HOTP counter); add a TOTP account and run this again"
        );
    }

    #[test]
    fn probe_summary_names_the_forms_for_list_and_calculate() {
        use tk::AuthMessageForm as F;
        let report = |list: Vec<F>, calculate| ProbeReport { list, calculate };
        assert_eq!(
            probe_summary(&report(vec![F::SubOnly], Some(vec![F::SubOnly]))),
            "accepted: list-begin b; calculate b"
        );
        assert_eq!(
            probe_summary(&report(vec![F::SubOnly], Some(vec![F::SubParams]))),
            "accepted: list-begin b; calculate a"
        );
        assert_eq!(
            probe_summary(&report(vec![F::SubOnly], Some(vec![]))),
            "accepted: list-begin b; calculate none"
        );
        assert_eq!(
            probe_summary(&report(vec![], None)),
            "accepted: list-begin none; calculate not tried"
        );
        assert_eq!(
            probe_summary(&report(vec![F::SubOnly, F::SubParams], None)),
            "accepted: list-begin b, a; calculate not tried"
        );
    }

    #[test]
    fn add_refuses_a_name_already_on_the_key() {
        let l = listing(vec![totp(0, "GitHub:me")]);
        assert_eq!(
            add_refusal(&l, "GitHub", "me").unwrap(),
            "an account \"GitHub:me\" is already on the key; nothing was added (delete it \
             first: keyroostctl trustkey delete --app \"GitHub\" --account \"me\")"
        );
        assert_eq!(add_refusal(&l, "GitHub", "you"), None);
    }
}
