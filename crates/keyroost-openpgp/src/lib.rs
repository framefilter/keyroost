//! OpenPGP Card (v3.4) APDU command/response layer.
//!
//! Phase 4 of extending keyroost toward ykman parity. The OpenPGP applet is a
//! CCID/APDU smartcard applet on YubiKeys and Trussed devices (Solo 2 / Nitrokey
//! 3, via `opcard`), reachable over the existing PC/SC transport — no second
//! transport stack. This crate is the pure-Rust command/response layer (APDU
//! builders + the application-related-data TLV parser); the actual card exchange
//! lives in `keyroost-transport`.
//!
//! Reference: OpenPGP Card spec v3.4, and `Nitrokey/opcard-rs`.
//!
//! # What is and isn't here
//!
//! This is the *byte layer*: it turns intentions into APDU byte vectors and
//! turns response byte slices into typed structures. It performs **no I/O**.
//! Card transmit, the `61xx` / `GET RESPONSE` reassembly loop (driven generically
//! by `transmit_applet` in `keyroost-transport`), PIN entry, and the
//! higher-level key-management orchestration are deliberately left for the
//! transport phase; this layer only frames and parses bytes.
//!
//! Unlike the OATH applet (Yubico's SIMPLE-TLV, short-form lengths only), the
//! OpenPGP applet uses ISO 7816-4 **BER-TLV**: two-byte ("high") tags and
//! long-form lengths. The parser here handles both forms; see [`parse_tlvs`].

use keyroost_proto::apdu::{build_apdu, build_apdu_get};
use zeroize::Zeroizing;

mod kdf;
pub use kdf::{
    get_kdf, kdf_on_value, parse_kdf, put_kdf, Kdf, KdfError, KdfHash, KdfParams, PinRole,
    EXT_CAP_KDF, KDF_MAX_COUNT, KDF_OFF_VALUE, KDF_SALT_LEN, KDF_WRITE_COUNT, TAG_KDF,
};

// ---------------------------------------------------------------------------
// Application identifier
// ---------------------------------------------------------------------------

/// OpenPGP application AID *prefix* used to `SELECT` the applet by DF name:
/// RID `D2 76 00 01 24` (PGP) + application `01` (OpenPGP). The full 16-byte
/// AID on the card additionally carries the spec version, manufacturer, and a
/// serial number — but [`select`] addresses the applet with this 6-byte prefix.
pub const AID_PREFIX: [u8; 6] = [0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];

/// OpenPGP manufacturer ID assigned to Yubico.
pub const MANUFACTURER_ID_YUBICO: u16 = 0x0006;

/// OpenPGP manufacturer ID assigned to Nitrokey.
pub const MANUFACTURER_ID_NITROKEY: u16 = 0x000F;

/// Whether generating or importing a key (key generation, key import, a
/// backup restore) may ask for a touch on a card from `manufacturer`, for a
/// "touch the key if it blinks" hint. The card's touch setting (its User
/// Interaction Flag, [`TAG_UIF_SIG`]) covers only using a key; `false` for a
/// vendor known not to ask outside that: Yubico (a YubiKey 5.7 generated
/// every key type without a touch) and Nitrokey (its `opcard` asks for
/// presence only on PSO and INTERNAL AUTHENTICATE, per the touch setting).
/// Any other vendor, or none, may ask.
#[must_use]
pub fn may_ask_touch_to_write(manufacturer: Option<u16>) -> bool {
    !matches!(
        manufacturer,
        Some(MANUFACTURER_ID_YUBICO | MANUFACTURER_ID_NITROKEY)
    )
}

/// OpenPGP manufacturer ID assigned to Token2 (bytes 8..10 of the AID). Its
/// applets report the AID serial in BCD coding, so a caller that recognises
/// this ID must BCD-decode the serial rather than read it as a plain integer.
pub const MANUFACTURER_ID_TOKEN2: u16 = 0x0011;

/// OpenPGP manufacturer ID assigned to CanoKeys (bytes 8..10 of the AID).
/// The four AID serial bytes are the device serial, which CanoKey shows as
/// their big-endian decimal value.
pub const MANUFACTURER_ID_CANOKEY: u16 = 0xF1D0;

/// The 2-byte manufacturer ID (big-endian) from an OpenPGP card AID, i.e.
/// bytes 8..10 of `D2 76 00 01 24 01 <version:2> <manufacturer:2>
/// <serial:4> 00 00`. `None` when `aid` doesn't begin with [`AID_PREFIX`] or
/// is shorter than 10 bytes.
#[must_use]
pub fn aid_manufacturer_id(aid: &[u8]) -> Option<u16> {
    if aid.len() < 10 || aid[0..6] != AID_PREFIX {
        return None;
    }
    Some(u16::from_be_bytes([aid[8], aid[9]]))
}

/// The OpenPGP card spec version (major, minor) from an AID, i.e. bytes 6..8
/// of `D2 76 00 01 24 01 <version:2> ...` (`03 04` is spec 3.4). `None` when
/// `aid` doesn't begin with [`AID_PREFIX`] or is shorter than 8 bytes.
#[must_use]
pub fn aid_version(aid: &[u8]) -> Option<(u8, u8)> {
    if aid.len() < 8 || aid[0..6] != AID_PREFIX {
        return None;
    }
    Some((aid[6], aid[7]))
}

/// Instruction of Yubico's vendor "get version" command, a YubiKey firmware
/// version query (`00 F1 00 00`). Source: the `yubikit` library's
/// `OpenPgpSession._read_version`, which reads three BCD bytes. Checked on
/// hardware: a YubiKey 5.7.4 answered `9000` with `05 07 04`; a Nitrokey 3
/// and a Token2 key answered `6D00`.
pub const INS_YUBICO_GET_VERSION: u8 = 0xF1;

/// The Yubico firmware-version command APDU (`00 F1 00 00 00`).
#[must_use]
pub fn get_yubico_version() -> Vec<u8> {
    vec![0x00, INS_YUBICO_GET_VERSION, 0x00, 0x00, 0x00]
}

/// Decode a [`get_yubico_version`] reply body (the data without the status
/// word): three BCD bytes, major, minor, patch (`05 07 04` is 5.7.4,
/// `05 10 02` is 5.10.2). `None` when it is not exactly three bytes or any
/// nibble is not a decimal digit.
#[must_use]
pub fn parse_yubico_version(reply: &[u8]) -> Option<(u8, u8, u8)> {
    fn bcd(b: u8) -> Option<u8> {
        let (hi, lo) = (b >> 4, b & 0x0F);
        (hi <= 9 && lo <= 9).then_some(hi * 10 + lo)
    }
    match reply {
        [a, b, c] => Some((bcd(*a)?, bcd(*b)?, bcd(*c)?)),
        _ => None,
    }
}

/// The oldest YubiKey firmware the KDF switch was checked on.
pub const YUBICO_KDF_TESTED_FROM: (u8, u8, u8) = (5, 2, 3);

/// Whether the KDF switch was checked on this card's family: a Yubico card
/// (manufacturer `0x0006`) running firmware [`YUBICO_KDF_TESTED_FROM`] or
/// newer (`yubico_firmware`, from [`parse_yubico_version`]; only read for
/// Yubico, and `None` is not tested), or a Nitrokey (`0x000F`) or Token2
/// (`0x0011`) card on OpenPGP card spec 3.4 exactly. Any other vendor, or an
/// AID that does not parse, is not tested.
#[must_use]
pub fn kdf_switch_tested(aid: &[u8], yubico_firmware: Option<(u8, u8, u8)>) -> bool {
    let (Some(mfr), Some(ver)) = (aid_manufacturer_id(aid), aid_version(aid)) else {
        return false;
    };
    match mfr {
        MANUFACTURER_ID_YUBICO => yubico_firmware.is_some_and(|f| f >= YUBICO_KDF_TESTED_FROM),
        MANUFACTURER_ID_NITROKEY | MANUFACTURER_ID_TOKEN2 => ver == (3, 4),
        _ => false,
    }
}

/// Whether a User Interaction Flag reply ([`TAG_UIF_SIG`] and the other two)
/// says using the key asks for a touch: `Some(false)` for `00` (off),
/// `Some(true)` for any other setting (on, permanently on, cached), `None`
/// for an empty reply.
#[must_use]
pub fn uif_asks_touch(reply: &[u8]) -> Option<bool> {
    reply.first().map(|&setting| setting != 0x00)
}

/// Vendor display name for an OpenPGP manufacturer ID, using the registry
/// GnuPG's scdaemon publishes (`scd/app-openpgp.c`), so keyroost's vendor
/// label matches `gpg --card-status`. `None` for unknown IDs and the reserved
/// test (`0x0000`, `0xFFFF`) and unmanaged-serial (`0xFF00`..=`0xFFFE`)
/// ranges, so the caller can fall back to another signal.
#[must_use]
pub fn manufacturer_name(id: u16) -> Option<&'static str> {
    let name = match id {
        0x0001 => "PPC Card Systems",
        0x0002 => "Prism",
        0x0003 => "OpenFortress",
        0x0004 => "Wewid",
        0x0005 => "ZeitControl",
        0x0006 => "Yubico",
        0x0007 => "OpenKMS",
        0x0008 => "LogoEmail",
        0x0009 => "Fidesmo",
        0x000A => "VivoKey",
        0x000B => "Feitian Technologies",
        0x000D => "Dangerous Things",
        0x000E => "Excelsecu",
        0x000F => "Nitrokey",
        0x0010 => "NeoPGP",
        MANUFACTURER_ID_TOKEN2 => "Token2",
        0x002A => "Magrathea",
        0x0042 => "GnuPG e.V.",
        0x1337 => "Warsaw Hackerspace",
        0x2342 => "warpzone",
        0x4354 => "Confidential Technologies",
        0x4D52 => "Miralium Research",
        0x5343 => "SSE Carte à puce",
        0x5443 => "TIF-IT e.V.",
        0x63AF => "Trustica",
        0xBA53 => "c-base e.V.",
        0xBD0E => "Paranoidlabs",
        0xCA05 => "Atos CardOS",
        MANUFACTURER_ID_CANOKEY => "CanoKeys",
        0xF517 => "FSIJ",
        0xF5EC => "F-Secure",
        _ => return None, // unknown, test (0x0000/0xFFFF), or unmanaged range
    };
    Some(name)
}

// ---------------------------------------------------------------------------
// Instruction bytes
// ---------------------------------------------------------------------------

/// ISO 7816 `SELECT` instruction (used to activate the applet).
pub const INS_SELECT: u8 = 0xA4;
/// `SELECT` P1: select by DF name (AID).
pub const P1_SELECT_BY_NAME: u8 = 0x04;

/// OpenPGP Card instruction bytes (OpenPGP Card spec v3.4, §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Instruction {
    /// `SELECT` (ISO 7816) — activate the OpenPGP applet.
    Select = 0xA4,
    /// `GET DATA` — read a data object by its (1- or 2-byte) tag in P1-P2.
    GetData = 0xCA,
    /// `PUT DATA` — write a data object (see [`put_data`], [`put_cardholder_name`],
    /// [`put_url`], and the key-import builders).
    PutData = 0xDA,
    /// `VERIFY` — present a PIN (PW1/PW3) referenced by P2 (see [`verify`]).
    Verify = 0x20,
    /// `CHANGE REFERENCE DATA` — change a PIN (see [`change_reference_data`]).
    ChangeReferenceData = 0x24,
    /// `RESET RETRY COUNTER` — unblock PW1 using PW3 (see [`reset_retry_counter`])
    /// or the resetting code (not modelled).
    ResetRetryCounter = 0x2C,
    /// `PERFORM SECURITY OPERATION` — compute signature (P1P2 `9E9A`, see
    /// [`pso_compute_signature`]) or decipher (P1P2 `8086`, see [`pso_decipher`]).
    PerformSecurityOperation = 0x2A,
    /// `INTERNAL AUTHENTICATE` — client/SSH authentication signature (see
    /// [`internal_authenticate`]).
    InternalAuthenticate = 0x88,
    /// `GENERATE ASYMMETRIC KEY PAIR` — P1 `80` generate, `81` read public key
    /// (see [`generate_key`], [`read_public_key`]).
    GenerateAsymmetricKeyPair = 0x47,
    /// `GET RESPONSE` — continue reading a response the card split across `61xx`.
    GetResponse = 0xC0,
    /// `ACTIVATE FILE` — paired with [`Instruction::TerminateDf`] for factory
    /// reset (see [`activate_file`]).
    ActivateFile = 0x44,
    /// `TERMINATE DF` — paired with [`Instruction::ActivateFile`] for factory
    /// reset (see [`terminate_df`]).
    TerminateDf = 0xE6,
}

impl Instruction {
    /// The raw instruction byte.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

// ---------------------------------------------------------------------------
// VERIFY password-reference (P2) constants
// ---------------------------------------------------------------------------

/// `VERIFY` P2: PW1 in the signing context (valid for PSO:CDS).
pub const PW1_SIGN: u8 = 0x81;
/// `VERIFY` P2: PW1 in the "other" context (decipher, internal authenticate).
pub const PW1_OTHER: u8 = 0x82;
/// `VERIFY` P2: PW3 (admin) PIN.
pub const PW3_ADMIN: u8 = 0x83;

// ---------------------------------------------------------------------------
// PSO / GENERATE parameter bytes (exposed for the transport phase)
// ---------------------------------------------------------------------------

/// `PSO` P1-P2 selecting *compute digital signature* (`9E 9A`).
pub const PSO_COMPUTE_SIGNATURE: u16 = 0x9E9A;
/// `PSO` P1-P2 selecting *decipher* (`80 86`).
pub const PSO_DECIPHER: u16 = 0x8086;
/// `GENERATE ASYMMETRIC KEY PAIR` P1: generate a fresh key pair.
pub const GENERATE_KEY: u8 = 0x80;
/// `GENERATE ASYMMETRIC KEY PAIR` P1: read an existing public key.
pub const READ_PUBLIC_KEY: u8 = 0x81;

// ---------------------------------------------------------------------------
// Data-object tags (BER-TLV; 1- or 2-byte)
// ---------------------------------------------------------------------------

/// Application Identifier (full 16-byte AID).
pub const TAG_AID: u16 = 0x004F;
/// Login data.
pub const TAG_LOGIN_DATA: u16 = 0x005E;
/// URL of the public key.
pub const TAG_URL: u16 = 0x5F50;
/// Historical bytes.
pub const TAG_HISTORICAL_BYTES: u16 = 0x5F52;
/// Cardholder Related Data (constructed: contains `5B`, `5F2D`, `5F35`).
pub const TAG_CARDHOLDER_RELATED_DATA: u16 = 0x0065;
/// Cardholder Name (inside [`TAG_CARDHOLDER_RELATED_DATA`]).
pub const TAG_NAME: u16 = 0x005B;
/// Language preference (inside [`TAG_CARDHOLDER_RELATED_DATA`]).
pub const TAG_LANGUAGE: u16 = 0x5F2D;
/// Sex (inside [`TAG_CARDHOLDER_RELATED_DATA`]).
pub const TAG_SEX: u16 = 0x5F35;
/// Application Related Data (constructed; the big aggregate object).
pub const TAG_APPLICATION_RELATED_DATA: u16 = 0x006E;
/// Discretionary data objects (constructed; inside [`TAG_APPLICATION_RELATED_DATA`]).
pub const TAG_DISCRETIONARY: u16 = 0x0073;
/// Extended capabilities (inside [`TAG_DISCRETIONARY`]).
pub const TAG_EXTENDED_CAPABILITIES: u16 = 0x00C0;
/// Algorithm attributes — signature key (inside [`TAG_DISCRETIONARY`]).
pub const TAG_ALGO_ATTR_SIG: u16 = 0x00C1;
/// Algorithm attributes — decryption key.
pub const TAG_ALGO_ATTR_DEC: u16 = 0x00C2;
/// Algorithm attributes — authentication key.
pub const TAG_ALGO_ATTR_AUT: u16 = 0x00C3;
/// PW status bytes (inside [`TAG_DISCRETIONARY`], also a standalone GET DATA).
pub const TAG_PW_STATUS: u16 = 0x00C4;
/// Resetting code (PUT DATA with an empty body clears it).
pub const TAG_RESETTING_CODE: u16 = 0x00D3;
/// Key Information (`DE`): one `(key reference, status)` byte pair per key.
pub const TAG_KEY_INFORMATION: u16 = 0x00DE;
/// Fingerprints — 60 bytes = 3×20 (Sig, Dec, Aut).
pub const TAG_FINGERPRINTS: u16 = 0x00C5;
/// CA fingerprints — 60 bytes = 3×20.
pub const TAG_CA_FINGERPRINTS: u16 = 0x00C6;
/// User Interaction Flag (the touch setting) — signature key (OpenPGP card
/// 3.3+, §4.4.3.6): byte 0 is 00 off, 01 on, 02 permanently on (YubiKey
/// adds 03/04, "cached"), byte 1 the feature it uses (0x20, a button).
pub const TAG_UIF_SIG: u16 = 0x00D6;
/// User Interaction Flag — decryption key.
pub const TAG_UIF_DEC: u16 = 0x00D7;
/// User Interaction Flag — authentication key.
pub const TAG_UIF_AUT: u16 = 0x00D8;
/// Key generation timestamps.
pub const TAG_GENERATION_TIMES: u16 = 0x00CD;
/// Algorithm Information (`FA`, spec v3.4 §4.4.3.11): the algorithm-attribute
/// values each slot *accepts*, as repeated `C1`/`C2`/`C3` objects. Optional —
/// cards before 3.4 don't have it.
pub const TAG_ALGORITHM_INFORMATION: u16 = 0x00FA;

/// Fingerprint — signature key (`C7`, 20 bytes); a standalone PUT DATA target.
pub const TAG_FPR_SIGN: u16 = 0x00C7;
/// Fingerprint — decryption key (`C8`, 20 bytes); a standalone PUT DATA target.
pub const TAG_FPR_DEC: u16 = 0x00C8;
/// Fingerprint — authentication key (`C9`, 20 bytes); a standalone PUT DATA target.
pub const TAG_FPR_AUTH: u16 = 0x00C9;
/// Generation timestamp — signature key (`CE`, 4-byte big-endian Unix time).
pub const TAG_TIME_SIGN: u16 = 0x00CE;
/// Generation timestamp — decryption key (`CF`, 4-byte big-endian Unix time).
pub const TAG_TIME_DEC: u16 = 0x00CF;
/// Generation timestamp — authentication key (`D0`, 4-byte big-endian Unix time).
pub const TAG_TIME_AUTH: u16 = 0x00D0;
/// Security support template (constructed; contains [`TAG_DS_COUNTER`]).
pub const TAG_SECURITY_SUPPORT: u16 = 0x007A;
/// Digital signature counter (3-byte big-endian; inside [`TAG_SECURITY_SUPPORT`]).
pub const TAG_DS_COUNTER: u16 = 0x0093;

/// Public-key data object (constructed) returned by GENERATE / READ PUBLIC KEY.
pub const TAG_PUBLIC_KEY: u16 = 0x7F49;
/// RSA modulus *n* (inside [`TAG_PUBLIC_KEY`]).
pub const TAG_RSA_MODULUS: u16 = 0x0081;
/// RSA public exponent *e* (inside [`TAG_PUBLIC_KEY`]).
pub const TAG_RSA_EXPONENT: u16 = 0x0082;
/// EC public point (inside [`TAG_PUBLIC_KEY`]) for ECDSA/ECDH/EdDSA keys.
pub const TAG_EC_PUBLIC_POINT: u16 = 0x0086;

/// Status word: success.
pub const SW_OK: u16 = 0x9000;
/// High byte of the "more data available" status (`61xx`).
pub const SW_MORE_DATA: u8 = 0x61;

// ---------------------------------------------------------------------------
// APDU builders
// ---------------------------------------------------------------------------

/// `SELECT` the OpenPGP applet by DF name:
/// `00 A4 04 00 06 D2 76 00 01 24 01`.
#[must_use]
pub fn select() -> Vec<u8> {
    build_apdu(0x00, INS_SELECT, P1_SELECT_BY_NAME, 0x00, &AID_PREFIX)
}

/// `GET DATA` for the data object identified by the 2-byte `tag` (placed in
/// P1-P2). Case-2 APDU with `Le = 0` ("up to 256 bytes"); larger objects are
/// continued with [`get_response`] in the transport phase.
#[must_use]
pub fn get_data(tag: u16) -> Vec<u8> {
    let p1 = (tag >> 8) as u8;
    let p2 = (tag & 0xFF) as u8;
    build_apdu_get(0x00, Instruction::GetData.code(), p1, p2, 0x00)
}

/// `GET DATA 006E` — the Application Related Data aggregate:
/// `00 CA 00 6E 00`.
#[must_use]
pub fn get_application_related_data() -> Vec<u8> {
    get_data(TAG_APPLICATION_RELATED_DATA)
}

/// `GET DATA 00FA` — the Algorithm Information object: `00 CA 00 FA 00`.
#[must_use]
pub fn get_algorithm_information() -> Vec<u8> {
    get_data(TAG_ALGORITHM_INFORMATION)
}

/// `GET DATA 00C4` — the standalone PW status bytes: `00 CA 00 C4 00`.
#[must_use]
pub fn get_pw_status() -> Vec<u8> {
    get_data(TAG_PW_STATUS)
}

/// `GET DATA 00DE` — Key Information: `00 CA 00 DE 00`.
#[must_use]
pub fn get_key_information() -> Vec<u8> {
    get_data(TAG_KEY_INFORMATION)
}

/// `PUT DATA 00D3` — set the resetting code: `00 DA 00 D3 Lc code`. Needs PW3
/// verified. With KDF on, the caller passes the derived code.
#[must_use]
pub fn put_resetting_code(code: &[u8]) -> Vec<u8> {
    put_data(TAG_RESETTING_CODE, code)
}

/// `PUT DATA 00D3` with an empty body — clear the resetting code:
/// `00 DA 00 D3 00`.
#[must_use]
pub fn clear_resetting_code() -> Vec<u8> {
    put_data(TAG_RESETTING_CODE, &[])
}

/// `GET DATA 0065` — the Cardholder Related Data aggregate (`65` wrapping
/// `5B` name, `5F2D` language, `5F35` sex): `00 CA 00 65 00`.
#[must_use]
pub fn get_cardholder_related_data() -> Vec<u8> {
    get_data(TAG_CARDHOLDER_RELATED_DATA)
}

/// `GET DATA 005B` — the standalone cardholder-name object: `00 CA 00 5B 00`.
/// Some cards answer this directly; others only answer the `0065` aggregate.
#[must_use]
pub fn get_cardholder_name() -> Vec<u8> {
    get_data(TAG_NAME)
}

/// `GET DATA 5F50` — the URL of the public key: `00 CA 5F 50 00`.
#[must_use]
pub fn get_url() -> Vec<u8> {
    get_data(TAG_URL)
}

/// `VERIFY` — present `pin` against the password reference `pw_ref` (one of
/// [`PW1_SIGN`], [`PW1_OTHER`], [`PW3_ADMIN`]).
///
/// Builds a case-3 APDU `00 20 00 <pw_ref> <Lc> <pin...>`. The PIN bytes come
/// from the caller; this layer neither sources nor stores them (see the privacy
/// posture in `CLAUDE.md`).
#[must_use]
pub fn verify(pw_ref: u8, pin: &[u8]) -> Vec<u8> {
    build_apdu(0x00, Instruction::Verify.code(), 0x00, pw_ref, pin)
}

/// `GET RESPONSE` (case-2): retrieve the next chunk after a `61xx` status word.
///
/// The reassembly loop (transmit, inspect `SW`, repeat) lives in
/// `keyroost-transport` (`transmit_applet`), which drives it generically across
/// applets; this builder only emits the request APDU that loop issues.
#[must_use]
pub fn get_response() -> Vec<u8> {
    build_apdu_get(0x00, Instruction::GetResponse.code(), 0x00, 0x00, 0x00)
}

/// `TERMINATE DF` (`00 E6 00 00`) — the first half of an OpenPGP applet factory
/// reset. Case-1 APDU (no body, no Le). When the applet is unblocked this needs
/// PW3, but once PW1 *and* PW3 are blocked (both retry counters at 0) the card
/// accepts it unconditionally — that's how a forgotten-PIN card is reset. After
/// this the applet is in the "terminated" state and only [`activate_file`] (or
/// re-SELECT) is accepted.
#[must_use]
pub fn terminate_df() -> Vec<u8> {
    vec![0x00, Instruction::TerminateDf.code(), 0x00, 0x00]
}

/// `ACTIVATE FILE` (`00 44 00 00`) — the second half of the reset: re-initialize
/// the terminated applet to factory defaults (PW1 `123456`, PW3 `12345678`, all
/// key slots empty). Case-1 APDU.
#[must_use]
pub fn activate_file() -> Vec<u8> {
    vec![0x00, Instruction::ActivateFile.code(), 0x00, 0x00]
}

// ---------------------------------------------------------------------------
// Control Reference Templates (CRT) for GENERATE ASYMMETRIC KEY PAIR
// ---------------------------------------------------------------------------

/// CRT tag selecting the *signature* key (OpenPGP Card v3.4, §7.2.14, table).
pub const CRT_TAG_SIGN: u8 = 0xB6;
/// CRT tag selecting the *decryption* (confidentiality) key.
pub const CRT_TAG_DECRYPT: u8 = 0xB8;
/// CRT tag selecting the *authentication* key.
pub const CRT_TAG_AUTH: u8 = 0xA4;

/// Selects which on-card key slot a GENERATE / READ PUBLIC KEY operation refers
/// to. The wire form is a 2-byte Control Reference Template — the slot's CRT tag
/// followed by an empty value (`B6 00`, `B8 00`, or `A4 00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCrt {
    /// Digital-signature key (CRT tag `B6`).
    Sign,
    /// Decryption / confidentiality key (CRT tag `B8`).
    Decrypt,
    /// Authentication key (CRT tag `A4`).
    Auth,
}

impl KeyCrt {
    /// The tag of this key's User Interaction Flag (its touch setting):
    /// [`TAG_UIF_SIG`], [`TAG_UIF_DEC`] or [`TAG_UIF_AUT`].
    #[must_use]
    pub const fn uif_tag(self) -> u16 {
        match self {
            KeyCrt::Sign => TAG_UIF_SIG,
            KeyCrt::Decrypt => TAG_UIF_DEC,
            KeyCrt::Auth => TAG_UIF_AUT,
        }
    }

    /// The CRT tag byte for this key slot.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            KeyCrt::Sign => CRT_TAG_SIGN,
            KeyCrt::Decrypt => CRT_TAG_DECRYPT,
            KeyCrt::Auth => CRT_TAG_AUTH,
        }
    }

    /// The 2-byte Control Reference Template (`<tag> 00`) naming this key slot.
    #[must_use]
    pub const fn crt(self) -> [u8; 2] {
        [self.tag(), 0x00]
    }

    /// The data-object tag of this slot's 20-byte fingerprint (`C7`/`C8`/`C9`),
    /// the target for a [`put_fingerprint`] PUT DATA. The card *also* mirrors
    /// these into the 60-byte [`TAG_FINGERPRINTS`] (`C5`) aggregate, but writes
    /// address the per-slot object.
    #[must_use]
    pub const fn fpr_tag(self) -> u16 {
        match self {
            KeyCrt::Sign => TAG_FPR_SIGN,
            KeyCrt::Decrypt => TAG_FPR_DEC,
            KeyCrt::Auth => TAG_FPR_AUTH,
        }
    }

    /// The data-object tag of this slot's 4-byte generation timestamp
    /// (`CE`/`CF`/`D0`), the target for a [`put_generation_time`] PUT DATA.
    #[must_use]
    pub const fn time_tag(self) -> u16 {
        match self {
            KeyCrt::Sign => TAG_TIME_SIGN,
            KeyCrt::Decrypt => TAG_TIME_DEC,
            KeyCrt::Auth => TAG_TIME_AUTH,
        }
    }

    /// The data-object tag of this slot's algorithm attributes (`C1`/`C2`/`C3`),
    /// the target for a [`put_algorithm_attributes`] PUT DATA (and the tag
    /// under which the card reports them inside `6E`/`73`).
    #[must_use]
    pub const fn algo_attr_tag(self) -> u16 {
        match self {
            KeyCrt::Sign => TAG_ALGO_ATTR_SIG,
            KeyCrt::Decrypt => TAG_ALGO_ATTR_DEC,
            KeyCrt::Auth => TAG_ALGO_ATTR_AUT,
        }
    }
}

// ---------------------------------------------------------------------------
// Operation / write APDU builders
// ---------------------------------------------------------------------------

/// `GENERATE ASYMMETRIC KEY PAIR` with P1 = `80` (generate a fresh key pair).
///
/// Builds a case-4 APDU `00 47 80 00 02 <CRT> 00`, where `<CRT>` is the 2-byte
/// Control Reference Template selecting the key slot (see [`KeyCrt::crt`]). The
/// card answers with a `7F49` public-key object (parse it with
/// [`parse_generated_public_key`]).
///
/// **This is destructive**: generating overwrites any existing key in the slot.
///
/// Case-4 note: [`build_apdu`] only emits case-3 (`CLA INS P1 P2 Lc data`); a
/// GENERATE additionally needs an `Le` so the card returns the public key. We
/// append a trailing `0x00` `Le` byte ("up to 256/extended") by hand.
#[must_use]
pub fn generate_key(crt: KeyCrt) -> Vec<u8> {
    let mut apdu = build_apdu(
        0x00,
        Instruction::GenerateAsymmetricKeyPair.code(),
        GENERATE_KEY,
        0x00,
        &crt.crt(),
    );
    apdu.push(0x00); // case-4 Le
    apdu
}

/// `GENERATE ASYMMETRIC KEY PAIR` with P1 = `81` (read the *existing* public
/// key, no generation).
///
/// Builds a case-4 APDU `00 47 81 00 02 <CRT> 00`. Same CRT data and same
/// trailing-`Le` handling as [`generate_key`] (see its case-4 note); read-only.
#[must_use]
pub fn read_public_key(crt: KeyCrt) -> Vec<u8> {
    let mut apdu = build_apdu(
        0x00,
        Instruction::GenerateAsymmetricKeyPair.code(),
        READ_PUBLIC_KEY,
        0x00,
        &crt.crt(),
    );
    apdu.push(0x00); // case-4 Le
    apdu
}

/// `PERFORM SECURITY OPERATION: COMPUTE DIGITAL SIGNATURE` (P1-P2 = `9E 9A`).
///
/// `data` is the caller-supplied input the card signs — for RSA the `DigestInfo`
/// (a DER `AlgorithmIdentifier` + the already-computed hash), for EdDSA the raw
/// message-hash. This layer never hashes; it just frames the bytes. Requires
/// PW1 verified in the signing context ([`PW1_SIGN`]).
///
/// Builds a case-4 APDU `00 2A 9E 9A <Lc> <data> 00`; the trailing `0x00` `Le`
/// is appended by hand (see the case-4 note on [`generate_key`]).
#[must_use]
pub fn pso_compute_signature(data: &[u8]) -> Vec<u8> {
    let mut apdu = build_apdu(
        0x00,
        Instruction::PerformSecurityOperation.code(),
        (PSO_COMPUTE_SIGNATURE >> 8) as u8,
        (PSO_COMPUTE_SIGNATURE & 0xFF) as u8,
        data,
    );
    apdu.push(0x00); // case-4 Le
    apdu
}

/// `INTERNAL AUTHENTICATE` (`00 88 00 00 <Lc> <data> 00`) — produce a
/// client/SSH authentication signature with the on-card Authentication key.
///
/// `data` is the Authentication Input the card signs — for RSA a PKCS#1
/// `DigestInfo` (DER `AlgorithmIdentifier` + the already-computed hash), as
/// with [`pso_compute_signature`]; this layer never hashes, it only frames the
/// bytes. Builds a case-4 APDU; the trailing `0x00` `Le` is appended by hand.
/// Requires PW1 verified in the "other" context ([`PW1_OTHER`]).
#[must_use]
pub fn internal_authenticate(data: &[u8]) -> Vec<u8> {
    let mut apdu = build_apdu(
        0x00,
        Instruction::InternalAuthenticate.code(),
        0x00,
        0x00,
        data,
    );
    apdu.push(0x00); // case-4 Le
    apdu
}

/// `PERFORM SECURITY OPERATION: DECIPHER` (P1-P2 = `80 86`).
///
/// `data` is the cipher Data Object the card deciphers (its exact framing — a
/// padding-indicator byte plus the RSA cryptogram, or an ECDH `A6` template —
/// is the caller's; this layer only frames the bytes). Requires PW1 verified in
/// the "other" context ([`PW1_OTHER`]).
///
/// For a short body (`<= 255` bytes) builds a case-4 short APDU
/// `00 2A 80 86 <Lc> <data> 00`. For a longer body — an RSA-2048 cryptogram is
/// 256 bytes, so with the padding-indicator the DO is 257 — it builds a case-4
/// *extended* APDU `00 2A 80 86 00 <Lc-hi> <Lc-lo> <data> 00 00` (3-byte
/// extended `Lc`, 2-byte extended `Le`). Readers that won't pass an extended
/// `Lc` are handled by the command-chaining variant
/// ([`pso_decipher_chained`]); the transport layer falls back to it on `6700` /
/// `6883`, mirroring the key-import path.
#[must_use]
pub fn pso_decipher(data: &[u8]) -> Vec<u8> {
    let ins = Instruction::PerformSecurityOperation.code();
    let p1 = (PSO_DECIPHER >> 8) as u8;
    let p2 = (PSO_DECIPHER & 0xFF) as u8;
    if data.len() <= 255 {
        let mut apdu = build_apdu(0x00, ins, p1, p2, data);
        apdu.push(0x00); // case-4 short Le
        apdu
    } else {
        // Extended case 4: extended Lc from build_apdu_extended, then a 2-byte
        // extended Le (`00 00` = up to 65536 bytes returned).
        let mut apdu = build_apdu_extended(0x00, ins, p1, p2, data);
        apdu.extend_from_slice(&[0x00, 0x00]);
        apdu
    }
}

/// Build PSO:DECIPHER as an ISO 7816 **command-chaining** sequence — the
/// fallback for readers/cards that won't accept a single extended-`Lc` APDU.
///
/// `data` is the full RSA cipher DO (the `0x00` padding-indicator byte followed
/// by the cryptogram). It is split into chunks of at most `max_chunk` bytes;
/// every chunk but the last carries the chaining class bit (CLA `0x10`), and the
/// final chunk uses CLA `0x00` with a trailing case-4 `Le` (`0x00`) so the card
/// returns the recovered plaintext. The card reassembles the chunks into one
/// logical command, so the concatenated bodies equal the extended-length APDU's
/// data field. GnuPG chains PSO operations in 254-byte links; pass
/// `max_chunk = 254` to match.
///
/// # Panics
/// Panics if `max_chunk` is 0 or greater than 255.
#[must_use]
pub fn pso_decipher_chained(data: &[u8], max_chunk: usize) -> Vec<Vec<u8>> {
    assert!(
        (1..=255).contains(&max_chunk),
        "command-chaining chunk size must be 1..=255"
    );
    let ins = Instruction::PerformSecurityOperation.code();
    let p1 = (PSO_DECIPHER >> 8) as u8;
    let p2 = (PSO_DECIPHER & 0xFF) as u8;
    if data.is_empty() {
        return vec![vec![0x00, ins, p1, p2, 0x00, 0x00]];
    }
    let chunks: Vec<&[u8]> = data.chunks(max_chunk).collect();
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let cla = if i < last { 0x10 } else { 0x00 };
            let mut apdu = Vec::with_capacity(6 + chunk.len());
            apdu.extend_from_slice(&[cla, ins, p1, p2, chunk.len() as u8]);
            apdu.extend_from_slice(chunk);
            if i == last {
                apdu.push(0x00); // case-4 Le on the final link
            }
            apdu
        })
        .collect()
}

/// Cipher DO tag for ECDH decipher: the `A6` template (spec v3.4 §7.2.11).
const TAG_CIPHER_DO_ECDH: u16 = 0x00A6;

/// The ECDH cipher Data Object for PSO:DECIPHER — `A6 { 7F49 { 86 <point> } }`,
/// where `ephemeral_point` is the sender's ephemeral public point (raw, as the
/// card wants it: `04||X||Y` for Weierstrass curves, the bare 32 bytes for
/// X25519 — a leading OpenPGP `0x40` prefix must be stripped by the caller).
/// The card returns the shared secret (the x-coordinate / the 32-byte X25519
/// output); the RFC 6637 KDF and key unwrap are the OpenPGP tool's job, as
/// with the RSA path, where the card returns the raw PKCS#1 payload.
/// Feed the result to [`pso_decipher`] — there is no `0x00` padding-indicator
/// byte in the ECDH form.
#[must_use]
pub fn ecdh_cipher_do(ephemeral_point: &[u8]) -> Vec<u8> {
    let point = ber_tlv(TAG_EC_PUBLIC_POINT, ephemeral_point);
    let pk = ber_tlv(TAG_PUBLIC_KEY, &point);
    ber_tlv(TAG_CIPHER_DO_ECDH, &pk)
}

/// `CHANGE REFERENCE DATA` (INS `24`) — change a PIN from `old` to `new`.
///
/// `pw_ref` is the password reference in P2: [`PW1_SIGN`] (`0x81`) changes PW1,
/// [`PW3_ADMIN`] (`0x83`) changes PW3. The data field is the old PIN bytes
/// concatenated with the new PIN bytes; the card splits them by the stored PIN
/// length. Builds a case-3 APDU `00 24 00 <pw_ref> <Lc> <old || new>`.
///
/// PIN material is the caller's (see the privacy posture in `CLAUDE.md`); this
/// builder only frames the bytes — it never sources, stores, or logs them.
#[must_use]
pub fn change_reference_data(pw_ref: u8, old: &[u8], new: &[u8]) -> Vec<u8> {
    // `data` concatenates both PINs; wipe it on drop.
    let mut data = Zeroizing::new(Vec::with_capacity(old.len() + new.len()));
    data.extend_from_slice(old);
    data.extend_from_slice(new);
    build_apdu(
        0x00,
        Instruction::ChangeReferenceData.code(),
        0x00,
        pw_ref,
        &data,
    )
}

/// `RESET RETRY COUNTER` P1: reset PW1 after PW3 (admin) has been verified; the
/// body carries the new PW1 only. (The resetting-code variant is
/// [`RESET_RC_BY_CODE`].)
pub const RESET_RC_BY_ADMIN: u8 = 0x02;

/// `RESET RETRY COUNTER` P1: reset PW1 with the resetting code; the body
/// carries `resetting_code || new_pw1`. No PIN needs to be verified first.
pub const RESET_RC_BY_CODE: u8 = 0x00;

/// `RESET RETRY COUNTER` (`00 2C 00 81`) — unblock the user PIN (PW1) with the
/// resetting code and set it to `new_pw1`. Builds a case-3 APDU
/// `00 2C 00 81 <Lc> <code || new_pw1>`. With KDF on, the caller passes both
/// already derived. This builder only frames the bytes.
#[must_use]
pub fn reset_retry_counter_with_code(code: &[u8], new_pw1: &[u8]) -> Vec<u8> {
    let mut body = Zeroizing::new(Vec::with_capacity(code.len() + new_pw1.len()));
    body.extend_from_slice(code);
    body.extend_from_slice(new_pw1);
    build_apdu(
        0x00,
        Instruction::ResetRetryCounter.code(),
        RESET_RC_BY_CODE,
        0x81, // P2 = PW1
        &body,
    )
}

/// `RESET RETRY COUNTER` (`00 2C 02 81`) — unblock the user PIN (PW1) and set it
/// to `new_pw1`, after PW3 (admin) has been verified in the same session. This
/// is how a card whose user PIN is blocked (retry counter at 0) is recovered
/// without a factory reset. Builds a case-3 APDU `00 2C 02 81 <Lc> <new_pw1>`.
///
/// PIN material is the caller's (see the privacy posture in `CLAUDE.md`); this
/// builder only frames the bytes — it never sources, stores, or logs them.
#[must_use]
pub fn reset_retry_counter(new_pw1: &[u8]) -> Vec<u8> {
    build_apdu(
        0x00,
        Instruction::ResetRetryCounter.code(),
        RESET_RC_BY_ADMIN,
        0x81, // P2 = PW1
        new_pw1,
    )
}

// ---------------------------------------------------------------------------
// PUT DATA builders
// ---------------------------------------------------------------------------

/// `PUT DATA` for the data object identified by the 2-byte `tag` (placed in
/// P1-P2), carrying `value` as the body.
///
/// Builds a case-3 APDU `00 DA <p1> <p2> <Lc> <value...>` (no `Le`). The
/// inverse of [`get_data`]: where GET DATA reads a data object, PUT DATA writes
/// one. Requires the appropriate PIN already verified (most writable objects
/// need PW3; see the OpenPGP Card spec v3.4, §7.2.8). This layer only frames
/// the bytes — it does not present a PIN.
#[must_use]
pub fn put_data(tag: u16, value: &[u8]) -> Vec<u8> {
    let p1 = (tag >> 8) as u8;
    let p2 = (tag & 0xFF) as u8;
    build_apdu(0x00, Instruction::PutData.code(), p1, p2, value)
}

/// `PUT DATA 005B` — write the cardholder name ([`TAG_NAME`]).
///
/// The OpenPGP Card stores the name as the value of the standalone `5B` object
/// (not wrapped in the `65` Cardholder Related Data template on write). The
/// spec recommends the OpenPGP "Name" convention (`Surname<<Given Names`), but
/// the encoding is the caller's; this builder only frames the bytes.
#[must_use]
pub fn put_cardholder_name(name: &[u8]) -> Vec<u8> {
    put_data(TAG_NAME, name)
}

/// `PUT DATA 5F50` — write the URL of the public key ([`TAG_URL`]).
#[must_use]
pub fn put_url(url: &[u8]) -> Vec<u8> {
    put_data(TAG_URL, url)
}

/// `PUT DATA C7`/`C8`/`C9` — write the 20-byte v4 fingerprint of the key in
/// `crt`'s slot (see [`KeyCrt::fpr_tag`]).
///
/// After an on-card GENERATE the applet knows the key material but not the
/// OpenPGP v4 fingerprint (which folds in the host-chosen creation timestamp);
/// the host computes it with [`v4_fingerprint`] (RSA: [`rsa_v4_fingerprint`];
/// ECC: [`ecc_v4_fingerprint`]) and registers it here so that `gpg` and the
/// card agree on the key's identity.
#[must_use]
pub fn put_fingerprint(crt: KeyCrt, fpr: &[u8; 20]) -> Vec<u8> {
    put_data(crt.fpr_tag(), fpr)
}

/// `PUT DATA CE`/`CF`/`D0` — write the 4-byte big-endian Unix generation
/// timestamp of the key in `crt`'s slot (see [`KeyCrt::time_tag`]).
///
/// This timestamp *must* match the `creation_time` fed to [`v4_fingerprint`]
/// (RSA: [`rsa_v4_fingerprint`]; ECC: [`ecc_v4_fingerprint`]): the v4
/// fingerprint hashes the creation time, so a mismatch yields a fingerprint
/// the card and `gpg` disagree on.
#[must_use]
pub fn put_generation_time(crt: KeyCrt, unix_time: u32) -> Vec<u8> {
    put_data(crt.time_tag(), &unix_time.to_be_bytes())
}

// ---------------------------------------------------------------------------
// OpenPGP v4 key fingerprint (RFC 4880 §12.2)
// ---------------------------------------------------------------------------

/// OpenPGP MPI (Multiprecision Integer, RFC 4880 §3.2) encoding of the
/// big-endian integer `bytes`.
///
/// An MPI is a 2-byte big-endian *bit length* followed by the minimal
/// big-endian value bytes. Leading zero *bytes* are stripped first; the bit
/// length then counts from the highest set bit of the first remaining byte
/// (so the encoding never has a leading zero byte). An all-zero or empty
/// integer encodes as bit length 0 with no value bytes.
fn mpi(bytes: &[u8]) -> Vec<u8> {
    // Strip leading zero bytes to reach the minimal big-endian form.
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    let value = &bytes[start..];
    if value.is_empty() {
        return vec![0x00, 0x00];
    }
    // Bit length: significant bits in the (non-zero) top byte + 8 per
    // remaining byte. `u8::leading_zeros` is 8 minus the bit position of the
    // highest set bit, so `8 - leading_zeros` is the count we want.
    let top_bits = 8 - value[0].leading_zeros() as usize;
    let bit_len = top_bits + 8 * (value.len() - 1);
    let mut out = Vec::with_capacity(2 + value.len());
    out.push((bit_len >> 8) as u8);
    out.push((bit_len & 0xFF) as u8);
    out.extend_from_slice(value);
    out
}

/// Compute the OpenPGP **v4 fingerprint** (RFC 4880 §12.2) of an RSA public
/// key from its big-endian `modulus`, `exponent`, and the key's `creation_time`
/// (Unix seconds).
///
/// The fingerprint is `SHA1(0x99 || len16 || body)`, where `body` is the
/// public-key packet body: `04` (version) || `creation_time` (4 big-endian
/// bytes) || `01` (RSA algorithm id) || MPI(`modulus`) || MPI(`exponent`), and
/// `len16` is the 2-byte big-endian length of `body`. The `creation_time` must
/// equal the value later written with [`put_generation_time`], or the card and
/// `gpg` will compute different fingerprints for the same key.
#[must_use]
pub fn rsa_v4_fingerprint(modulus: &[u8], exponent: &[u8], creation_time: u32) -> [u8; 20] {
    let m = mpi(modulus);
    let e = mpi(exponent);
    let ct = creation_time.to_be_bytes();
    let mut body = Vec::with_capacity(1 + 4 + 1 + m.len() + e.len());
    body.push(0x04); // packet version
    body.extend_from_slice(&ct); // key creation time
    body.push(0x01); // public-key algorithm: RSA
    body.extend_from_slice(&m);
    body.extend_from_slice(&e);

    v4_fingerprint_envelope(&body)
}

/// Wrap a v4 public-key packet `body` in the old-format CTB envelope and
/// hash it: `SHA1(0x99 || len16 || body)`. Shared by [`rsa_v4_fingerprint`]
/// and [`ecc_v4_fingerprint`].
fn v4_fingerprint_envelope(body: &[u8]) -> [u8; 20] {
    let len = body.len() as u16;
    let mut hashed = Vec::with_capacity(3 + body.len());
    hashed.push(0x99); // old-format CTB: public-key packet, two-octet length
    hashed.push((len >> 8) as u8);
    hashed.push((len & 0xFF) as u8);
    hashed.extend_from_slice(body);

    keyroost_proto::sha1::sha1(&hashed)
}

/// RFC 6637 §9 KDF parameters an ECDH key's public-key packet carries:
/// `03 01 <hash id> <cipher id>`, chosen by curve size exactly as GnuPG's
/// `ecdh_params()` does (SHA-256/AES-128 up to 256 bits, SHA-384/AES-192 up
/// to 384, SHA-512/AES-256 above). The card does not store these, yet the v4
/// fingerprint hashes them — so keyroost must pick what gpg will pick, or the
/// two disagree on the key's identity.
#[must_use]
pub const fn ecdh_kdf_params(curve: Curve) -> [u8; 4] {
    let bits = curve.bits();
    if bits <= 256 {
        [0x03, 0x01, 0x08, 0x07]
    } else if bits <= 384 {
        [0x03, 0x01, 0x09, 0x08]
    } else {
        [0x03, 0x01, 0x0A, 0x09]
    }
}

/// Compute the OpenPGP **v4 fingerprint** of an ECC public key.
///
/// Body: `04` || creation time || algorithm id ([`EccKind::id`]) || OID length
/// || curve OID || MPI(point) || (ECDH only) [`ecdh_kdf_params`]. For the
/// 25519 curves the MPI is over `0x40 || point` (RFC 7748 form as OpenPGP
/// carries it); a `point` that already starts with `0x40` and is 33 bytes is
/// used as-is. The envelope (`SHA1(0x99 || len16 || body)`) is shared with
/// [`rsa_v4_fingerprint`].
#[must_use]
pub fn ecc_v4_fingerprint(
    kind: EccKind,
    curve: Curve,
    point: &[u8],
    creation_time: u32,
) -> [u8; 20] {
    let packet_point: Vec<u8> = if curve.is_25519() && point.len() == 32 {
        let mut p = Vec::with_capacity(33);
        p.push(0x40);
        p.extend_from_slice(point);
        p
    } else {
        point.to_vec()
    };
    let oid = curve.oid();
    let p = mpi(&packet_point);
    let mut body = Vec::with_capacity(1 + 4 + 1 + 1 + oid.len() + p.len() + 4);
    body.push(0x04);
    body.extend_from_slice(&creation_time.to_be_bytes());
    body.push(kind.id());
    body.push(oid.len() as u8);
    body.extend_from_slice(oid);
    body.extend_from_slice(&p);
    if kind == EccKind::Ecdh {
        body.extend_from_slice(&ecdh_kdf_params(curve));
    }
    v4_fingerprint_envelope(&body)
}

/// Fingerprint of `key` under the slot's `attrs`: RSA via
/// [`rsa_v4_fingerprint`], ECC via [`ecc_v4_fingerprint`]. A key whose shape
/// doesn't match the attributes (an RSA key with ECC attributes or vice
/// versa) is [`ParseError::UnsupportedAlgorithm`] — a wrong fingerprint must
/// never be written to the card.
pub fn v4_fingerprint(
    key: &PublicKey,
    attrs: &AlgorithmAttributes,
    creation_time: u32,
) -> Result<[u8; 20], ParseError> {
    match (key, attrs) {
        (PublicKey::Rsa { modulus, exponent }, AlgorithmAttributes::Rsa(_)) => {
            Ok(rsa_v4_fingerprint(modulus, exponent, creation_time))
        }
        (PublicKey::Ecc { point }, AlgorithmAttributes::Ecc { kind, curve, .. }) => {
            Ok(ecc_v4_fingerprint(*kind, *curve, point, creation_time))
        }
        _ => Err(ParseError::UnsupportedAlgorithm),
    }
}

// ---------------------------------------------------------------------------
// Key algorithms (algorithm attributes, OpenPGP Card spec v3.4 §4.4.3.9-11)
// ---------------------------------------------------------------------------

/// An elliptic curve an OpenPGP card can hold a key on, identified on the wire
/// by its bare OID body (no DER `06 len` header) inside the slot's algorithm
/// attributes. The 25519 pair is split by *use* — Ed25519 signs, X25519 agrees
/// keys — so each is its own curve here, as in the OID registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    Ed25519,
    X25519,
    NistP256,
    NistP384,
    NistP521,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

impl Curve {
    /// Every curve this crate models, in display order.
    pub const ALL: [Curve; 9] = [
        Curve::Ed25519,
        Curve::X25519,
        Curve::NistP256,
        Curve::NistP384,
        Curve::NistP521,
        Curve::Secp256k1,
        Curve::BrainpoolP256r1,
        Curve::BrainpoolP384r1,
        Curve::BrainpoolP512r1,
    ];

    /// The curve's OID body as the card stores it after the algorithm id.
    #[must_use]
    pub const fn oid(self) -> &'static [u8] {
        match self {
            // 1.3.6.1.4.1.11591.15.1
            Curve::Ed25519 => &[0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01],
            // 1.3.6.1.4.1.3029.1.5.1
            Curve::X25519 => &[0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01],
            // 1.2.840.10045.3.1.7
            Curve::NistP256 => &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
            // 1.3.132.0.34
            Curve::NistP384 => &[0x2B, 0x81, 0x04, 0x00, 0x22],
            // 1.3.132.0.35
            Curve::NistP521 => &[0x2B, 0x81, 0x04, 0x00, 0x23],
            // 1.3.132.0.10
            Curve::Secp256k1 => &[0x2B, 0x81, 0x04, 0x00, 0x0A],
            // 1.3.36.3.3.2.8.1.1.7 / .11 / .13
            Curve::BrainpoolP256r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x07],
            Curve::BrainpoolP384r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0B],
            Curve::BrainpoolP512r1 => &[0x2B, 0x24, 0x03, 0x03, 0x02, 0x08, 0x01, 0x01, 0x0D],
        }
    }

    /// Resolve a bare OID body to a curve.
    #[must_use]
    pub fn from_oid(oid: &[u8]) -> Option<Curve> {
        Curve::ALL.into_iter().find(|c| c.oid() == oid)
    }

    /// Human label (GnuPG's spelling where it has one).
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Curve::Ed25519 => "Ed25519",
            Curve::X25519 => "X25519",
            Curve::NistP256 => "NIST P-256",
            Curve::NistP384 => "NIST P-384",
            Curve::NistP521 => "NIST P-521",
            Curve::Secp256k1 => "secp256k1",
            Curve::BrainpoolP256r1 => "brainpoolP256r1",
            Curve::BrainpoolP384r1 => "brainpoolP384r1",
            Curve::BrainpoolP512r1 => "brainpoolP512r1",
        }
    }

    /// Field size in bits — selects the RFC 6637 ECDH KDF parameters.
    #[must_use]
    pub const fn bits(self) -> u16 {
        match self {
            Curve::Ed25519 | Curve::X25519 => 255,
            Curve::NistP256 | Curve::Secp256k1 | Curve::BrainpoolP256r1 => 256,
            Curve::NistP384 | Curve::BrainpoolP384r1 => 384,
            Curve::NistP521 => 521,
            Curve::BrainpoolP512r1 => 512,
        }
    }

    /// Bytes of a private scalar (and field element) on this curve: the
    /// width the card wants the `92` key-import field padded to. The 25519
    /// pair, P-256, secp256k1 and brainpoolP256r1 are 32; P-384 and
    /// brainpoolP384r1 48; brainpoolP512r1 64; P-521 66.
    #[must_use]
    pub const fn field_len(self) -> usize {
        match self {
            Curve::Ed25519
            | Curve::X25519
            | Curve::NistP256
            | Curve::Secp256k1
            | Curve::BrainpoolP256r1 => 32,
            Curve::NistP384 | Curve::BrainpoolP384r1 => 48,
            Curve::BrainpoolP512r1 => 64,
            Curve::NistP521 => 66,
        }
    }

    /// Whether the public point is the 32-byte 25519 form (which the OpenPGP
    /// packet prefixes with `0x40`) rather than an uncompressed `04||X||Y`.
    #[must_use]
    pub const fn is_25519(self) -> bool {
        matches!(self, Curve::Ed25519 | Curve::X25519)
    }
}

/// The ECC algorithm id an attributes object starts with — which of the three
/// ECC operations the slot performs. The values coincide with the OpenPGP
/// public-key algorithm ids (RFC 4880 §9.1 / RFC 6637 §5), so the same byte
/// goes into the v4 fingerprint packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EccKind {
    /// `0x12` — ECDH (decryption slot).
    Ecdh,
    /// `0x13` — ECDSA (signature / authentication slots, Weierstrass curves).
    Ecdsa,
    /// `0x16` — EdDSA (signature / authentication slots, Ed25519).
    EdDsa,
}

impl EccKind {
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            EccKind::Ecdh => 0x12,
            EccKind::Ecdsa => 0x13,
            EccKind::EdDsa => 0x16,
        }
    }

    #[must_use]
    pub const fn from_id(id: u8) -> Option<EccKind> {
        match id {
            0x12 => Some(EccKind::Ecdh),
            0x13 => Some(EccKind::Ecdsa),
            0x16 => Some(EccKind::EdDsa),
            _ => None,
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            EccKind::Ecdh => "ECDH",
            EccKind::Ecdsa => "ECDSA",
            EccKind::EdDsa => "EdDSA",
        }
    }
}

/// A key algorithm a user can ask a slot to be set to. RSA sizes plus every
/// [`Curve`]; the ECC *kind* (ECDH vs ECDSA/EdDSA) follows from the slot, see
/// [`KeyAlg::attributes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    Ed25519,
    X25519,
    NistP256,
    NistP384,
    NistP521,
    Secp256k1,
    BrainpoolP256r1,
    BrainpoolP384r1,
    BrainpoolP512r1,
}

/// The requested algorithm cannot live in the requested slot: Ed25519 is a
/// signing curve (signature / authentication only) and X25519 a key-agreement
/// curve (decryption only). Reported rather than silently substituted, because
/// the substitute would be a different key than the one asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotMismatch {
    pub alg: KeyAlg,
    pub crt: KeyCrt,
}

impl core::fmt::Display for SlotMismatch {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.alg {
            KeyAlg::Ed25519 => write!(
                f,
                "Ed25519 is a signing curve and cannot go in the decryption slot; use X25519 there"
            ),
            KeyAlg::X25519 => write!(
                f,
                "X25519 is a key-agreement curve and only fits the decryption slot; use Ed25519 for signing or authentication"
            ),
            _ => write!(f, "{} cannot be used in the {:?} slot", self.alg.label(), self.crt),
        }
    }
}

impl std::error::Error for SlotMismatch {}

impl KeyAlg {
    /// Every algorithm, in menu order: RSA sizes first, then the curves.
    pub const ALL: [KeyAlg; 12] = [
        KeyAlg::Rsa2048,
        KeyAlg::Rsa3072,
        KeyAlg::Rsa4096,
        KeyAlg::Ed25519,
        KeyAlg::X25519,
        KeyAlg::NistP256,
        KeyAlg::NistP384,
        KeyAlg::NistP521,
        KeyAlg::Secp256k1,
        KeyAlg::BrainpoolP256r1,
        KeyAlg::BrainpoolP384r1,
        KeyAlg::BrainpoolP512r1,
    ];

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            KeyAlg::Rsa2048 => "RSA-2048",
            KeyAlg::Rsa3072 => "RSA-3072",
            KeyAlg::Rsa4096 => "RSA-4096",
            KeyAlg::Ed25519 => Curve::Ed25519.label(),
            KeyAlg::X25519 => Curve::X25519.label(),
            KeyAlg::NistP256 => Curve::NistP256.label(),
            KeyAlg::NistP384 => Curve::NistP384.label(),
            KeyAlg::NistP521 => Curve::NistP521.label(),
            KeyAlg::Secp256k1 => Curve::Secp256k1.label(),
            KeyAlg::BrainpoolP256r1 => Curve::BrainpoolP256r1.label(),
            KeyAlg::BrainpoolP384r1 => Curve::BrainpoolP384r1.label(),
            KeyAlg::BrainpoolP512r1 => Curve::BrainpoolP512r1.label(),
        }
    }

    /// The curve, for the ECC algorithms; `None` for RSA.
    #[must_use]
    pub const fn curve(self) -> Option<Curve> {
        match self {
            KeyAlg::Rsa2048 | KeyAlg::Rsa3072 | KeyAlg::Rsa4096 => None,
            KeyAlg::Ed25519 => Some(Curve::Ed25519),
            KeyAlg::X25519 => Some(Curve::X25519),
            KeyAlg::NistP256 => Some(Curve::NistP256),
            KeyAlg::NistP384 => Some(Curve::NistP384),
            KeyAlg::NistP521 => Some(Curve::NistP521),
            KeyAlg::Secp256k1 => Some(Curve::Secp256k1),
            KeyAlg::BrainpoolP256r1 => Some(Curve::BrainpoolP256r1),
            KeyAlg::BrainpoolP384r1 => Some(Curve::BrainpoolP384r1),
            KeyAlg::BrainpoolP512r1 => Some(Curve::BrainpoolP512r1),
        }
    }

    /// Modulus size, for the RSA algorithms; `None` for the curves.
    #[must_use]
    pub const fn rsa_bits(self) -> Option<u16> {
        match self {
            KeyAlg::Rsa2048 => Some(2048),
            KeyAlg::Rsa3072 => Some(3072),
            KeyAlg::Rsa4096 => Some(4096),
            _ => None,
        }
    }

    /// Which ECC operation this algorithm performs in `crt`'s slot: ECDH in the
    /// decryption slot, EdDSA for Ed25519 elsewhere, ECDSA for the Weierstrass
    /// curves elsewhere. Errors for RSA (no ECC kind) are not possible — RSA is
    /// handled by [`KeyAlg::attributes`] directly; this returns [`SlotMismatch`]
    /// for the 25519 curve/slot combinations that don't exist.
    pub fn ecc_kind(self, crt: KeyCrt) -> Result<EccKind, SlotMismatch> {
        let mismatch = SlotMismatch { alg: self, crt };
        match (self, crt) {
            (KeyAlg::Ed25519, KeyCrt::Decrypt) | (KeyAlg::X25519, KeyCrt::Sign | KeyCrt::Auth) => {
                Err(mismatch)
            }
            (KeyAlg::Ed25519, _) => Ok(EccKind::EdDsa),
            (_, KeyCrt::Decrypt) => Ok(EccKind::Ecdh),
            (_, _) => Ok(EccKind::Ecdsa),
        }
    }

    /// The algorithm-attributes value to PUT DATA into `crt`'s `C1`/`C2`/`C3`
    /// so the next GENERATE produces this kind of key.
    ///
    /// RSA: `01 | n_bits(2) | e_bits = 0x0020 | format = 0x00` — the shape GnuPG
    /// writes; the card may answer a later read with its own import-format
    /// byte, which [`parse_algorithm_attributes`] reports faithfully. ECC:
    /// `<ecc kind id> | <curve OID body>`.
    pub fn attributes(self, crt: KeyCrt) -> Result<Vec<u8>, SlotMismatch> {
        if let Some(bits) = self.rsa_bits() {
            return Ok(vec![
                0x01,
                (bits >> 8) as u8,
                (bits & 0xFF) as u8,
                0x00,
                0x20,
                0x00,
            ]);
        }
        let kind = self.ecc_kind(crt)?;
        let curve = self.curve().expect("non-RSA KeyAlg has a curve");
        let mut out = Vec::with_capacity(1 + curve.oid().len());
        out.push(kind.id());
        out.extend_from_slice(curve.oid());
        Ok(out)
    }
}

/// `PUT DATA C1`/`C2`/`C3` — write the algorithm attributes of `crt`'s slot
/// (see [`KeyCrt::algo_attr_tag`]; build `attr` with [`KeyAlg::attributes`]).
///
/// Requires PW3. **Changing a slot's algorithm wipes the key in that slot** on
/// every card that allows the change at all (OpenPGP Card spec v3.4 §4.4.3.9);
/// the transport only does this immediately before a GENERATE that overwrites
/// the slot anyway. Cards that don't allow it answer with an error status.
#[must_use]
pub fn put_algorithm_attributes(crt: KeyCrt, attr: &[u8]) -> Vec<u8> {
    put_data(crt.algo_attr_tag(), attr)
}

// ---------------------------------------------------------------------------
// Key import (PUT DATA, Extended Header List)
// ---------------------------------------------------------------------------

/// RSA private key material needed to import a key into a card slot.
///
/// All fields are big-endian, unsigned, with leading zero padding already
/// stripped by the caller. ([`extended_header_list`] also strips a single
/// defensive leading `0x00` from each field, as DER `INTEGER` encodings of
/// positive values often carry one.)
///
/// The full Chinese-Remainder-Theorem set is carried so the builder can satisfy
/// whichever import format the card declares (see [`RsaImportFormat`]). Real
/// YubiKeys (5.7, verified) declare the **CRT** format and reject the bare
/// `e`/`p`/`q` triple with `SW=6A80` — they want the precomputed `u`, `dp`, `dq`
/// too. GnuPG's `do_writekey` sends exactly these; this mirrors it. Cards that
/// declare the *standard* format simply ignore the CRT components (and the
/// modulus). The mapping to the OpenPGP `7F48` tags is: `91`=e, `92`=p, `93`=q,
/// `94`=u, `95`=dp, `96`=dq, `97`=n (OpenPGP Card spec v3.4, §4.4.3.12).
///
/// `Debug` shows the public exponent and the modulus length only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RsaPrivateKeyParts<'a> {
    /// Public exponent `e`, big-endian (commonly `01 00 01`).
    pub e: &'a [u8],
    /// Prime `p`, big-endian.
    pub p: &'a [u8],
    /// Prime `q`, big-endian.
    pub q: &'a [u8],
    /// CRT coefficient `u = q⁻¹ mod p` (OpenPGP tag `94`, "PQ").
    pub u: &'a [u8],
    /// `dp = d mod (p−1)` (OpenPGP tag `95`, "DP1").
    pub dp: &'a [u8],
    /// `dq = d mod (q−1)` (OpenPGP tag `96`, "DQ1").
    pub dq: &'a [u8],
    /// Modulus `n` (OpenPGP tag `97`); emitted only for the `*WithModulus`
    /// import formats, ignored otherwise.
    pub n: &'a [u8],
}

/// The RSA private-key import format a card accepts, taken from byte 5 of its
/// algorithm-attributes object (`C1`/`C2`/`C3`; OpenPGP Card spec v3.4 §4.4.3.10).
///
/// The card *dictates* this — the host must send the matching component set or
/// the card rejects the import. (GnuPG reads the same byte and branches on it.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RsaImportFormat {
    /// `0x00` — standard: `e`, `p`, `q` only (card recomputes the rest).
    Standard,
    /// `0x01` — standard plus the modulus `n`.
    StandardWithModulus,
    /// `0x02` — CRT: `e`, `p`, `q`, `u`, `dp`, `dq`.
    Crt,
    /// `0x03` — CRT plus the modulus `n`.
    CrtWithModulus,
}

impl RsaImportFormat {
    /// Decode the import-format byte (byte 5 of the RSA algorithm attributes).
    #[must_use]
    pub const fn from_attr_byte(b: u8) -> Option<Self> {
        match b {
            0x00 => Some(Self::Standard),
            0x01 => Some(Self::StandardWithModulus),
            0x02 => Some(Self::Crt),
            0x03 => Some(Self::CrtWithModulus),
            _ => None,
        }
    }

    /// Whether this format carries the CRT components `u`, `dp`, `dq`.
    #[must_use]
    pub const fn includes_crt(self) -> bool {
        matches!(self, Self::Crt | Self::CrtWithModulus)
    }

    /// Whether this format carries the modulus `n` (tag `97`).
    #[must_use]
    pub const fn includes_modulus(self) -> bool {
        matches!(self, Self::StandardWithModulus | Self::CrtWithModulus)
    }
}

/// RSA key attributes parsed from an algorithm-attributes object (`C1`/`C2`/`C3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsaAttributes {
    /// Modulus size in bits (e.g. 2048).
    pub n_bits: u16,
    /// Public-exponent field size in bits — fixes the byte length the card
    /// expects for `e` on import (`(e_bits + 7) / 8`, right-justified).
    pub e_bits: u16,
    /// The import format the card accepts.
    pub format: RsaImportFormat,
}

/// Parse the RSA algorithm attributes (`01 | n_bits | e_bits | [format]`).
///
/// The leading byte must be `0x01` (RSA). The format byte is optional: a 5-byte
/// attribute (no format byte) is treated as [`RsaImportFormat::Standard`], per
/// the spec and GnuPG. Returns [`ParseError::UnsupportedAlgorithm`] for a
/// non-RSA object, [`ParseError::UnexpectedLength`] for a short/garbled one.
pub fn parse_rsa_algorithm_attributes(attr: &[u8]) -> Result<RsaAttributes, ParseError> {
    if attr.first() != Some(&0x01) {
        return Err(ParseError::UnsupportedAlgorithm);
    }
    if attr.len() < 5 {
        return Err(ParseError::UnexpectedLength);
    }
    let n_bits = u16::from_be_bytes([attr[1], attr[2]]);
    let e_bits = u16::from_be_bytes([attr[3], attr[4]]);
    let format = match attr.get(5) {
        Some(&b) => RsaImportFormat::from_attr_byte(b).ok_or(ParseError::UnexpectedLength)?,
        None => RsaImportFormat::Standard,
    };
    Ok(RsaAttributes {
        n_bits,
        e_bits,
        format,
    })
}

/// A slot's algorithm attributes (`C1`/`C2`/`C3`), decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmAttributes {
    /// `01 | n_bits | e_bits | [format]`.
    Rsa(RsaAttributes),
    /// `<12|13|16> | <curve OID body> | [FF]`. The optional trailing `FF` means
    /// the card wants ECC private-key imports to carry the public point too
    /// (spec §4.4.3.10) — recorded, not acted on: ECC import is not in this
    /// crate.
    Ecc {
        kind: EccKind,
        curve: Curve,
        import_with_public_key: bool,
    },
}

impl AlgorithmAttributes {
    /// The [`KeyAlg`] this is, if it's one keyroost offers (RSA 2048/3072/4096
    /// or a modelled curve); `None` for e.g. RSA-1024.
    #[must_use]
    pub fn key_alg(&self) -> Option<KeyAlg> {
        match *self {
            AlgorithmAttributes::Rsa(r) => match r.n_bits {
                2048 => Some(KeyAlg::Rsa2048),
                3072 => Some(KeyAlg::Rsa3072),
                4096 => Some(KeyAlg::Rsa4096),
                _ => None,
            },
            AlgorithmAttributes::Ecc { curve, .. } => {
                KeyAlg::ALL.into_iter().find(|a| a.curve() == Some(curve))
            }
        }
    }

    /// Display form: `RSA-2048`, `EdDSA Ed25519`, `ECDH X25519`, `ECDSA NIST P-256`.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            AlgorithmAttributes::Rsa(r) => format!("RSA-{}", r.n_bits),
            AlgorithmAttributes::Ecc { kind, curve, .. } => {
                format!("{} {}", kind.label(), curve.label())
            }
        }
    }
}

/// Parse a slot's algorithm attributes of any algorithm this crate models.
///
/// Errors: [`ParseError::UnexpectedLength`] for an empty object or a short RSA
/// one; [`ParseError::UnsupportedAlgorithm`] for an unknown algorithm id or an
/// ECC OID that isn't a modelled [`Curve`]. Use
/// [`describe_algorithm_attributes`] where a failure must still render.
pub fn parse_algorithm_attributes(attr: &[u8]) -> Result<AlgorithmAttributes, ParseError> {
    let Some(&id) = attr.first() else {
        return Err(ParseError::UnexpectedLength);
    };
    if id == 0x01 {
        return parse_rsa_algorithm_attributes(attr).map(AlgorithmAttributes::Rsa);
    }
    let kind = EccKind::from_id(id).ok_or(ParseError::UnsupportedAlgorithm)?;
    let oid = &attr[1..];
    // The optional trailing import-format byte is `00` or `FF` (spec
    // §4.4.3.10); GnuPG (scd/app-openpgp.c) strips either, and its YubiKey
    // branch additionally tolerates a bogus trailing byte on 5.2 firmware by
    // retrying with the last byte dropped. Mirror that: try the OID as-is
    // first, and only if that fails, retry with the last byte dropped —
    // remembering "with public key" only when the dropped byte was actually
    // `FF`. No modelled OID ends in `00` or `FF` (OID last arcs are < 0x80),
    // so neither strip is ambiguous.
    let (curve, import_with_public_key) = match Curve::from_oid(oid) {
        Some(curve) => (curve, false),
        None => {
            let Some((&last, rest)) = oid.split_last() else {
                return Err(ParseError::UnsupportedAlgorithm);
            };
            let curve = Curve::from_oid(rest).ok_or(ParseError::UnsupportedAlgorithm)?;
            (curve, last == 0xFF)
        }
    };
    Ok(AlgorithmAttributes::Ecc {
        kind,
        curve,
        import_with_public_key,
    })
}

/// Best-effort display of raw algorithm attributes for status lines: the
/// [`AlgorithmAttributes::label`] when they parse, otherwise an honest
/// "unknown" rendering (`ECDSA (unknown curve <hex>)`, `algorithm 0x2A`), and
/// `none` for an empty object.
#[must_use]
pub fn describe_algorithm_attributes(attr: &[u8]) -> String {
    if let Ok(a) = parse_algorithm_attributes(attr) {
        return a.label();
    }
    match attr.first() {
        None => "none".to_string(),
        Some(&id) => match EccKind::from_id(id) {
            Some(kind) => {
                let hex: String = attr[1..].iter().map(|b| format!("{b:02x}")).collect();
                format!("{} (unknown curve {})", kind.label(), hex)
            }
            None if id == 0x01 => "RSA (malformed attributes)".to_string(),
            None => format!("algorithm 0x{id:02X}"),
        },
    }
}

/// Encode `n` as a minimal big-endian byte sequence (no leading zeros).
///
/// `0` encodes as a single `0x00` byte. Used to build BER length octets.
fn minimal_be(n: usize) -> Vec<u8> {
    if n == 0 {
        return vec![0x00];
    }
    let bytes = n.to_be_bytes();
    let first = bytes
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(bytes.len() - 1);
    bytes[first..].to_vec()
}

/// Encode a BER-TLV length field for a value of `len` bytes.
///
/// Short form (`< 0x80`) is a single byte. Long form emits `0x81` / `0x82`
/// (the `0x80` flag OR'd with the count of following octets) followed by the
/// minimal big-endian length. A realistic 4096-bit RSA `5F48` value (~518
/// bytes) is the largest object here and still fits in the `0x82` form.
fn ber_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![len as u8];
    }
    let value = minimal_be(len);
    let mut out = Vec::with_capacity(1 + value.len());
    out.push(0x80 | value.len() as u8);
    out.extend_from_slice(&value);
    out
}

/// Emit a full BER-TLV element: tag (1 or 2 bytes) + length + value.
///
/// A `tag` whose high byte is zero is emitted as a single byte; otherwise the
/// two bytes are emitted big-endian (e.g. `0x7F48` -> `7F 48`).
fn ber_tlv(tag: u16, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if tag > 0xFF {
        out.push((tag >> 8) as u8);
        out.push((tag & 0xFF) as u8);
    } else {
        out.push(tag as u8);
    }
    out.extend_from_slice(&ber_len(value.len()));
    out.extend_from_slice(value);
    out
}

/// Encode a single `7F48` Cardholder Private Key Template entry: the `tag` byte
/// followed by the field's byte length as a **BER length** — *with no value*.
///
/// In the `7F48` template each tag's BER *length* directly carries the byte
/// length of the corresponding field in `5F48`; there is no value payload (it
/// lives in `5F48`). So a 3-byte exponent under tag `0x91` becomes `91 03`, and
/// a 128-byte prime under `0x92` becomes `92 81 80` (long-form BER length).
/// This matches GnuPG's `add_tlv(tp, tag, len)` and ykman's
/// `Tlv(tag, value)[:-len]`; the earlier `91 01 03` form (a TLV whose value was
/// the length) was malformed and the card rejected the import with `SW=6A80`.
fn key_template_entry(tag: u8, field_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 3);
    out.push(tag);
    out.extend_from_slice(&ber_len(field_len));
    out
}

/// Strip a single leading `0x00` byte if present (defensive; positive DER
/// `INTEGER`s carry one). Never strips the value down to empty.
fn strip_leading_zero(field: &[u8]) -> &[u8] {
    if field.len() > 1 && field[0] == 0x00 {
        &field[1..]
    } else {
        field
    }
}

/// The key's public exponent is wider than the exponent field the card
/// declared in its algorithm attributes, so the import cannot be built
/// faithfully — truncating would import a *different* key. `e_bits` is
/// device-supplied, so a buggy or hostile card can force this; it must
/// surface as an error, never a panic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExponentTooWide {
    /// Minimal big-endian byte length of the key's exponent.
    pub e_len: usize,
    /// Byte width of the card-declared field: `(e_bits + 7) / 8`.
    pub field_len: usize,
}

impl core::fmt::Display for ExponentTooWide {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "RSA exponent ({} bytes) is wider than the card's declared exponent field ({} bytes)",
            self.e_len, self.field_len
        )
    }
}

impl std::error::Error for ExponentTooWide {}

/// Right-justify the public exponent into a fixed `reqlen`-byte field,
/// zero-padding on the left.
///
/// The card declares the exponent size it expects via `e_bits` in its
/// algorithm attributes; the import must present exactly `(e_bits + 7) / 8`
/// bytes (GnuPG does the same — see `build_privkey_template`). For the usual
/// `e = 65537` and a card declaring `e_bits = 32` this turns `01 00 01` into
/// `00 01 00 01`. An exponent wider than the declared field can't be imported
/// faithfully — truncating it would import a *different* key — and `reqlen`
/// derives from the device-supplied `e_bits`, so that case is a typed
/// [`ExponentTooWide`] error, never a panic.
fn pad_exponent(e: &[u8], reqlen: usize) -> Result<Vec<u8>, ExponentTooWide> {
    let e = strip_leading_zero(e);
    if e.len() > reqlen {
        return Err(ExponentTooWide {
            e_len: e.len(),
            field_len: reqlen,
        });
    }
    let mut out = vec![0u8; reqlen];
    out[reqlen - e.len()..].copy_from_slice(e);
    Ok(out)
}

/// True when exponent `e` fits the card's declared exponent field, `e_bits`
/// wide. Cheap pre-check for callers that want to reject a device-supplied
/// `e_bits` (e.g. from [`parse_rsa_algorithm_attributes`]) before doing any
/// build work — the transport layer does, as redundant defense. The builders
/// themselves ([`import_rsa_key`] / [`extended_header_list`]) return
/// [`ExponentTooWide`] on the same condition, so skipping this check cannot
/// panic.
#[must_use]
pub fn rsa_exponent_fits(e: &[u8], e_bits: u16) -> bool {
    strip_leading_zero(e).len() <= e_bits.div_ceil(8) as usize
}

/// Build just the `0x4D` Extended Header List object for an RSA key import
/// (OpenPGP Card spec v3.4, §4.4.3.12). Returned *without* the APDU wrapper so
/// it can be unit-tested directly; see [`import_rsa_key`] for the full command.
///
/// Layout:
///
/// ```text
/// 4D <len>
///    <CRT>                          empty control reference template: B6 00 / B8 00 / A4 00
///    7F48 <len> 91 .. 92 .. 93 ..   Cardholder Private Key Template: lengths of e, p, q
///    5F48 <len> <e><p><q>           Cardholder Private Key: the field bytes, same order
/// ```
///
/// Unlike GENERATE (which uses the same `B6`/`B8`/`A4` tag bytes), the CRT
/// here is *empty* (length `0x00`). Which components are emitted depends on
/// `format`: the standard triple `e`, `p`, `q`, optionally the CRT components
/// `u`, `dp`, `dq` and/or the modulus `n` (see [`RsaImportFormat`]). `e` is
/// right-justified to `(e_bits + 7) / 8` bytes (see the internal
/// `pad_exponent` helper); the
/// other fields keep their minimal big-endian length, and `7F48` declares each
/// length so the card can split `5F48` correctly.
pub fn extended_header_list(
    crt: KeyCrt,
    key: &RsaPrivateKeyParts,
    format: RsaImportFormat,
    e_bits: u16,
) -> Result<Vec<u8>, ExponentTooWide> {
    let e = pad_exponent(key.e, e_bits.div_ceil(8) as usize)?;
    let p = strip_leading_zero(key.p);
    let q = strip_leading_zero(key.q);
    let u = strip_leading_zero(key.u);
    let dp = strip_leading_zero(key.dp);
    let dq = strip_leading_zero(key.dq);
    let n = strip_leading_zero(key.n);

    // Empty CRT selecting the slot: e.g. B6 00.
    let crt_body = [crt.tag(), 0x00];

    // Cardholder Private Key Template (7F48): the byte length of each field, in
    // the spec's tag order — 91 e, 92 p, 93 q, [94 u, 95 dp, 96 dq], [97 n].
    let mut template = Vec::new();
    template.extend_from_slice(&key_template_entry(0x91, e.len()));
    template.extend_from_slice(&key_template_entry(0x92, p.len()));
    template.extend_from_slice(&key_template_entry(0x93, q.len()));
    if format.includes_crt() {
        template.extend_from_slice(&key_template_entry(0x94, u.len()));
        template.extend_from_slice(&key_template_entry(0x95, dp.len()));
        template.extend_from_slice(&key_template_entry(0x96, dq.len()));
    }
    if format.includes_modulus() {
        template.extend_from_slice(&key_template_entry(0x97, n.len()));
    }

    // Cardholder Private Key (5F48): the concatenated field bytes, same order.
    // This and `body` below carry the RSA private-key material (p, q, and the
    // CRT components); wipe them on drop. (`template` holds only field lengths,
    // and the returned 4D object is wrapped in Zeroizing by import_rsa_key.)
    let mut key_data = Zeroizing::new(Vec::new());
    key_data.extend_from_slice(&e);
    key_data.extend_from_slice(p);
    key_data.extend_from_slice(q);
    if format.includes_crt() {
        key_data.extend_from_slice(u);
        key_data.extend_from_slice(dp);
        key_data.extend_from_slice(dq);
    }
    if format.includes_modulus() {
        key_data.extend_from_slice(n);
    }

    // Assemble the 4D value, then wrap the whole thing in the 4D tag/length.
    let mut body = Zeroizing::new(Vec::new());
    body.extend_from_slice(&crt_body);
    body.extend_from_slice(&ber_tlv(0x7F48, &template));
    body.extend_from_slice(&Zeroizing::new(ber_tlv(0x5F48, &key_data)));

    Ok(ber_tlv(0x4D, &body))
}

/// Build an *extended-length* command APDU: `CLA INS P1 P2 00 Lc-hi Lc-lo DATA`.
///
/// The standard short-form [`build_apdu`] caps `Lc` at one byte (255 bytes of
/// data). A 2048-bit RSA import exceeds that, so we emit the 3-byte extended
/// `Lc` (a `0x00` marker plus the 2-byte big-endian length) and no `Le`.
///
/// The alternative is ISO command chaining (`CLA` bit `0x10`), which YubiKeys
/// also support; extended length is simpler and YubiKeys advertise the
/// capability in their historical bytes, so we use it here.
///
/// # Panics
/// Panics if `data.len()` exceeds `0xFFFF` (no OpenPGP import object is that
/// large).
fn build_apdu_extended(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8]) -> Vec<u8> {
    assert!(data.len() <= 0xFFFF, "APDU data too long for extended Lc");
    let lc = data.len() as u16;
    let mut out = Vec::with_capacity(7 + data.len());
    out.extend_from_slice(&[cla, ins, p1, p2, 0x00, (lc >> 8) as u8, (lc & 0xFF) as u8]);
    out.extend_from_slice(data);
    out
}

/// Build the full PUT DATA APDU that imports an RSA private key into `crt`'s
/// slot: `00 DB 3F FF <extended Lc> <4D extended header list>` (odd PUT DATA;
/// see [`INS_PUT_DATA_ODD`]).
///
/// P1-P2 = `0x3FFF` selects the Extended Header List data object (OpenPGP Card
/// spec v3.4, §4.4.3.12). The body is always emitted as an extended-length
/// APDU (see the internal `build_apdu_extended` helper) — even small synthetic
/// keys use the
/// extended framing, matching the realistic 2048/4096-bit case.
///
/// The caller must have a verified PW3 (admin) session for the card to accept
/// the import; this layer only frames the bytes.
/// ISO 7816 "odd" PUT DATA instruction (`0xDB`). Key import addresses the
/// Extended Header List DO (`3FFF`) via this *odd* instruction, not the normal
/// PUT DATA (`0xDA`) — GnuPG's `do_writekey` uses `iso7816_put_data_odd` for the
/// same reason. Using `0xDA` here makes the card reject with `SW=6B00`.
pub const INS_PUT_DATA_ODD: u8 = 0xDB;

pub fn import_rsa_key(
    crt: KeyCrt,
    key: &RsaPrivateKeyParts,
    format: RsaImportFormat,
    e_bits: u16,
) -> Result<Vec<u8>, ExponentTooWide> {
    let header_list = Zeroizing::new(extended_header_list(crt, key, format, e_bits)?);
    Ok(build_apdu_extended(
        0x00,
        INS_PUT_DATA_ODD,
        0x3F,
        0xFF,
        &header_list,
    ))
}

/// Build an "odd" PUT DATA (`0xDB`) as an **ISO 7816 command-chaining**
/// sequence: split `data` into chunks of at most `max_chunk` bytes, every chunk
/// but the last carrying the chaining class bit (CLA `0x10`) and the final one
/// CLA `0x00`. Each chunk is a case-3 APDU `CLA DB <p1> <p2> <Lc> <chunk>`.
///
/// This is the fallback to the single extended-length APDU ([`import_rsa_key`])
/// for cards/readers that don't accept an extended `Lc`. GnuPG uses 254-byte
/// chunks here (`exmode = -254`); pass `max_chunk = 254` to match. The card
/// reassembles the chunks into one logical command, so the reassembled bodies
/// are byte-identical to the extended-length APDU's data field.
///
/// # Panics
/// Panics if `max_chunk` is 0 or greater than 255 (a single-byte `Lc` can't
/// exceed 255).
#[must_use]
pub fn put_data_odd_chained(p1: u8, p2: u8, data: &[u8], max_chunk: usize) -> Vec<Vec<u8>> {
    assert!(
        (1..=255).contains(&max_chunk),
        "command-chaining chunk size must be 1..=255"
    );
    if data.is_empty() {
        return vec![vec![0x00, INS_PUT_DATA_ODD, p1, p2, 0x00]];
    }
    let chunks: Vec<&[u8]> = data.chunks(max_chunk).collect();
    let last = chunks.len() - 1;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, chunk)| {
            let cla = if i < last { 0x10 } else { 0x00 };
            let mut apdu = Vec::with_capacity(5 + chunk.len());
            apdu.extend_from_slice(&[cla, INS_PUT_DATA_ODD, p1, p2, chunk.len() as u8]);
            apdu.extend_from_slice(chunk);
            apdu
        })
        .collect()
}

/// Command-chaining form of [`import_rsa_key`]: the same `4D` Extended Header
/// List, but emitted as a sequence of chained `0xDB` PUT DATA APDUs (see
/// [`put_data_odd_chained`]) instead of one extended-length APDU.
pub fn import_rsa_key_chained(
    crt: KeyCrt,
    key: &RsaPrivateKeyParts,
    format: RsaImportFormat,
    e_bits: u16,
    max_chunk: usize,
) -> Result<Vec<Vec<u8>>, ExponentTooWide> {
    let header_list = Zeroizing::new(extended_header_list(crt, key, format, e_bits)?);
    Ok(put_data_odd_chained(0x3F, 0xFF, &header_list, max_chunk))
}

/// ECC private key material for a card import: the private scalar and,
/// for cards that ask for it, the public point.
///
/// For ECDSA and ECDH `scalar` is the private scalar, big-endian. For
/// EdDSA it is the 32-byte Ed25519 seed (the card derives the scalar and
/// point from it, as for a generated key). `public` is the point as the
/// card returns it from READ PUBLIC KEY (`04||X||Y`, or the raw 32 bytes
/// for the 25519 curves); send it only when the slot's algorithm
/// attributes end in `0xFF` ("import with public key", OpenPGP Card spec
/// v3.4 §4.4.3.10), since other cards reject an unexpected `99`.
///
/// `Debug` shows the lengths only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EccPrivateKeyParts<'a> {
    /// The private scalar (or Ed25519 seed), big-endian.
    pub scalar: &'a [u8],
    /// The public point, sent as tag `99` when present.
    pub public: Option<&'a [u8]>,
}

impl core::fmt::Debug for RsaPrivateKeyParts<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RsaPrivateKeyParts")
            .field("e", &self.e)
            .field("n_len", &self.n.len())
            .finish_non_exhaustive()
    }
}

impl core::fmt::Debug for EccPrivateKeyParts<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EccPrivateKeyParts")
            .field("scalar_len", &self.scalar.len())
            .field("public_len", &self.public.map(<[u8]>::len))
            .finish()
    }
}

/// The private scalar is wider than the curve's field, so it is not a key
/// on that curve; padding works one way only, and cutting bytes off would
/// import a different key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScalarTooWide {
    /// Byte length of the scalar after dropping one leading zero.
    pub scalar_len: usize,
    /// The curve's field length ([`Curve::field_len`]).
    pub field_len: usize,
}

impl core::fmt::Display for ScalarTooWide {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "ECC private key ({} bytes) is wider than its curve's field ({} bytes)",
            self.scalar_len, self.field_len
        )
    }
}

impl std::error::Error for ScalarTooWide {}

/// Whether `scalar` fits a `field_len`-byte field the way
/// [`ecc_extended_header_list`] encodes it: at most `field_len` bytes, or
/// one byte more when that extra leading byte is zero. A check that builds
/// nothing, so it can run before any key material is copied.
#[must_use]
pub fn ecc_scalar_fits(scalar: &[u8], field_len: usize) -> bool {
    scalar.len() <= field_len || (scalar.len() == field_len + 1 && scalar[0] == 0x00)
}

/// Build the `0x4D` Extended Header List for an ECC key import (OpenPGP
/// Card spec v3.4, §4.4.3.12) — the ECC counterpart of
/// [`extended_header_list`]:
///
/// ```text
/// 4D <len>
///    <CRT>                     B6 00 / B8 00 / A4 00
///    7F48 <len> 92 .. [99 ..]  template: scalar length [, public length]
///    5F48 <len> <scalar>[<pub>] the field bytes, same order
/// ```
///
/// The scalar is left zero-padded to `field_len` bytes (an MPI drops
/// leading zeros, the card wants the full field — GnuPG pads the same
/// way); one leading zero beyond the field is dropped. A scalar still wider
/// than `field_len` is [`ScalarTooWide`].
pub fn ecc_extended_header_list(
    crt: KeyCrt,
    key: &EccPrivateKeyParts,
    field_len: usize,
) -> Result<Vec<u8>, ScalarTooWide> {
    let scalar = if key.scalar.len() > field_len {
        strip_leading_zero(key.scalar)
    } else {
        key.scalar
    };
    if !ecc_scalar_fits(key.scalar, field_len) {
        return Err(ScalarTooWide {
            scalar_len: scalar.len(),
            field_len,
        });
    }

    let mut template = key_template_entry(0x92, field_len);
    if let Some(public) = key.public {
        template.extend_from_slice(&key_template_entry(0x99, public.len()));
    }

    // The private scalar: wiped on drop, like the RSA builder's buffers.
    let mut key_data = Zeroizing::new(vec![0u8; field_len - scalar.len()]);
    key_data.extend_from_slice(scalar);
    if let Some(public) = key.public {
        key_data.extend_from_slice(public);
    }

    let mut body = Zeroizing::new(Vec::new());
    body.extend_from_slice(&[crt.tag(), 0x00]);
    body.extend_from_slice(&ber_tlv(0x7F48, &template));
    body.extend_from_slice(&Zeroizing::new(ber_tlv(0x5F48, &key_data)));

    Ok(ber_tlv(0x4D, &body))
}

/// The full PUT DATA APDU that imports an ECC private key into `crt`'s slot:
/// `00 DB 3F FF <extended Lc> <4D>` (see [`ecc_extended_header_list`] and
/// [`import_rsa_key`]). Requires a verified PW3; the slot's algorithm
/// attributes must already name the key's curve.
pub fn import_ecc_key(
    crt: KeyCrt,
    key: &EccPrivateKeyParts,
    field_len: usize,
) -> Result<Vec<u8>, ScalarTooWide> {
    let header_list = Zeroizing::new(ecc_extended_header_list(crt, key, field_len)?);
    Ok(build_apdu_extended(
        0x00,
        INS_PUT_DATA_ODD,
        0x3F,
        0xFF,
        &header_list,
    ))
}

/// Command-chaining form of [`import_ecc_key`] (see
/// [`put_data_odd_chained`]): the same `4D` object in links of at most
/// `max_chunk` bytes.
///
/// # Panics
/// Panics if `max_chunk` is 0 or greater than 255, as
/// [`put_data_odd_chained`] does.
pub fn import_ecc_key_chained(
    crt: KeyCrt,
    key: &EccPrivateKeyParts,
    field_len: usize,
    max_chunk: usize,
) -> Result<Vec<Vec<u8>>, ScalarTooWide> {
    let header_list = Zeroizing::new(ecc_extended_header_list(crt, key, field_len)?);
    Ok(put_data_odd_chained(0x3F, 0xFF, &header_list, max_chunk))
}

// ---------------------------------------------------------------------------
// BER-TLV parsing
// ---------------------------------------------------------------------------

/// Error returned by the response parsers.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// A TLV claimed more bytes than the buffer contained (or a tag/length ran
    /// off the end while being read).
    Truncated,
    /// A tag byte sequence was malformed (e.g. a high-tag-number first byte with
    /// no following byte, or a 3+ byte tag we do not model).
    BadTag,
    /// A length field was malformed or wider than we support (we accept short
    /// form and long form `81`/`82`; `83`+ is rejected).
    UnexpectedLength,
    /// A required tag was absent from the response.
    MissingTag(u16),
    /// An algorithm-attributes object named an algorithm we don't handle here
    /// (e.g. a non-RSA key where RSA was required for import).
    UnsupportedAlgorithm,
}

impl core::fmt::Display for ParseError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ParseError::Truncated => write!(f, "BER-TLV truncated: length exceeds buffer"),
            ParseError::BadTag => write!(f, "malformed BER-TLV tag"),
            ParseError::UnexpectedLength => write!(f, "malformed or unsupported BER-TLV length"),
            ParseError::MissingTag(t) => write!(f, "expected TLV tag {t:#06x} not present"),
            ParseError::UnsupportedAlgorithm => write!(f, "unsupported key algorithm"),
        }
    }
}

impl std::error::Error for ParseError {}

/// A single parsed BER-TLV borrowed from the response buffer.
///
/// `tag` is normalised to a `u16`: a 1-byte tag occupies the low byte (e.g.
/// `0x004F`), a 2-byte high tag fills both (e.g. `0x5F52`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// Tag, normalised to `u16` (see type docs).
    pub tag: u16,
    /// Whether the tag is *constructed* (bit 6 / `0x20` of the first tag byte
    /// set) and so carries nested TLVs, vs. primitive (a raw value). Used by
    /// [`find_nested`] to decide where to descend.
    pub constructed: bool,
    /// Value bytes (length already validated against the buffer).
    pub value: &'a [u8],
}

/// Read a BER-TLV tag at `buf[i..]`, returning `(tag_u16, bytes_consumed)`.
///
/// Supports the single-byte form and the high-tag-number form where the low 5
/// bits of the first byte are all set (`& 0x1F == 0x1F`), in which case a second
/// byte completes the tag (e.g. `5F 52`). Tags wider than two bytes (a second
/// byte with bit 7 set, indicating still more bytes) are rejected as
/// [`ParseError::BadTag`]; no OpenPGP Card object uses one.
fn read_tag(buf: &[u8], i: usize) -> Result<(u16, usize), ParseError> {
    let first = *buf.get(i).ok_or(ParseError::Truncated)?;
    if first & 0x1F != 0x1F {
        return Ok((u16::from(first), 1));
    }
    let second = *buf.get(i + 1).ok_or(ParseError::Truncated)?;
    // A set high bit on the second byte would mean a third tag byte follows.
    if second & 0x80 != 0 {
        return Err(ParseError::BadTag);
    }
    Ok(((u16::from(first) << 8) | u16::from(second), 2))
}

/// Read a BER-TLV length at `buf[i..]`, returning `(length, bytes_consumed)`.
///
/// Short form: a single byte `0x00..=0x7F` is the length. Long form: `0x81`
/// means the next byte is the length; `0x82` means the next two bytes are a
/// big-endian length. `0x80` (indefinite) and `0x83`+ are rejected as
/// [`ParseError::UnexpectedLength`].
fn read_len(buf: &[u8], i: usize) -> Result<(usize, usize), ParseError> {
    let first = *buf.get(i).ok_or(ParseError::Truncated)?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }
    match first {
        0x81 => {
            let n = *buf.get(i + 1).ok_or(ParseError::Truncated)?;
            Ok((usize::from(n), 2))
        }
        0x82 => {
            let hi = *buf.get(i + 1).ok_or(ParseError::Truncated)?;
            let lo = *buf.get(i + 2).ok_or(ParseError::Truncated)?;
            Ok(((usize::from(hi) << 8) | usize::from(lo), 3))
        }
        _ => Err(ParseError::UnexpectedLength),
    }
}

/// Parse a flat sequence of BER-TLVs from `buf`.
///
/// Handles two-byte high tags and long-form lengths (`81`/`82`). Constructed
/// objects are returned with their full (still-encoded) value; descend into them
/// by parsing the value again or with [`find_nested`]. Returns
/// [`ParseError::Truncated`] if any TLV runs off the end of the buffer.
pub fn parse_tlvs(buf: &[u8]) -> Result<Vec<Tlv<'_>>, ParseError> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < buf.len() {
        // Bit 6 (0x20) of the first tag byte marks a constructed object.
        let constructed = buf[i] & 0x20 != 0;
        let (tag, tag_len) = read_tag(buf, i)?;
        let (len, len_len) = read_len(buf, i + tag_len)?;
        let start = i
            .checked_add(tag_len)
            .and_then(|v| v.checked_add(len_len))
            .ok_or(ParseError::Truncated)?;
        let end = start.checked_add(len).ok_or(ParseError::Truncated)?;
        if end > buf.len() {
            return Err(ParseError::Truncated);
        }
        out.push(Tlv {
            tag,
            constructed,
            value: &buf[start..end],
        });
        i = end;
    }
    Ok(out)
}

/// Find the value of the first TLV with `tag` in a flat bag.
#[must_use]
pub fn find_tag<'a>(tlvs: &[Tlv<'a>], tag: u16) -> Option<&'a [u8]> {
    tlvs.iter().find(|t| t.tag == tag).map(|t| t.value)
}

/// Recursively locate the value of the first TLV with `tag`, descending into
/// constructed objects.
///
/// Recursion is deterministic: it descends *only* into TLVs flagged
/// [`Tlv::constructed`] (BER bit 6 set), so a primitive value whose bytes happen
/// to look like TLVs is never misread. Used to reach, e.g., `C5` fingerprints
/// nested inside `73` inside `6E`.
#[must_use]
pub fn find_nested<'a>(tlvs: &[Tlv<'a>], tag: u16) -> Option<&'a [u8]> {
    find_nested_at(tlvs, tag, 0)
}

/// Real OpenPGP data objects nest two or three levels (`6E` → `73` → leaf);
/// anything deeper is garbage. Without a cap, a card answering with
/// `73 <len> 73 <len> …` recurses once per ~2 input bytes and can overflow a
/// worker thread's stack (the CBOR decoder caps at 16 for the same reason).
const NEST_DEPTH_LIMIT: usize = 16;

fn find_nested_at<'a>(tlvs: &[Tlv<'a>], tag: u16, depth: usize) -> Option<&'a [u8]> {
    if depth >= NEST_DEPTH_LIMIT {
        return None;
    }
    for tlv in tlvs {
        if tlv.tag == tag {
            return Some(tlv.value);
        }
        if tlv.constructed {
            if let Ok(children) = parse_tlvs(tlv.value) {
                if let Some(found) = find_nested_at(&children, tag, depth + 1) {
                    return Some(found);
                }
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Typed parsers
// ---------------------------------------------------------------------------

/// PW status bytes (`C4`), parsed from the 7-byte form.
///
/// The 4-byte legacy form omits the max-length triplet; this parser requires the
/// 7-byte form (OpenPGP Card v3.x), returning [`ParseError::UnexpectedLength`]
/// otherwise.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PwStatus {
    /// Byte 0: whether PW1 stays valid for multiple PSO:CDS commands (`01`) or
    /// only one (`00`).
    pub pw1_valid_multiple: bool,
    /// Byte 1: maximum length / format of PW1.
    pub max_pw1: u8,
    /// Byte 2: maximum length of the resetting code (RC).
    pub max_rc: u8,
    /// Byte 3: maximum length of PW3.
    pub max_pw3: u8,
    /// Byte 4: remaining retry counter for PW1.
    pub tries_pw1: u8,
    /// Byte 5: remaining retry counter for the resetting code.
    pub tries_rc: u8,
    /// Byte 6: remaining retry counter for PW3.
    pub tries_pw3: u8,
}

/// Parse the 7-byte PW status (`C4`) value.
pub fn parse_pw_status(buf: &[u8]) -> Result<PwStatus, ParseError> {
    if buf.len() != 7 {
        return Err(ParseError::UnexpectedLength);
    }
    Ok(PwStatus {
        pw1_valid_multiple: buf[0] == 0x01,
        max_pw1: buf[1],
        max_rc: buf[2],
        max_pw3: buf[3],
        tries_pw1: buf[4],
        tries_rc: buf[5],
        tries_pw3: buf[6],
    })
}

/// Parsed Key Information (`DE`): `(key reference, status)` pairs.
///
/// Key presence comes from here, not from the fingerprints: a key generated
/// on the card has no fingerprint until the host writes one (seen on YubiKey
/// and Token2).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInformation {
    entries: Vec<(u8, u8)>,
}

impl KeyInformation {
    /// Status byte for `key_ref`, if the card listed it.
    #[must_use]
    pub fn status(&self, key_ref: u8) -> Option<u8> {
        self.entries.iter().find(|e| e.0 == key_ref).map(|e| e.1)
    }

    /// True when any of the signature, decryption or authentication keys
    /// (references `01`, `02`, `03`) has a status other than `00`. Other
    /// references, such as `81` (attestation), are ignored.
    #[must_use]
    pub fn any_key_present(&self) -> bool {
        self.entries
            .iter()
            .any(|&(r, st)| (1..=3).contains(&r) && st != 0)
    }
}

/// Parse the Key Information (`DE`) value, with or without its `DE <len>`
/// envelope.
///
/// Errors: [`ParseError::UnexpectedLength`] for an odd-length body.
pub fn parse_key_information(buf: &[u8]) -> Result<KeyInformation, ParseError> {
    let body = if buf.len() >= 2 && buf[0] == 0xDE && buf[1] as usize == buf.len() - 2 {
        &buf[2..]
    } else {
        buf
    };
    if body.len() % 2 != 0 {
        return Err(ParseError::UnexpectedLength);
    }
    Ok(KeyInformation {
        entries: body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| (c[0], c[1]))
            .collect(),
    })
}

/// A 20-byte (SHA-1-sized) OpenPGP key fingerprint.
pub type Fingerprint = [u8; 20];

/// Selected fields pulled out of the Application Related Data (`6E`) object.
///
/// Algorithm-attribute blobs (`C1`/`C2`/`C3`) are kept raw; the first byte (the
/// algorithm id, e.g. `01` = RSA, `12` = ECDH, `13` = ECDSA, `16` = EdDSA) is
/// exposed via [`AppRelatedData::sig_algo_id`] and friends.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRelatedData {
    /// Full AID bytes from `4F` (typically 16 bytes).
    pub aid: Vec<u8>,
    /// Raw algorithm attributes for the signature key (`C1`).
    pub algo_attr_sig: Vec<u8>,
    /// Raw algorithm attributes for the decryption key (`C2`).
    pub algo_attr_dec: Vec<u8>,
    /// Raw algorithm attributes for the authentication key (`C3`).
    pub algo_attr_aut: Vec<u8>,
    /// PW status (`C4`), parsed.
    pub pw_status: PwStatus,
    /// Signature-key fingerprint (`C5`, bytes 0..20).
    pub fingerprint_sig: Fingerprint,
    /// Decryption-key fingerprint (`C5`, bytes 20..40).
    pub fingerprint_dec: Fingerprint,
    /// Authentication-key fingerprint (`C5`, bytes 40..60).
    pub fingerprint_aut: Fingerprint,
    /// Whether the Extended Capabilities (`C0`) announce the KDF setting
    /// ([`EXT_CAP_KDF`]): the card has a KDF-DO ([`TAG_KDF`]) to read. A
    /// card without `C0` doesn't.
    pub kdf_supported: bool,
}

impl AppRelatedData {
    /// Algorithm id (first byte) of the signature-key attributes, if any.
    #[must_use]
    pub fn sig_algo_id(&self) -> Option<u8> {
        self.algo_attr_sig.first().copied()
    }
    /// Algorithm id (first byte) of the decryption-key attributes, if any.
    #[must_use]
    pub fn dec_algo_id(&self) -> Option<u8> {
        self.algo_attr_dec.first().copied()
    }
    /// Algorithm id (first byte) of the authentication-key attributes, if any.
    #[must_use]
    pub fn aut_algo_id(&self) -> Option<u8> {
        self.algo_attr_aut.first().copied()
    }
}

/// Parse the Application Related Data (`6E`) blob.
///
/// `buf` may be either the raw value of the `6E` object *or* the full `6E`
/// envelope; both are accepted. Required sub-objects are `4F` (AID), `C1`/`C2`/
/// `C3` (algorithm attributes), `C4` (PW status), and `C5` (60-byte
/// fingerprints); a missing one yields [`ParseError::MissingTag`]. `C0`
/// (Extended Capabilities) is optional; without it the card is taken not to
/// support the KDF setting.
pub fn parse_application_related_data(buf: &[u8]) -> Result<AppRelatedData, ParseError> {
    let top = parse_tlvs(buf)?;
    // Accept either the bare value or the wrapping 6E envelope.
    let inner: &[u8] = match find_tag(&top, TAG_APPLICATION_RELATED_DATA) {
        Some(v) => v,
        None => buf,
    };
    let tlvs = parse_tlvs(inner)?;

    let aid = find_nested(&tlvs, TAG_AID)
        .ok_or(ParseError::MissingTag(TAG_AID))?
        .to_vec();
    let algo_attr_sig = find_nested(&tlvs, TAG_ALGO_ATTR_SIG)
        .ok_or(ParseError::MissingTag(TAG_ALGO_ATTR_SIG))?
        .to_vec();
    let algo_attr_dec = find_nested(&tlvs, TAG_ALGO_ATTR_DEC)
        .ok_or(ParseError::MissingTag(TAG_ALGO_ATTR_DEC))?
        .to_vec();
    let algo_attr_aut = find_nested(&tlvs, TAG_ALGO_ATTR_AUT)
        .ok_or(ParseError::MissingTag(TAG_ALGO_ATTR_AUT))?
        .to_vec();

    let pw_raw = find_nested(&tlvs, TAG_PW_STATUS).ok_or(ParseError::MissingTag(TAG_PW_STATUS))?;
    let pw_status = parse_pw_status(pw_raw)?;

    // The spec defines C5 as 60 bytes (3×20: Sig, Dec, Aut), but real cards
    // report more — a YubiKey 5.7 returns 80 bytes (a fourth, "attestation" key
    // slot). Require at least the three standard fingerprints and read those;
    // ignore any trailing slots we don't model.
    let fpr =
        find_nested(&tlvs, TAG_FINGERPRINTS).ok_or(ParseError::MissingTag(TAG_FINGERPRINTS))?;
    if fpr.len() < 60 {
        return Err(ParseError::UnexpectedLength);
    }
    let mut fingerprint_sig = [0u8; 20];
    let mut fingerprint_dec = [0u8; 20];
    let mut fingerprint_aut = [0u8; 20];
    fingerprint_sig.copy_from_slice(&fpr[0..20]);
    fingerprint_dec.copy_from_slice(&fpr[20..40]);
    fingerprint_aut.copy_from_slice(&fpr[40..60]);

    let kdf_supported = kdf_supported_in(inner);

    Ok(AppRelatedData {
        aid,
        algo_attr_sig,
        algo_attr_dec,
        algo_attr_aut,
        pw_status,
        fingerprint_sig,
        fingerprint_dec,
        fingerprint_aut,
        kdf_supported,
    })
}

/// Whether an Application Related Data (`6E`) reply announces the KDF
/// setting: the [`EXT_CAP_KDF`] bit of the Extended Capabilities (`C0`).
///
/// Looks only for `C0`, bare or inside `6E` / `73`, and is tolerant of the
/// rest: unlike [`parse_application_related_data`] it needs none of the
/// other objects, and it stops at the first malformed TLV, keeping what it
/// found before. No `C0` reachable reads as "not announced" (PINs as typed,
/// as before keyroost read the setting at all).
#[must_use]
pub fn kdf_supported_in(buf: &[u8]) -> bool {
    find_tag_tolerant(buf, TAG_EXTENDED_CAPABILITIES, 0)
        .and_then(|c0| c0.first())
        .is_some_and(|b| b & EXT_CAP_KDF != 0)
}

/// The value of the first TLV tagged `tag` in `buf`, descending into
/// constructed objects, walking until the first TLV that doesn't parse.
fn find_tag_tolerant(buf: &[u8], tag: u16, depth: usize) -> Option<&[u8]> {
    if depth >= NEST_DEPTH_LIMIT {
        return None;
    }
    let mut i = 0;
    while i < buf.len() {
        let constructed = buf[i] & 0x20 != 0;
        let (t, tag_len) = read_tag(buf, i).ok()?;
        let (len, len_len) = read_len(buf, i + tag_len).ok()?;
        let start = i + tag_len + len_len;
        let end = start.checked_add(len).filter(|&e| e <= buf.len())?;
        let value = &buf[start..end];
        if t == tag {
            return Some(value);
        }
        if constructed {
            if let Some(found) = find_tag_tolerant(value, tag, depth + 1) {
                return Some(found);
            }
        }
        i = end;
    }
    None
}

/// The algorithms a card reports each slot accepts (from `FA`), as raw
/// attribute values in the card's order. This is the device-driven answer to
/// "what can I generate here" — no vendor table is consulted anywhere.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlgorithmInformation {
    pub sig: Vec<Vec<u8>>,
    pub dec: Vec<Vec<u8>>,
    pub aut: Vec<Vec<u8>>,
}

impl AlgorithmInformation {
    /// Raw attribute values the card listed for `crt`'s slot.
    #[must_use]
    pub fn raw(&self, crt: KeyCrt) -> &[Vec<u8>] {
        match crt {
            KeyCrt::Sign => &self.sig,
            KeyCrt::Decrypt => &self.dec,
            KeyCrt::Auth => &self.aut,
        }
    }

    /// The modelled [`KeyAlg`]s among them, deduplicated, in card order.
    /// Entries keyroost can't offer (an unmodelled curve, RSA-1024) are left
    /// out here but remain visible via [`raw`](Self::raw).
    #[must_use]
    pub fn key_algs(&self, crt: KeyCrt) -> Vec<KeyAlg> {
        let mut out: Vec<KeyAlg> = Vec::new();
        for attr in self.raw(crt) {
            if let Some(alg) = parse_algorithm_attributes(attr)
                .ok()
                .and_then(|a| a.key_alg())
            {
                if !out.contains(&alg) {
                    out.push(alg);
                }
            }
        }
        out
    }
}

/// Parse the Algorithm Information (`FA`) object. `buf` may be the bare value
/// or the full `FA` envelope. An object with no `C1`/`C2`/`C3` entries at all is
/// reported as [`ParseError::MissingTag`] for [`TAG_ALGORITHM_INFORMATION`].
pub fn parse_algorithm_information(buf: &[u8]) -> Result<AlgorithmInformation, ParseError> {
    let top = parse_tlvs(buf)?;
    let inner: &[u8] = find_tag(&top, TAG_ALGORITHM_INFORMATION).unwrap_or(buf);
    let tlvs = parse_tlvs(inner)?;
    let mut info = AlgorithmInformation::default();
    for t in &tlvs {
        match t.tag {
            TAG_ALGO_ATTR_SIG => info.sig.push(t.value.to_vec()),
            TAG_ALGO_ATTR_DEC => info.dec.push(t.value.to_vec()),
            TAG_ALGO_ATTR_AUT => info.aut.push(t.value.to_vec()),
            _ => {}
        }
    }
    if info.sig.is_empty() && info.dec.is_empty() && info.aut.is_empty() {
        return Err(ParseError::MissingTag(TAG_ALGORITHM_INFORMATION));
    }
    Ok(info)
}

/// Parse the digital-signature counter from a Security Support Template (`7A`).
///
/// The counter is a 3-byte big-endian value carried in the `93` object nested
/// inside `7A`. `buf` may be the raw value of `7A` or the full `7A` envelope.
pub fn parse_signature_counter(buf: &[u8]) -> Result<u32, ParseError> {
    let top = parse_tlvs(buf)?;
    let inner: &[u8] = find_tag(&top, TAG_SECURITY_SUPPORT).unwrap_or(buf);
    let tlvs = parse_tlvs(inner)?;
    let v = find_nested(&tlvs, TAG_DS_COUNTER).ok_or(ParseError::MissingTag(TAG_DS_COUNTER))?;
    if v.len() != 3 {
        return Err(ParseError::UnexpectedLength);
    }
    Ok((u32::from(v[0]) << 16) | (u32::from(v[1]) << 8) | u32::from(v[2]))
}

/// The value of a single-object `GET DATA` reply (`005B` name, `5F50` URL).
/// Cards send the bare value (the YubiKey 5 and Nitrokey 3 do, per the
/// OpenPGP card spec); a reply that is exactly one `<tag> <len> <value>`
/// envelope of the requested tag is unwrapped too. Anything else is the
/// value itself, even when it happens to parse as some other TLV: a bare
/// 118-byte URL starting `ht` reads as tag `68` with length `74`, and must
/// stay a URL (#260 follow-up).
fn unwrap_single_do(buf: &[u8], tag: u16) -> &[u8] {
    match parse_tlvs(buf) {
        Ok(tlvs) if tlvs.len() == 1 && tlvs[0].tag == tag => tlvs[0].value,
        _ => buf,
    }
}

/// Decode the raw value bytes of a text object (name, URL) for display.
/// Empty (or all-NUL) values mean "unset" and yield `None`; otherwise the
/// bytes verbatim as lossy UTF-8 (the card stores them verbatim on PUT).
fn decode_text_value(value: &[u8]) -> Option<String> {
    let mut end = value.len();
    while end > 0 && value[end - 1] == 0 {
        end -= 1;
    }
    let trimmed = &value[..end];
    if trimmed.is_empty() {
        return None;
    }
    let s = String::from_utf8_lossy(trimmed).into_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

/// Parse the cardholder name out of a `GET DATA 0065` (Cardholder Related
/// Data) reply: the `65` constructed object (the YubiKey 5 wraps it) or its
/// bare contents (`5B`, `5F2D`, `5F35`; the Nitrokey 3 sends those). No `5B`
/// inside, or an empty one, means "unset" (`Ok(None)`). A reply that isn't
/// TLV at all is an error: this object is always TLV.
pub fn parse_cardholder_related_data(buf: &[u8]) -> Result<Option<String>, ParseError> {
    if buf.is_empty() {
        return Ok(None);
    }
    let tlvs = parse_tlvs(buf)?;
    Ok(find_nested(&tlvs, TAG_NAME).and_then(decode_text_value))
}

/// Parse a standalone `GET DATA 005B` (cardholder name) reply: the bare name,
/// or one `5B` envelope around it. Empty means "unset" (`Ok(None)`).
pub fn parse_cardholder_name(buf: &[u8]) -> Result<Option<String>, ParseError> {
    Ok(decode_text_value(unwrap_single_do(buf, TAG_NAME)))
}

/// Parse a `GET DATA 5F50` (public-key URL) reply: the bare URL, or one `5F50`
/// envelope around it. Empty means "unset" (`Ok(None)`).
pub fn parse_url(buf: &[u8]) -> Result<Option<String>, ParseError> {
    Ok(decode_text_value(unwrap_single_do(buf, TAG_URL)))
}

/// The public key parsed from a GENERATE / READ PUBLIC KEY response (`7F49`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicKey {
    /// RSA: modulus *n* (`81`) and public exponent *e* (`82`), big-endian
    /// (the card may or may not include a leading zero byte; surfaced verbatim).
    Rsa { modulus: Vec<u8>, exponent: Vec<u8> },
    /// ECC: the public point (`86`) — uncompressed `04 || X || Y` for the
    /// Weierstrass curves, the raw 32-byte point for Ed25519 / X25519.
    Ecc { point: Vec<u8> },
}

/// Parse the public key from a GENERATE / READ PUBLIC KEY response.
///
/// `buf` may be either the raw value of the `7F49` object *or* the full `7F49`
/// envelope; both are accepted. An ECC key carries an `86` public point, which
/// takes priority if present; otherwise the `81` modulus and `82` exponent of
/// an RSA key are pulled out (a 2048-bit modulus forces a long-form `82`
/// length, which [`parse_tlvs`] handles). Neither shape present is
/// [`ParseError::MissingTag`] for [`TAG_RSA_MODULUS`].
pub fn parse_generated_public_key(buf: &[u8]) -> Result<PublicKey, ParseError> {
    let top = parse_tlvs(buf)?;
    // Accept either the bare value or the wrapping 7F49 envelope.
    let inner: &[u8] = find_tag(&top, TAG_PUBLIC_KEY).unwrap_or(buf);
    let tlvs = parse_tlvs(inner)?;

    if let Some(point) = find_nested(&tlvs, TAG_EC_PUBLIC_POINT) {
        return Ok(PublicKey::Ecc {
            point: point.to_vec(),
        });
    }

    let modulus = find_nested(&tlvs, TAG_RSA_MODULUS)
        .ok_or(ParseError::MissingTag(TAG_RSA_MODULUS))?
        .to_vec();
    let exponent = find_nested(&tlvs, TAG_RSA_EXPONENT)
        .ok_or(ParseError::MissingTag(TAG_RSA_EXPONENT))?
        .to_vec();

    Ok(PublicKey::Rsa { modulus, exponent })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_information_from_the_lab_cards() {
        let p = |h: &str| {
            let b: Vec<u8> = (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect();
            parse_key_information(&b)
        };
        let k = p("0100020003008102").unwrap();
        assert!(!k.any_key_present());
        assert_eq!(k.status(0x81), Some(0x02));
        assert!(p("0101020003008102").unwrap().any_key_present());
        assert!(!p("010002000300").unwrap().any_key_present());
        assert!(p("010102000300").unwrap().any_key_present());
        assert!(p("DE06010102000300").unwrap().any_key_present());
        assert!(!p("").unwrap().any_key_present());
        assert!(!p("8101").unwrap().any_key_present());
        assert_eq!(p("01"), Err(ParseError::UnexpectedLength));
    }

    #[test]
    fn resetting_code_and_key_information_apdus() {
        assert_eq!(get_key_information(), [0x00, 0xCA, 0x00, 0xDE, 0x00]);
        assert_eq!(clear_resetting_code(), [0x00, 0xDA, 0x00, 0xD3, 0x00]);
    }

    #[test]
    fn private_key_parts_debug_shows_no_key_bytes() {
        let k = [0xA7u8; 32];
        let ecc = format!(
            "{:?}",
            EccPrivateKeyParts {
                scalar: &k,
                public: Some(&k),
            }
        );
        assert_eq!(
            ecc,
            "EccPrivateKeyParts { scalar_len: 32, public_len: Some(32) }"
        );
        let e = [1u8, 0, 1];
        let rsa = format!(
            "{:?}",
            RsaPrivateKeyParts {
                e: &e,
                p: &k,
                q: &k,
                u: &k,
                dp: &k,
                dq: &k,
                n: &k,
            }
        );
        assert!(!rsa.contains("167"), "{rsa}");
        assert!(rsa.contains("n_len: 32"), "{rsa}");
    }

    #[test]
    fn rsa_exponent_fits_bounds() {
        // Standard F4 exponent 0x01_00_01 is 3 bytes; a 17-bit field rounds up
        // to 3 bytes and fits. Leading zeros are stripped before measuring.
        assert!(rsa_exponent_fits(&[0x01, 0x00, 0x01], 17));
        assert!(rsa_exponent_fits(&[0x00, 0x01, 0x00, 0x01], 32));
        // A hostile/garbled card attribute claiming an 8-bit (or zero) exponent
        // field cannot hold 0x01_00_01 — reject rather than panic in the builder.
        assert!(!rsa_exponent_fits(&[0x01, 0x00, 0x01], 8));
        assert!(!rsa_exponent_fits(&[0x01, 0x00, 0x01], 0));
    }

    // --- APDU framing ----------------------------------------------------

    #[test]
    fn select_bytes() {
        assert_eq!(
            select(),
            vec![0x00, 0xA4, 0x04, 0x00, 0x06, 0xD2, 0x76, 0x00, 0x01, 0x24, 0x01]
        );
    }

    #[test]
    fn get_data_builders() {
        assert_eq!(
            get_application_related_data(),
            vec![0x00, 0xCA, 0x00, 0x6E, 0x00]
        );
        assert_eq!(get_pw_status(), vec![0x00, 0xCA, 0x00, 0xC4, 0x00]);
        assert_eq!(
            get_cardholder_related_data(),
            vec![0x00, 0xCA, 0x00, 0x65, 0x00]
        );
        assert_eq!(get_cardholder_name(), vec![0x00, 0xCA, 0x00, 0x5B, 0x00]);
        // A 2-byte tag splits across P1/P2: 5F52 -> P1=5F P2=52.
        assert_eq!(
            get_data(TAG_HISTORICAL_BYTES),
            vec![0x00, 0xCA, 0x5F, 0x52, 0x00]
        );
        assert_eq!(get_url(), vec![0x00, 0xCA, 0x5F, 0x50, 0x00]);
    }

    #[test]
    fn verify_bytes() {
        // verify(PW1_OTHER, "123456") = 00 20 00 82 06 31 32 33 34 35 36
        assert_eq!(
            verify(0x82, b"123456"),
            vec![0x00, 0x20, 0x00, 0x82, 0x06, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36]
        );
    }

    #[test]
    fn get_response_is_case2() {
        assert_eq!(get_response(), vec![0x00, 0xC0, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn internal_authenticate_is_case4() {
        assert_eq!(
            internal_authenticate(&[0xAB, 0xCD]),
            vec![0x00, 0x88, 0x00, 0x00, 0x02, 0xAB, 0xCD, 0x00]
        );
    }

    // --- BER-TLV: tags ---------------------------------------------------

    #[test]
    fn parses_two_byte_high_tag() {
        // 5F 52 03 00 11 22  -> tag 0x5F52, value 00 11 22
        let buf = [0x5F, 0x52, 0x03, 0x00, 0x11, 0x22];
        let tlvs = parse_tlvs(&buf).unwrap();
        assert_eq!(tlvs.len(), 1);
        assert_eq!(tlvs[0].tag, 0x5F52);
        assert_eq!(tlvs[0].value, &[0x00, 0x11, 0x22]);
    }

    #[test]
    fn single_byte_tag_in_low_byte() {
        // C4 02 AA BB -> tag 0x00C4
        let buf = [0xC4, 0x02, 0xAA, 0xBB];
        let tlvs = parse_tlvs(&buf).unwrap();
        assert_eq!(tlvs[0].tag, 0x00C4);
        assert_eq!(tlvs[0].value, &[0xAA, 0xBB]);
    }

    // --- BER-TLV: long-form lengths --------------------------------------

    #[test]
    fn parses_long_form_length_81() {
        // 53 81 84 <132 bytes>  (0x84 = 132)
        let mut buf = vec![0x53, 0x81, 0x84];
        buf.extend(std::iter::repeat_n(0xCD, 132));
        let tlvs = parse_tlvs(&buf).unwrap();
        assert_eq!(tlvs.len(), 1);
        assert_eq!(tlvs[0].tag, 0x0053);
        assert_eq!(tlvs[0].value.len(), 132);
        assert!(tlvs[0].value.iter().all(|&b| b == 0xCD));
    }

    #[test]
    fn parses_long_form_length_82() {
        // 53 82 01 00 <256 bytes>
        let mut buf = vec![0x53, 0x82, 0x01, 0x00];
        buf.extend(std::iter::repeat_n(0xEE, 256));
        let tlvs = parse_tlvs(&buf).unwrap();
        assert_eq!(tlvs[0].value.len(), 256);
    }

    #[test]
    fn rejects_indefinite_and_wide_length() {
        assert_eq!(parse_tlvs(&[0xC4, 0x80]), Err(ParseError::UnexpectedLength));
        assert_eq!(
            parse_tlvs(&[0xC4, 0x83, 0, 0, 1]),
            Err(ParseError::UnexpectedLength)
        );
    }

    #[test]
    fn detects_truncation() {
        // tag C4, claims length 5 but only 2 bytes follow.
        assert_eq!(
            parse_tlvs(&[0xC4, 0x05, 0xAA, 0xBB]),
            Err(ParseError::Truncated)
        );
        // high tag with no second byte.
        assert_eq!(parse_tlvs(&[0x5F]), Err(ParseError::Truncated));
    }

    // --- BER-TLV: nested find --------------------------------------------

    /// Build `6E { 73 { C4(7) C5(60) } }` by hand for the nesting tests.
    fn build_6e_with_73() -> (Vec<u8>, [u8; 7], [u8; 60]) {
        let c4 = [0x01, 0x20, 0x20, 0x40, 0x03, 0x00, 0x03];
        let mut c5 = [0u8; 60];
        for (i, b) in c5.iter_mut().enumerate() {
            *b = i as u8;
        }
        // inner 73 value = C4 TLV + C5 TLV
        let mut inner73 = Vec::new();
        inner73.push(0xC4);
        inner73.push(7);
        inner73.extend_from_slice(&c4);
        inner73.push(0xC5);
        inner73.push(60);
        inner73.extend_from_slice(&c5);
        // 73 wrapper
        let mut v73 = Vec::new();
        v73.push(0x73);
        v73.push(inner73.len() as u8);
        v73.extend_from_slice(&inner73);
        // 6E wrapper (value is the 73 object)
        let mut v6e = Vec::new();
        v6e.push(0x6E);
        v6e.push(v73.len() as u8);
        v6e.extend_from_slice(&v73);
        (v6e, c4, c5)
    }

    #[test]
    fn nested_find_locates_c4_and_c5() {
        let (v6e, c4, c5) = build_6e_with_73();
        let top = parse_tlvs(&v6e).unwrap();
        assert_eq!(top.len(), 1);
        assert_eq!(top[0].tag, 0x006E);

        // find_nested should descend 6E -> 73 -> C4 / C5.
        assert_eq!(find_nested(&top, TAG_PW_STATUS), Some(&c4[..]));
        assert_eq!(find_nested(&top, TAG_FINGERPRINTS), Some(&c5[..]));
    }

    // --- PW status -------------------------------------------------------

    #[test]
    fn parse_pw_status_seven_byte() {
        // pw1 multi=01, max 20/00/40, tries 03/00/03
        let buf = [0x01, 0x20, 0x00, 0x40, 0x03, 0x00, 0x03];
        let s = parse_pw_status(&buf).unwrap();
        assert!(s.pw1_valid_multiple);
        assert_eq!(s.max_pw1, 0x20);
        assert_eq!(s.max_rc, 0x00);
        assert_eq!(s.max_pw3, 0x40);
        assert_eq!(s.tries_pw1, 0x03);
        assert_eq!(s.tries_rc, 0x00);
        assert_eq!(s.tries_pw3, 0x03);
    }

    #[test]
    fn parse_pw_status_rejects_legacy_four_byte() {
        assert_eq!(
            parse_pw_status(&[0x00, 0x20, 0x40, 0x03]),
            Err(ParseError::UnexpectedLength)
        );
    }

    // --- Application Related Data ----------------------------------------

    /// Decode a hex string, ignoring any embedded whitespace (so test vectors
    /// can wrap across lines).
    fn hexbytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Append a TLV (1-byte tag) to `out`, emitting BER long-form length when
    /// the value exceeds 127 bytes (e.g. the `73` discretionary object).
    fn push(out: &mut Vec<u8>, tag: u8, value: &[u8]) {
        out.push(tag);
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(value);
    }

    #[test]
    fn parse_application_related_data_realistic() {
        // Assemble a realistic 6E from sub-TLVs:
        //   4F  AID (16 bytes, full form)
        //   5F52 historical bytes (sits directly under 6E)
        //   73 { C0 ext-caps, C1/C2/C3 algo attrs, C4 pw-status, C5 fprs, C6 ca-fprs }
        let aid: [u8; 16] = [
            0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x05, 0x00, 0x00, 0x12, 0x34,
            0x00, 0x00,
        ];
        let hist = [0x00, 0x73, 0x00, 0x80, 0x05, 0x90, 0x00];
        // RSA (01), ECDH (12), EdDSA (16) algorithm ids in the first byte.
        let c1 = [0x01, 0x08, 0x00, 0x00, 0x20, 0x00];
        let c2 = [
            0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ];
        let c3 = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
        let c4 = [0x01, 0x7F, 0x7F, 0x7F, 0x03, 0x00, 0x03];
        let mut c5 = [0u8; 60];
        for (i, b) in c5.iter_mut().enumerate() {
            *b = (0xA0 + i) as u8;
        }
        let c6 = [0u8; 60];

        let mut disc = Vec::new(); // 73 value
        push(
            &mut disc,
            0xC0,
            &[0x7F, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0x00, 0x00, 0xFF],
        );
        push(&mut disc, 0xC1, &c1);
        push(&mut disc, 0xC2, &c2);
        push(&mut disc, 0xC3, &c3);
        push(&mut disc, 0xC4, &c4);
        push(&mut disc, 0xC5, &c5);
        push(&mut disc, 0xC6, &c6);

        let mut inner = Vec::new(); // 6E value
        push(&mut inner, 0x4F, &aid);
        // 5F52 is a 2-byte tag; encode by hand.
        inner.push(0x5F);
        inner.push(0x52);
        inner.push(hist.len() as u8);
        inner.extend_from_slice(&hist);
        push(&mut inner, 0x73, &disc);

        let mut blob = Vec::new(); // full 6E
        push(&mut blob, 0x6E, &inner);

        let ard = parse_application_related_data(&blob).unwrap();
        assert_eq!(ard.aid, aid.to_vec());
        assert_eq!(ard.sig_algo_id(), Some(0x01));
        assert_eq!(ard.dec_algo_id(), Some(0x12));
        assert_eq!(ard.aut_algo_id(), Some(0x16));
        assert_eq!(ard.fingerprint_sig, {
            let mut f = [0u8; 20];
            f.copy_from_slice(&c5[0..20]);
            f
        });
        assert_eq!(ard.fingerprint_dec[0], 0xA0 + 20);
        assert_eq!(ard.fingerprint_aut[19], (0xA0 + 59) as u8);
        assert_eq!(ard.pw_status.tries_pw1, 0x03);
        assert_eq!(ard.pw_status.tries_rc, 0x00);
        assert_eq!(ard.pw_status.tries_pw3, 0x03);

        // Parsing the bare value (without the 6E envelope) works too.
        let ard2 = parse_application_related_data(&inner).unwrap();
        assert_eq!(ard2.aid, aid.to_vec());
    }

    #[test]
    fn parse_application_related_data_missing_tag() {
        // A 6E with only an AID and nothing else -> missing C1.
        let mut inner = Vec::new();
        push(&mut inner, 0x4F, &[0x00; 16]);
        let mut blob = Vec::new();
        push(&mut blob, 0x6E, &inner);
        assert_eq!(
            parse_application_related_data(&blob),
            Err(ParseError::MissingTag(TAG_ALGO_ATTR_SIG))
        );
    }

    #[test]
    fn parse_application_related_data_real_yubikey() {
        // Captured from a real YubiKey 5.7 OpenPGP applet (GET DATA 006E, after
        // the 61xx/GET RESPONSE reassembly). Notably its C5 fingerprints object
        // is 80 bytes, not the spec's 60 — this case is the regression that the
        // hardware surfaced. Also exercises tags the synthetic test omits
        // (7F74, DE, 7F66, D6-D9) and a long-form (0x82) length on 6E and 73.
        let ard = hexbytes("6e8201374f10d27600012401030400063780684000005f520800730000e00590007f740381012073820110c00a7d000bfe080000ff0000c106010800001100c206010800001100c306010800001100da06010800001100c407017f7f7f030003c550000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000c67e128a58628a5196171e0eb3f78e16490c17d7c6500000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000cd10000000000000000000000000683741cdde0801000200030081027f660802020bfe02020bfed6020020d7020020d8020020d9020020");
        let a = parse_application_related_data(&ard).expect("real ARD parses");
        assert_eq!(a.aid, hexbytes("d2760001240103040006378068400000"));
        // RSA (0x01) sig/dec/aut keys.
        assert_eq!(a.sig_algo_id(), Some(0x01));
        assert_eq!(a.dec_algo_id(), Some(0x01));
        assert_eq!(a.aut_algo_id(), Some(0x01));
        // PW status: PW1 multiple = false (0x00 byte0 is actually 0x01 here),
        // and the three retry counters are 3/0/3.
        assert_eq!(a.pw_status.tries_pw1, 3);
        assert_eq!(a.pw_status.tries_rc, 0);
        assert_eq!(a.pw_status.tries_pw3, 3);
        // No keys generated yet -> sig fingerprint all zeros.
        assert_eq!(a.fingerprint_sig, [0u8; 20]);
        // C0 7D...: bit 1 of byte 0 announces the KDF setting.
        assert!(a.kdf_supported);
    }

    #[test]
    fn kdf_support_needs_only_c0() {
        let c0 = |b: u8| {
            let mut v = Vec::new();
            push(&mut v, 0xC0, &[b, 0, 0, 0xFF, 0, 0xFF, 0, 0, 0, 0xFF]);
            v
        };
        // 6E { 4F, 73 { C0 } }: no C1-C5, which the full parser requires.
        for (bit, want) in [(0x7D, true), (0x7C, false)] {
            let mut disc = Vec::new();
            disc.extend(c0(bit));
            let mut inner = Vec::new();
            push(&mut inner, 0x4F, &[0u8; 16]);
            push(&mut inner, 0x73, &disc);
            let mut blob = Vec::new();
            push(&mut blob, 0x6E, &inner);
            assert!(parse_application_related_data(&blob).is_err());
            assert_eq!(kdf_supported_in(&blob), want);
            assert_eq!(kdf_supported_in(&inner), want);
        }
        // Garbage after C0 doesn't hide it; garbage before it does, and
        // so does no C0 at all: not announced.
        let mut tail = c0(0x01);
        tail.extend_from_slice(&[0xC1, 0x7F, 0x01]);
        assert!(kdf_supported_in(&tail));
        let mut head = vec![0xC1, 0x7F, 0x01];
        head.extend(c0(0x01));
        assert!(!kdf_supported_in(&head));
        assert!(!kdf_supported_in(&[]));
        assert!(!kdf_supported_in(&[0x4F, 0x02, 0xD2, 0x76]));
    }

    #[test]
    fn kdf_support_comes_from_extended_capabilities() {
        // The realistic ARD with C0 byte 0 swapped: 7E has no KDF bit, and
        // a 6E without C0 at all doesn't announce it either.
        let build = |c0: Option<u8>| {
            let mut disc = Vec::new();
            if let Some(b) = c0 {
                push(&mut disc, 0xC0, &[b, 0, 0, 0xFF, 0, 0xFF, 0, 0, 0, 0xFF]);
            }
            push(&mut disc, 0xC1, &[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
            push(&mut disc, 0xC2, &[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
            push(&mut disc, 0xC3, &[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
            push(&mut disc, 0xC4, &[0x01, 0x7F, 0x7F, 0x7F, 0x03, 0x00, 0x03]);
            push(&mut disc, 0xC5, &[0u8; 60]);
            let mut inner = Vec::new();
            push(&mut inner, 0x4F, &[0u8; 16]);
            push(&mut inner, 0x73, &disc);
            parse_application_related_data(&inner)
                .unwrap()
                .kdf_supported
        };
        assert!(build(Some(0x7F)));
        assert!(build(Some(0x01)));
        assert!(!build(Some(0x7E)));
        assert!(!build(None));
    }

    // --- Signature counter (7A / 93) -------------------------------------

    #[test]
    fn parse_signature_counter_from_7a() {
        // 7A { 93 03 00 12 34 } -> counter 0x001234 = 4660
        let mut inner = Vec::new();
        push(&mut inner, 0x93, &[0x00, 0x12, 0x34]);
        let mut blob = Vec::new();
        push(&mut blob, 0x7A, &inner);
        assert_eq!(parse_signature_counter(&blob).unwrap(), 0x0000_1234);
        // Bare value form also works.
        assert_eq!(parse_signature_counter(&inner).unwrap(), 4660);
    }

    // --- Cardholder name / URL -------------------------------------------

    #[test]
    fn parse_cardholder_related_data_both_shapes() {
        // YubiKey 5: the 65 object itself (name "Test<<Review", empty 5F2D,
        // 5F35 "9"), as traced on hardware.
        let yk = [
            0x65, 0x15, 0x5B, 0x0C, b'T', b'e', b's', b't', b'<', b'<', b'R', b'e', b'v', b'i',
            b'e', b'w', 0x5F, 0x2D, 0x00, 0x5F, 0x35, 0x01, 0x39,
        ];
        assert_eq!(
            parse_cardholder_related_data(&yk).unwrap(),
            Some("Test<<Review".to_string())
        );
        // Nitrokey 3: the same contents without the 65 wrapper.
        assert_eq!(
            parse_cardholder_related_data(&yk[2..]).unwrap(),
            Some("Test<<Review".to_string())
        );
        // Name unset: an empty 5B (as both keys send it), or none at all.
        assert_eq!(
            parse_cardholder_related_data(&[0x5B, 0x00, 0x5F, 0x2D, 0x00, 0x5F, 0x35, 0x01, 0x30])
                .unwrap(),
            None
        );
        assert_eq!(
            parse_cardholder_related_data(&[0x65, 0x05, 0x5F, 0x2D, 0x02, 0x65, 0x6E]).unwrap(),
            None
        );
        assert_eq!(parse_cardholder_related_data(&[]).unwrap(), None);
        // Not TLV at all: an error (shown as unreadable), not a name.
        assert!(parse_cardholder_related_data(b"Doe<<John").is_err());
    }

    #[test]
    fn parse_cardholder_name_bare_or_enveloped() {
        assert_eq!(
            parse_cardholder_name(b"Doe<<John").unwrap(),
            Some("Doe<<John".to_string())
        );
        assert_eq!(
            parse_cardholder_name(&[0x5B, 0x04, b'T', b'e', b's', b't']).unwrap(),
            Some("Test".to_string())
        );
        assert_eq!(parse_cardholder_name(&[]).unwrap(), None);
        assert_eq!(parse_cardholder_name(&[0x00, 0x00]).unwrap(), None);
    }

    #[test]
    fn parse_url_bare_or_enveloped() {
        let url = b"https://example.com/key.asc";
        let mut blob = vec![0x5F, 0x50, url.len() as u8];
        blob.extend_from_slice(url);
        assert_eq!(
            parse_url(&blob).unwrap(),
            Some("https://example.com/key.asc".to_string())
        );
        assert_eq!(
            parse_url(url).unwrap(),
            Some("https://example.com/key.asc".to_string())
        );
        assert_eq!(parse_url(&[]).unwrap(), None);
        // A bare value that parses as some other TLV is still the value.
        assert_eq!(
            parse_url(&[0x5B, 0x04, b'T', b'e', b's', b't']).unwrap(),
            Some("[\u{4}Test".to_string())
        );
    }

    #[test]
    fn a_118_byte_bare_url_is_not_mistaken_for_a_tlv() {
        // "ht" is tag 68 with length 74 (116): a bare URL of exactly 118
        // bytes is one complete TLV. Both test cards send it bare and it was
        // shown as unset (#260 follow-up).
        let mut url = String::from("https://example.org/");
        while url.len() < 118 {
            url.push('a');
        }
        assert!(
            parse_tlvs(url.as_bytes()).is_ok(),
            "the premise: it parses as TLV"
        );
        assert_eq!(parse_url(url.as_bytes()).unwrap(), Some(url));
    }

    // --- Operation / write builders --------------------------------------

    #[test]
    fn generate_key_sign_bytes() {
        // GENERATE (P1=80), signature key CRT B6 00, case-4 trailing Le.
        assert_eq!(
            generate_key(KeyCrt::Sign),
            vec![0x00, 0x47, 0x80, 0x00, 0x02, 0xB6, 0x00, 0x00]
        );
    }

    #[test]
    fn generate_key_all_slots() {
        assert_eq!(
            generate_key(KeyCrt::Decrypt),
            vec![0x00, 0x47, 0x80, 0x00, 0x02, 0xB8, 0x00, 0x00]
        );
        assert_eq!(
            generate_key(KeyCrt::Auth),
            vec![0x00, 0x47, 0x80, 0x00, 0x02, 0xA4, 0x00, 0x00]
        );
    }

    #[test]
    fn read_public_key_auth_bytes() {
        // READ PUBLIC KEY (P1=81), authentication key CRT A4 00, case-4 Le.
        assert_eq!(
            read_public_key(KeyCrt::Auth),
            vec![0x00, 0x47, 0x81, 0x00, 0x02, 0xA4, 0x00, 0x00]
        );
        // And the sign/decrypt slots for completeness.
        assert_eq!(
            read_public_key(KeyCrt::Sign),
            vec![0x00, 0x47, 0x81, 0x00, 0x02, 0xB6, 0x00, 0x00]
        );
    }

    #[test]
    fn key_crt_tags() {
        assert_eq!(KeyCrt::Sign.crt(), [0xB6, 0x00]);
        assert_eq!(KeyCrt::Decrypt.crt(), [0xB8, 0x00]);
        assert_eq!(KeyCrt::Auth.crt(), [0xA4, 0x00]);
    }

    #[test]
    fn pso_compute_signature_bytes() {
        // A small fixed DigestInfo (not a real one; exercises framing only).
        let digest_info = [0x30, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
        // 00 2A 9E 9A <Lc=09> <data...> 00
        assert_eq!(
            pso_compute_signature(&digest_info),
            vec![
                0x00, 0x2A, 0x9E, 0x9A, 0x09, 0x30, 0x07, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
                0x00
            ]
        );
    }

    #[test]
    fn pso_decipher_bytes() {
        // Cipher DO with a leading padding-indicator byte (00) + cryptogram.
        let cipher = [0x00, 0xAA, 0xBB, 0xCC];
        // 00 2A 80 86 <Lc=04> <data...> 00
        assert_eq!(
            pso_decipher(&cipher),
            vec![0x00, 0x2A, 0x80, 0x86, 0x04, 0x00, 0xAA, 0xBB, 0xCC, 0x00]
        );
    }

    #[test]
    fn pso_decipher_extended_for_rsa_2048() {
        // Real RSA-2048 case: 0x00 indicator + 256-byte cryptogram = 257 bytes,
        // over the short-APDU limit, so it must use extended Lc + extended Le.
        let mut data = vec![0x00];
        data.extend(std::iter::repeat_n(0xAB, 256));
        let apdu = pso_decipher(&data);
        // Header + extended Lc (00 01 01) + 257 body + extended Le (00 00).
        assert_eq!(&apdu[..7], &[0x00, 0x2A, 0x80, 0x86, 0x00, 0x01, 0x01]);
        assert_eq!(&apdu[7..7 + 257], &data[..]);
        assert_eq!(&apdu[7 + 257..], &[0x00, 0x00]);
        assert_eq!(apdu.len(), 7 + 257 + 2);
    }

    #[test]
    fn pso_decipher_chained_links() {
        // 257 bytes in 254-byte chunks => two links: 254 (CLA 10) + 3 (CLA 00, +Le).
        let mut data = vec![0x00];
        data.extend(std::iter::repeat_n(0xAB, 256));
        let chunks = pso_decipher_chained(&data, 254);
        assert_eq!(chunks.len(), 2);
        // First link: chaining bit set, no trailing Le.
        assert_eq!(&chunks[0][..5], &[0x10, 0x2A, 0x80, 0x86, 0xFE]);
        assert_eq!(chunks[0].len(), 5 + 254);
        // Last link: CLA 00, 3-byte body, trailing case-4 Le.
        assert_eq!(&chunks[1][..5], &[0x00, 0x2A, 0x80, 0x86, 0x03]);
        assert_eq!(*chunks[1].last().unwrap(), 0x00);
        assert_eq!(chunks[1].len(), 5 + 3 + 1);
        // Reassembled bodies (drop 5-byte header from each link, and the final
        // link's trailing Le) equal the original cipher DO.
        let mut body = chunks[0][5..].to_vec();
        body.extend_from_slice(&chunks[1][5..chunks[1].len() - 1]);
        assert_eq!(body, data);
    }

    #[test]
    fn ecdh_cipher_do_exact_bytes() {
        // A6 25 { 7F49 22 { 86 20 <32-byte point> } }
        let point = [0x33u8; 32];
        let d = ecdh_cipher_do(&point);
        assert_eq!(&d[..2], &[0xA6, 0x25]);
        assert_eq!(&d[2..5], &[0x7F, 0x49, 0x22]);
        assert_eq!(&d[5..7], &[0x86, 0x20]);
        assert_eq!(&d[7..], &point[..]);
        assert_eq!(d.len(), 0x27);
        // A 65-byte uncompressed P-256 point: A6 46 { 7F49 43 { 86 41 ... } }
        let mut p256 = vec![0x04];
        p256.extend_from_slice(&[0x55; 64]);
        let d = ecdh_cipher_do(&p256);
        assert_eq!(&d[..7], &[0xA6, 0x46, 0x7F, 0x49, 0x43, 0x86, 0x41]);
        // The DO stays inside a short APDU: pso_decipher must emit the short form.
        assert!(pso_decipher(&d).len() < 200);
        assert_eq!(pso_decipher(&d)[4], d.len() as u8);
    }

    #[test]
    fn change_reference_data_bytes() {
        // Change PW1 (P2=81): old "123456" || new "654321".
        // 00 24 00 81 <Lc=0C> 31..36 36..31
        assert_eq!(
            change_reference_data(PW1_SIGN, b"123456", b"654321"),
            vec![
                0x00, 0x24, 0x00, 0x81, 0x0C, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x36, 0x35, 0x34,
                0x33, 0x32, 0x31
            ]
        );
        // Change PW3 (admin, P2=83): old "12345678" || new "87654321".
        assert_eq!(
            change_reference_data(PW3_ADMIN, b"12345678", b"87654321"),
            vec![
                0x00, 0x24, 0x00, 0x83, 0x10, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x38,
                0x37, 0x36, 0x35, 0x34, 0x33, 0x32, 0x31
            ]
        );
    }

    #[test]
    fn reset_retry_counter_bytes() {
        // Admin-mode unblock, new PW1 "246810":
        // 00 2C 02 81 <Lc=06> 32 34 36 38 31 30
        assert_eq!(
            reset_retry_counter(b"246810"),
            vec![0x00, 0x2C, 0x02, 0x81, 0x06, 0x32, 0x34, 0x36, 0x38, 0x31, 0x30]
        );
    }

    #[test]
    fn put_resetting_code_frames_d3() {
        assert_eq!(
            put_resetting_code(b"87654321"),
            vec![0x00, 0xDA, 0x00, 0xD3, 0x08, b'8', b'7', b'6', b'5', b'4', b'3', b'2', b'1']
        );
    }

    #[test]
    fn reset_retry_counter_with_code_frames_p1_00() {
        let mut want = vec![0x00, 0x2C, 0x00, 0x81, 0x0E];
        want.extend_from_slice(b"87654321654321");
        assert_eq!(reset_retry_counter_with_code(b"87654321", b"654321"), want);
        assert_eq!(RESET_RC_BY_CODE, 0x00);
    }

    // --- Generated public key parsing ------------------------------------

    #[test]
    fn parse_generated_public_key_rsa_long_form() {
        // Build 7F49 { 81 <256-byte modulus> 82 <01 00 01> }. The 256-byte
        // modulus forces a long-form (0x82) length on the 81 object, and the
        // total 7F49 length is also long-form.
        let mut modulus = vec![0u8; 256];
        for (i, b) in modulus.iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }
        // Ensure a top bit set somewhere so it reads as a realistic modulus.
        modulus[0] = 0xC0;
        let exponent = [0x01, 0x00, 0x01];

        // Inner value: 81-TLV (long form) + 82-TLV (short form).
        // (81 tag, then 82 = long form with 2 length bytes following.)
        let mut inner = vec![0x81, 0x82];
        inner.push((modulus.len() >> 8) as u8);
        inner.push((modulus.len() & 0xFF) as u8);
        inner.extend_from_slice(&modulus);
        inner.push(0x82);
        inner.push(exponent.len() as u8);
        inner.extend_from_slice(&exponent);

        // Wrap in 7F49 (2-byte tag) with long-form length (82 = 2 length bytes).
        let mut blob = vec![0x7F, 0x49, 0x82];
        blob.push((inner.len() >> 8) as u8);
        blob.push((inner.len() & 0xFF) as u8);
        blob.extend_from_slice(&inner);

        let pk = parse_generated_public_key(&blob).expect("RSA public key parses");
        match pk {
            PublicKey::Rsa {
                modulus: m,
                exponent: e,
            } => {
                assert_eq!(m, modulus);
                assert_eq!(e, exponent.to_vec());
            }
            PublicKey::Ecc { .. } => panic!("expected RSA key"),
        }

        // Bare value (without the 7F49 envelope) also works.
        let pk2 = parse_generated_public_key(&inner).expect("bare value parses");
        match pk2 {
            PublicKey::Rsa {
                modulus: m,
                exponent: e,
            } => {
                assert_eq!(m, modulus);
                assert_eq!(e, exponent.to_vec());
            }
            PublicKey::Ecc { .. } => panic!("expected RSA key"),
        }
    }

    #[test]
    fn parse_generated_public_key_ecc_point() {
        // An ECC key carries 86 (public point) instead of 81/82.
        let mut inner = Vec::new();
        inner.push(0x86);
        inner.push(0x20);
        inner.extend_from_slice(&[0x04; 32]);
        let mut blob = Vec::new();
        blob.push(0x7F);
        blob.push(0x49);
        blob.push(inner.len() as u8);
        blob.extend_from_slice(&inner);
        assert_eq!(
            parse_generated_public_key(&blob),
            Ok(PublicKey::Ecc {
                point: vec![0x04; 32]
            })
        );
        // A 7F49 with neither an RSA modulus nor an EC point is still an error.
        assert_eq!(
            parse_generated_public_key(&[0x7F, 0x49, 0x02, 0x99, 0x00]),
            Err(ParseError::MissingTag(TAG_RSA_MODULUS))
        );
    }

    // --- Instruction / constant sanity -----------------------------------

    #[test]
    fn instruction_codes() {
        assert_eq!(Instruction::GetData.code(), 0xCA);
        assert_eq!(Instruction::PutData.code(), 0xDA);
        assert_eq!(Instruction::Verify.code(), 0x20);
        assert_eq!(Instruction::GetResponse.code(), 0xC0);
        assert_eq!(Instruction::GenerateAsymmetricKeyPair.code(), 0x47);
        assert_eq!(Instruction::PerformSecurityOperation.code(), 0x2A);
        assert_eq!(Instruction::InternalAuthenticate.code(), 0x88);
        assert_eq!(Instruction::ChangeReferenceData.code(), 0x24);
        assert_eq!(GENERATE_KEY, 0x80);
        assert_eq!(READ_PUBLIC_KEY, 0x81);
        assert_eq!(PSO_COMPUTE_SIGNATURE, 0x9E9A);
        assert_eq!(PSO_DECIPHER, 0x8086);
        assert_eq!(PW1_SIGN, 0x81);
        assert_eq!(PW1_OTHER, 0x82);
        assert_eq!(PW3_ADMIN, 0x83);
    }

    // --- PUT DATA builders -----------------------------------------------

    #[test]
    fn key_crt_fpr_and_time_tags() {
        assert_eq!(KeyCrt::Sign.fpr_tag(), 0x00C7);
        assert_eq!(KeyCrt::Decrypt.fpr_tag(), 0x00C8);
        assert_eq!(KeyCrt::Auth.fpr_tag(), 0x00C9);
        assert_eq!(KeyCrt::Sign.time_tag(), 0x00CE);
        assert_eq!(KeyCrt::Decrypt.time_tag(), 0x00CF);
        assert_eq!(KeyCrt::Auth.time_tag(), 0x00D0);
    }

    #[test]
    fn put_data_generic_bytes() {
        // 5F50 splits across P1/P2; case-3 (no Le).
        assert_eq!(
            put_data(TAG_URL, &[0xAA, 0xBB]),
            vec![0x00, 0xDA, 0x5F, 0x50, 0x02, 0xAA, 0xBB]
        );
    }

    #[test]
    fn put_cardholder_name_bytes() {
        // 00 DA 00 5B <Lc=04> "Test"
        assert_eq!(
            put_cardholder_name(b"Test"),
            vec![0x00, 0xDA, 0x00, 0x5B, 0x04, 0x54, 0x65, 0x73, 0x74]
        );
    }

    #[test]
    fn put_url_bytes() {
        // 00 DA 5F 50 <Lc=01> "x"
        assert_eq!(put_url(b"x"), vec![0x00, 0xDA, 0x5F, 0x50, 0x01, 0x78]);
    }

    #[test]
    fn put_fingerprint_bytes() {
        // Signature slot -> C7; 20-byte value of 0xAB.
        let apdu = put_fingerprint(KeyCrt::Sign, &[0xAB; 20]);
        let mut expected = vec![0x00, 0xDA, 0x00, 0xC7, 0x14];
        expected.extend_from_slice(&[0xAB; 20]);
        assert_eq!(apdu, expected);
        assert_eq!(&apdu[..6], &[0x00, 0xDA, 0x00, 0xC7, 0x14, 0xAB]);
    }

    #[test]
    fn put_generation_time_bytes() {
        // Auth slot -> D0; 4-byte big-endian time 0x5D2C0B00.
        assert_eq!(
            put_generation_time(KeyCrt::Auth, 0x5D2C_0B00),
            vec![0x00, 0xDA, 0x00, 0xD0, 0x04, 0x5D, 0x2C, 0x0B, 0x00]
        );
    }

    // --- OpenPGP v4 fingerprint (MPI + SHA-1) ----------------------------

    #[test]
    fn mpi_known_answers() {
        // 8-byte modulus, top byte 0xC1 -> 64 bits (0x40).
        assert_eq!(
            mpi(&[0xC1, 0xF4, 0xD2, 0xA3, 0xC1, 0xF4, 0xD2, 0xA3]),
            vec![0x00, 0x40, 0xC1, 0xF4, 0xD2, 0xA3, 0xC1, 0xF4, 0xD2, 0xA3]
        );
        // exponent 01 00 01 -> 17 bits (0x11).
        assert_eq!(mpi(&[0x01, 0x00, 0x01]), vec![0x00, 0x11, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn mpi_edge_cases() {
        // Leading zero bytes stripped: 00 00 01 -> 1 bit.
        assert_eq!(mpi(&[0x00, 0x00, 0x01]), vec![0x00, 0x01, 0x01]);
        // Top bit set in a single byte: 0x80 -> 8 bits.
        assert_eq!(mpi(&[0x80]), vec![0x00, 0x08, 0x80]);
        // All-zero / empty integers encode as bit length 0 with no value.
        assert_eq!(mpi(&[0x00, 0x00]), vec![0x00, 0x00]);
        assert_eq!(mpi(&[]), vec![0x00, 0x00]);
    }

    #[test]
    fn rsa_v4_fingerprint_known_answer() {
        let modulus = [0xC1, 0xF4, 0xD2, 0xA3, 0xC1, 0xF4, 0xD2, 0xA3];
        let exponent = [0x01, 0x00, 0x01];
        let fpr = rsa_v4_fingerprint(&modulus, &exponent, 0x5D2C_0B00);
        assert_eq!(
            fpr,
            [
                0x51, 0x64, 0x08, 0xC6, 0xA3, 0x00, 0x39, 0xCD, 0xF3, 0x70, 0x93, 0x9F, 0x06, 0x40,
                0x99, 0x5F, 0x21, 0xF3, 0x6C, 0xA5
            ]
        );

        // The generic wrapper agrees when the attributes say RSA.
        let key = PublicKey::Rsa {
            modulus: modulus.to_vec(),
            exponent: exponent.to_vec(),
        };
        let attrs = AlgorithmAttributes::Rsa(RsaAttributes {
            n_bits: 64,
            e_bits: 17,
            format: RsaImportFormat::Standard,
        });
        assert_eq!(v4_fingerprint(&key, &attrs, 0x5D2C_0B00), Ok(fpr));
        // Key/attribute shape mismatch is an error, never a wrong fingerprint.
        let ecc_attrs = AlgorithmAttributes::Ecc {
            kind: EccKind::EdDsa,
            curve: Curve::Ed25519,
            import_with_public_key: false,
        };
        assert_eq!(
            v4_fingerprint(&key, &ecc_attrs, 0),
            Err(ParseError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn mpi_of_25519_point_has_263_bits() {
        // 0x40 || 32 bytes: top byte 0x40 has 7 significant bits -> 7 + 256.
        let mut p = vec![0x40];
        p.extend_from_slice(&[0x42; 32]);
        let m = mpi(&p);
        assert_eq!(&m[..2], &[0x01, 0x07]);
        assert_eq!(&m[2..], &p[..]);
    }

    #[test]
    fn ecdh_kdf_params_follow_gnupg() {
        assert_eq!(ecdh_kdf_params(Curve::X25519), [0x03, 0x01, 0x08, 0x07]);
        assert_eq!(ecdh_kdf_params(Curve::NistP256), [0x03, 0x01, 0x08, 0x07]);
        assert_eq!(ecdh_kdf_params(Curve::NistP384), [0x03, 0x01, 0x09, 0x08]);
        assert_eq!(
            ecdh_kdf_params(Curve::BrainpoolP512r1),
            [0x03, 0x01, 0x0A, 0x09]
        );
        assert_eq!(ecdh_kdf_params(Curve::NistP521), [0x03, 0x01, 0x0A, 0x09]);
    }

    #[test]
    fn ecc_v4_fingerprint_known_answers() {
        // Vectors computed independently (SHA-1 over the RFC 4880 §12.2 packet
        // with the RFC 6637 §9 field layout) — not derived from this code.
        let t = 0x5D2C_0B00;
        let p25519 = [0x42u8; 32]; // raw card form; packet form is 40||point
        assert_eq!(
            ecc_v4_fingerprint(EccKind::EdDsa, Curve::Ed25519, &p25519, t),
            hex20("221e61835aa5b9db5f50718f35bf850566eec58a")
        );
        assert_eq!(
            ecc_v4_fingerprint(EccKind::Ecdh, Curve::X25519, &p25519, t),
            hex20("31645415dcaad2114d282ef24c8eded03d76cab6")
        );
        // A card that already prefixes 0x40 yields the same fingerprint.
        let mut prefixed = vec![0x40];
        prefixed.extend_from_slice(&p25519);
        assert_eq!(
            ecc_v4_fingerprint(EccKind::EdDsa, Curve::Ed25519, &prefixed, t),
            hex20("221e61835aa5b9db5f50718f35bf850566eec58a")
        );
        let mut p256 = vec![0x04];
        p256.extend_from_slice(&[0x11; 32]);
        p256.extend_from_slice(&[0x22; 32]);
        assert_eq!(
            ecc_v4_fingerprint(EccKind::Ecdsa, Curve::NistP256, &p256, t),
            hex20("01059cf3677f627f7b04600559ba4ab49e9e94ba")
        );
        assert_eq!(
            ecc_v4_fingerprint(EccKind::Ecdh, Curve::NistP256, &p256, t),
            hex20("d8d15006bb31e1366679a954494a35bea0a3541e")
        );
        // The generic wrapper routes by attributes.
        let key = PublicKey::Ecc {
            point: p25519.to_vec(),
        };
        let attrs = AlgorithmAttributes::Ecc {
            kind: EccKind::Ecdh,
            curve: Curve::X25519,
            import_with_public_key: false,
        };
        assert_eq!(
            v4_fingerprint(&key, &attrs, t),
            Ok(hex20("31645415dcaad2114d282ef24c8eded03d76cab6"))
        );
    }

    fn hex20(s: &str) -> [u8; 20] {
        let mut out = [0u8; 20];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    // --- Key import: BER helpers -----------------------------------------

    #[test]
    fn minimal_be_strips_leading_zeros() {
        assert_eq!(minimal_be(0), vec![0x00]);
        assert_eq!(minimal_be(3), vec![0x03]);
        assert_eq!(minimal_be(0x80), vec![0x80]);
        assert_eq!(minimal_be(128), vec![0x80]);
        assert_eq!(minimal_be(256), vec![0x01, 0x00]);
        assert_eq!(minimal_be(259), vec![0x01, 0x03]);
    }

    #[test]
    fn ber_len_short_and_long_form() {
        assert_eq!(ber_len(0x00), vec![0x00]);
        assert_eq!(ber_len(0x7F), vec![0x7F]);
        // 0x80 crosses into long form: 0x81 + one length octet.
        assert_eq!(ber_len(0x80), vec![0x81, 0x80]);
        assert_eq!(ber_len(0xFF), vec![0x81, 0xFF]);
        // Two-octet lengths use 0x82.
        assert_eq!(ber_len(0x0100), vec![0x82, 0x01, 0x00]);
        assert_eq!(ber_len(259), vec![0x82, 0x01, 0x03]);
    }

    #[test]
    fn key_template_entry_minimal_lengths() {
        // The field length is the tag's BER length, no value: e(3) -> 91 03;
        // a 128-byte prime -> 92 81 80 (long-form BER length for 0x80).
        assert_eq!(key_template_entry(0x91, 3), vec![0x91, 0x03]);
        assert_eq!(key_template_entry(0x92, 128), vec![0x92, 0x81, 0x80]);
        // A 256-byte field: 93 82 01 00.
        assert_eq!(key_template_entry(0x93, 256), vec![0x93, 0x82, 0x01, 0x00]);
    }

    // --- Key import: extended header list (exact bytes) ------------------

    // A synthetic CRT key used across the import KATs. All six components are
    // tiny so the expected bytes can be written out by hand.
    fn synthetic_crt_key() -> RsaPrivateKeyParts<'static> {
        RsaPrivateKeyParts {
            e: &[0x01, 0x00, 0x01], // 3
            p: &[0xAA, 0xBB],       // 2
            q: &[0xCC, 0xDD],       // 2
            u: &[0x11, 0x22],       // 2
            dp: &[0x33],            // 1
            dq: &[0x44, 0x55],      // 2
            n: &[0x99, 0x88, 0x77], // 3 (only emitted for *WithModulus)
        }
    }

    #[test]
    fn rsa_algorithm_attributes_parse() {
        // 01 | n=0800 (2048) | e=0020 (32) | format=02 (CRT).
        let attr = [0x01, 0x08, 0x00, 0x00, 0x20, 0x02];
        let got = parse_rsa_algorithm_attributes(&attr).unwrap();
        assert_eq!(got.n_bits, 2048);
        assert_eq!(got.e_bits, 32);
        assert_eq!(got.format, RsaImportFormat::Crt);

        // A 5-byte attribute (no format byte) defaults to Standard.
        let short = [0x01, 0x08, 0x00, 0x00, 0x11];
        assert_eq!(
            parse_rsa_algorithm_attributes(&short).unwrap().format,
            RsaImportFormat::Standard
        );
        // Non-RSA (e.g. EdDSA 0x16) is rejected.
        assert_eq!(
            parse_rsa_algorithm_attributes(&[0x16, 0x2B]),
            Err(ParseError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn algorithm_attributes_parse_ecc_and_rsa() {
        // The in-tree ARD fixture's C2 (ECDH cv25519) and C3 (EdDSA Ed25519).
        let c2 = [
            0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
        ];
        assert_eq!(
            parse_algorithm_attributes(&c2).unwrap(),
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdh,
                curve: Curve::X25519,
                import_with_public_key: false
            }
        );
        let c3 = [0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01];
        assert_eq!(
            parse_algorithm_attributes(&c3).unwrap(),
            AlgorithmAttributes::Ecc {
                kind: EccKind::EdDsa,
                curve: Curve::Ed25519,
                import_with_public_key: false
            }
        );
        // Optional trailing import-format byte FF ("import with public key").
        let c1 = [0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0xFF];
        assert_eq!(
            parse_algorithm_attributes(&c1).unwrap(),
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdsa,
                curve: Curve::NistP256,
                import_with_public_key: true
            }
        );
        // RSA still goes through the RSA parser.
        let rsa = [0x01, 0x08, 0x00, 0x00, 0x20, 0x02];
        assert_eq!(
            parse_algorithm_attributes(&rsa).unwrap(),
            AlgorithmAttributes::Rsa(RsaAttributes {
                n_bits: 2048,
                e_bits: 32,
                format: RsaImportFormat::Crt
            })
        );
        // Optional trailing import-format byte 00 ("import without public key",
        // the standard PKCS#8-ish form) parses the same as no trailing byte.
        let c1_00 = [0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x00];
        assert_eq!(
            parse_algorithm_attributes(&c1_00).unwrap(),
            AlgorithmAttributes::Ecc {
                kind: EccKind::Ecdsa,
                curve: Curve::NistP256,
                import_with_public_key: false
            }
        );
        // A bogus trailing byte (neither 00 nor FF, as seen on some YubiKey
        // 5.2 firmware) is still tolerated by dropping it, per GnuPG.
        let c3_bogus = [
            0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01, 0x2A,
        ];
        assert_eq!(
            parse_algorithm_attributes(&c3_bogus).unwrap(),
            AlgorithmAttributes::Ecc {
                kind: EccKind::EdDsa,
                curve: Curve::Ed25519,
                import_with_public_key: false
            }
        );
        // Unknown curve, unknown id, empty: errors, never panics. Ed448
        // (2B 65 70) stays unsupported even after the trailing-byte retry:
        // dropping 70 leaves 2B 65, which is also not a modelled OID.
        assert_eq!(
            parse_algorithm_attributes(&[0x16, 0x2B, 0x65, 0x70]),
            Err(ParseError::UnsupportedAlgorithm)
        );
        assert_eq!(
            parse_algorithm_attributes(&[0x2A, 0x00]),
            Err(ParseError::UnsupportedAlgorithm)
        );
        assert_eq!(
            parse_algorithm_attributes(&[]),
            Err(ParseError::UnexpectedLength)
        );
        assert_eq!(
            parse_algorithm_attributes(&[0x16]),
            Err(ParseError::UnsupportedAlgorithm)
        );
    }

    #[test]
    fn algorithm_attributes_key_alg_and_labels() {
        let a = parse_algorithm_attributes(&[0x12, 0x2B, 0x81, 0x04, 0x00, 0x22]).unwrap();
        assert_eq!(a.key_alg(), Some(KeyAlg::NistP384));
        assert_eq!(a.label(), "ECDH NIST P-384");
        let r = parse_algorithm_attributes(&[0x01, 0x10, 0x00, 0x00, 0x20, 0x00]).unwrap();
        assert_eq!(r.key_alg(), Some(KeyAlg::Rsa4096));
        assert_eq!(r.label(), "RSA-4096");
        // An RSA size we don't offer still labels honestly, just isn't a KeyAlg.
        let odd = parse_algorithm_attributes(&[0x01, 0x04, 0x00, 0x00, 0x20, 0x00]).unwrap();
        assert_eq!(odd.key_alg(), None);
        assert_eq!(odd.label(), "RSA-1024");
        // describe() never fails: the status line must render any card.
        assert_eq!(
            describe_algorithm_attributes(&[
                0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01
            ]),
            "EdDSA Ed25519"
        );
        assert_eq!(
            describe_algorithm_attributes(&[0x13, 0x2B, 0x65, 0x70]),
            "ECDSA (unknown curve 2b6570)"
        );
        assert_eq!(describe_algorithm_attributes(&[0x2A]), "algorithm 0x2A");
        assert_eq!(describe_algorithm_attributes(&[]), "none");
    }

    #[test]
    fn extended_header_list_crt_synthetic_exact_bytes() {
        // CRT format, e_bits = 17 -> e_reqlen = 3 (e already 3 bytes, no pad).
        let key = synthetic_crt_key();
        let ehl = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, 17).unwrap();

        // 7F48 value: 91 03  92 02  93 02  94 02  95 01  96 02
        //   (each = tag + BER length, no value) -> 6 x 2 = 12 bytes = 0x0C.
        // 5F48 value: e||p||q||u||dp||dq = 3+2+2+2+1+2 = 12 bytes = 0x0C.
        // 4D value: B6 00 (2) | 7F48 0C + 12 (15) | 5F48 0C + 12 (15) = 32 = 0x20.
        let expected = vec![
            0x4D, 0x20, // 4D, len 32
            0xB6, 0x00, // empty CRT (sign)
            0x7F, 0x48, 0x0C, // 7F48, len 12
            0x91, 0x03, //   e  len = 3
            0x92, 0x02, //   p  len = 2
            0x93, 0x02, //   q  len = 2
            0x94, 0x02, //   u  len = 2
            0x95, 0x01, //   dp len = 1
            0x96, 0x02, //   dq len = 2
            0x5F, 0x48, 0x0C, // 5F48, len 12
            0x01, 0x00, 0x01, //   e
            0xAA, 0xBB, //   p
            0xCC, 0xDD, //   q
            0x11, 0x22, //   u
            0x33, //   dp
            0x44, 0x55, //   dq
        ];
        assert_eq!(ehl, expected);
    }

    #[test]
    fn extended_header_list_pads_exponent_to_e_bits() {
        // e_bits = 32 -> e_reqlen = 4; e = 01 00 01 is left-padded to 00 01 00 01.
        let key = synthetic_crt_key();
        let ehl = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, 32).unwrap();
        // 91 entry now declares BER length 4 (2 bytes: 91 04)...
        assert_eq!(&ehl[7..9], &[0x91, 0x04]);
        // ...the 7F48 value is 12 bytes (6 x 2), so 5F48 starts at offset 19.
        assert_eq!(&ehl[19..22], &[0x5F, 0x48, 0x0D]); // 13 = 4+2+2+2+1+2
                                                       // ...and the 5F48 data starts with the padded exponent 00 01 00 01.
        assert_eq!(&ehl[22..26], &[0x00, 0x01, 0x00, 0x01]);
    }

    #[test]
    fn extended_header_list_standard_omits_crt() {
        // Standard format emits only e, p, q (the card derives the rest).
        let key = synthetic_crt_key();
        let ehl = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Standard, 17).unwrap();
        let expected = vec![
            0x4D, 0x15, // 4D, len 21
            0xB6, 0x00, //
            0x7F, 0x48, 0x06, // 7F48, len 6
            0x91, 0x03, //   e len = 3
            0x92, 0x02, //   p len = 2
            0x93, 0x02, //   q len = 2
            0x5F, 0x48, 0x07, // 5F48, len 7
            0x01, 0x00, 0x01, 0xAA, 0xBB, 0xCC, 0xDD,
        ];
        assert_eq!(ehl, expected);
    }

    #[test]
    fn extended_header_list_crt_with_modulus_appends_n() {
        // CrtWithModulus adds a 97 entry for n and appends n to 5F48.
        let key = synthetic_crt_key();
        let ehl =
            extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::CrtWithModulus, 17).unwrap();
        // 7F48 gains 97 03; its value is now 14 bytes (0x0E): 6 CRT entries + 97 03.
        assert_eq!(&ehl[4..7], &[0x7F, 0x48, 0x0E]);
        // The 97 entry is the last template entry (after 12 bytes of entries).
        assert_eq!(&ehl[19..21], &[0x97, 0x03]);
        // 5F48 ends with n = 99 88 77.
        assert_eq!(&ehl[ehl.len() - 3..], &[0x99, 0x88, 0x77]);
    }

    #[test]
    fn extended_header_list_crt_per_slot() {
        let key = synthetic_crt_key();
        // The CRT is the empty template at bytes [2..4] of the 4D value.
        let sign = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, 17).unwrap();
        let dec = extended_header_list(KeyCrt::Decrypt, &key, RsaImportFormat::Crt, 17).unwrap();
        let auth = extended_header_list(KeyCrt::Auth, &key, RsaImportFormat::Crt, 17).unwrap();
        assert_eq!(sign[2..4], [0xB6, 0x00]);
        assert_eq!(dec[2..4], [0xB8, 0x00]);
        assert_eq!(auth[2..4], [0xA4, 0x00]);
    }

    // --- Key import: full APDU -------------------------------------------

    #[test]
    fn import_rsa_key_crt_synthetic_full_apdu() {
        let key = synthetic_crt_key();
        let apdu = import_rsa_key(KeyCrt::Sign, &key, RsaImportFormat::Crt, 17).unwrap();

        // 4D object = 2 (tag+len) + 32 (value) = 34 bytes = 0x22.
        // Extended APDU: 00 DB 3F FF 00 00 22 <34 bytes> (odd PUT DATA).
        let mut expected = vec![0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x00, 0x22];
        expected.extend_from_slice(
            &extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, 17).unwrap(),
        );
        assert_eq!(apdu, expected);
        assert_eq!(apdu.len(), 7 + 34);
    }

    // --- Key import: realistic 2048-bit standard case (long-form lengths) --
    //
    // Standard form (e, p, q) is what real YubiKey 5 cards declare and accept;
    // ykman imports RSA to v5 keys this way. The primes are full 128-byte
    // fields, so their 7F48 entries use the long-form BER length 81 80.

    #[test]
    fn extended_header_list_realistic_2048_standard_long_form() {
        let e = [0x01u8, 0x00, 0x01];
        let f = [0xAAu8; 128];
        let key = RsaPrivateKeyParts {
            e: &e,
            p: &f,
            q: &f,
            u: &[],
            dp: &[],
            dq: &[],
            n: &[],
        };
        let ehl = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Standard, 17).unwrap();

        // 7F48 value: 91 03  92 81 80  93 81 80 -> 2 + 3 + 3 = 8 bytes = 0x08.
        let template = [
            0x91u8, 0x03, // e len = 3
            0x92, 0x81, 0x80, // p len = 128 (long-form)
            0x93, 0x81, 0x80, // q len = 128
        ];
        // 5F48 value = e||p||q = 3 + 128 + 128 = 259 = 0x0103 -> 5F 48 82 01 03.
        let key_data_len = 3 + 128 + 128;
        assert_eq!(key_data_len, 259);

        // 4D value = B6 00 (2) + (7F 48 08 + 8 = 11) + (5F 48 82 01 03 + 259 = 264)
        //          = 2 + 11 + 264 = 277.
        let v4d_len = 2 + (3 + template.len()) + (5 + key_data_len);
        assert_eq!(v4d_len, 277);

        // 277 = 0x0115 -> 4D 82 01 15.
        let mut prefix = Vec::new();
        prefix.extend_from_slice(&[0x4D, 0x82, 0x01, 0x15]);
        prefix.extend_from_slice(&[0xB6, 0x00]);
        prefix.extend_from_slice(&[0x7F, 0x48, 0x08]);
        prefix.extend_from_slice(&template);
        prefix.extend_from_slice(&[0x5F, 0x48, 0x82, 0x01, 0x03]);
        prefix.extend_from_slice(&[0x01, 0x00, 0x01]); // e

        assert_eq!(&ehl[..prefix.len()], &prefix[..]);
        // Total EHL = 4 (4D 82 01 15) + 277 = 281.
        assert_eq!(ehl.len(), 4 + 277);
    }

    #[test]
    fn import_rsa_key_realistic_standard_extended_lc() {
        let e = [0x01u8, 0x00, 0x01];
        let f = [0xAAu8; 128];
        let key = RsaPrivateKeyParts {
            e: &e,
            p: &f,
            q: &f,
            u: &[],
            dp: &[],
            dq: &[],
            n: &[],
        };
        let apdu = import_rsa_key(KeyCrt::Sign, &key, RsaImportFormat::Standard, 17).unwrap();
        // EHL = 281 bytes = 0x0119. APDU = 00 DB 3F FF 00 01 19 <281> (odd PUT DATA).
        assert_eq!(&apdu[..7], &[0x00, 0xDB, 0x3F, 0xFF, 0x00, 0x01, 0x19]);
        assert_eq!(apdu.len(), 7 + 281);
    }

    // --- Key import: command-chaining fallback ---------------------------

    #[test]
    fn put_data_odd_chained_multi_chunk() {
        // 300 bytes, 254-byte chunks -> two chunks (254 + 46).
        let data: Vec<u8> = (0..300u16).map(|i| i as u8).collect();
        let chunks = put_data_odd_chained(0x3F, 0xFF, &data, 254);
        assert_eq!(chunks.len(), 2);
        // Non-final chunk: chaining class bit (CLA 0x10), Lc 0xFE (254).
        assert_eq!(&chunks[0][..5], &[0x10, 0xDB, 0x3F, 0xFF, 0xFE]);
        assert_eq!(chunks[0].len(), 5 + 254);
        // Final chunk: CLA 0x00, Lc 0x2E (46 = 300 - 254).
        assert_eq!(&chunks[1][..5], &[0x00, 0xDB, 0x3F, 0xFF, 0x2E]);
        assert_eq!(chunks[1].len(), 5 + 46);
        // Reassembled chunk bodies equal the original data.
        let body: Vec<u8> = chunks.iter().flat_map(|c| c[5..].iter().copied()).collect();
        assert_eq!(body, data);
    }

    #[test]
    fn put_data_odd_chained_single_chunk_clears_chain_bit() {
        let data = [0xAAu8; 10];
        let chunks = put_data_odd_chained(0x3F, 0xFF, &data, 254);
        assert_eq!(chunks.len(), 1);
        // A lone chunk is the final chunk: CLA 0x00, no chaining bit.
        assert_eq!(&chunks[0][..5], &[0x00, 0xDB, 0x3F, 0xFF, 0x0A]);
        assert_eq!(&chunks[0][5..], &data);
    }

    #[test]
    fn import_chained_reassembles_to_extended_body() {
        // The chained chunks' bodies must reassemble to exactly the
        // extended-length APDU's data field (the 4D Extended Header List), so
        // the two transport paths present the card byte-identical key material.
        let e = [0x01u8, 0x00, 0x01];
        let f = [0xAAu8; 128];
        let key = RsaPrivateKeyParts {
            e: &e,
            p: &f,
            q: &f,
            u: &[],
            dp: &[],
            dq: &[],
            n: &[],
        };
        let ehl = extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Standard, 17).unwrap();
        let chunks =
            import_rsa_key_chained(KeyCrt::Sign, &key, RsaImportFormat::Standard, 17, 254).unwrap();
        // EHL is 281 bytes -> 254 + 27 = two chunks.
        assert_eq!(chunks.len(), 2);
        assert_eq!(chunks[0][0], 0x10); // chaining bit set on the non-final link
        assert_eq!(chunks[1][0], 0x00); // cleared on the final link
        let body: Vec<u8> = chunks.iter().flat_map(|c| c[5..].iter().copied()).collect();
        assert_eq!(body, ehl);
    }

    #[test]
    fn import_builders_error_on_impossible_card_exponent_widths() {
        // KEY-019: e_bits is card-supplied (a hostile or buggy card controls
        // it). A field narrower than the key's exponent must surface as a
        // typed error from every builder — never a panic — because truncating
        // would import a *different* key and panicking aborts mid-import.
        let key = synthetic_crt_key(); // e = 01 00 01 (3 bytes minimal)
        for e_bits in [0u16, 8] {
            assert!(
                extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits).is_err()
            );
            assert!(import_rsa_key(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits).is_err());
            assert!(
                import_rsa_key_chained(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits, 254)
                    .is_err()
            );
        }
        // Wide-enough declared fields still build: 17 bits -> 3 bytes, 32 -> 4.
        for e_bits in [17u16, 32] {
            assert!(extended_header_list(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits).is_ok());
            assert!(import_rsa_key(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits).is_ok());
            assert!(
                import_rsa_key_chained(KeyCrt::Sign, &key, RsaImportFormat::Crt, e_bits, 254)
                    .is_ok()
            );
        }
        // The error reports both widths (3-byte exponent vs 1-byte field).
        let err = import_rsa_key(KeyCrt::Sign, &key, RsaImportFormat::Crt, 8).unwrap_err();
        assert_eq!(
            err,
            ExponentTooWide {
                e_len: 3,
                field_len: 1
            }
        );
    }

    #[test]
    fn curve_field_lengths() {
        assert_eq!(Curve::Ed25519.field_len(), 32);
        assert_eq!(Curve::X25519.field_len(), 32);
        assert_eq!(Curve::NistP256.field_len(), 32);
        assert_eq!(Curve::Secp256k1.field_len(), 32);
        assert_eq!(Curve::NistP384.field_len(), 48);
        assert_eq!(Curve::NistP521.field_len(), 66);
        assert_eq!(Curve::BrainpoolP256r1.field_len(), 32);
        assert_eq!(Curve::BrainpoolP384r1.field_len(), 48);
        assert_eq!(Curve::BrainpoolP512r1.field_len(), 64);
    }

    #[test]
    fn ecc_header_list_pads_a_short_scalar() {
        // A P-256 scalar whose top byte is zero arrives as 31 bytes; the card
        // wants the full 32-byte field, so it is left-padded.
        let scalar = [0x11u8; 31];
        let key = EccPrivateKeyParts {
            scalar: &scalar,
            public: None,
        };
        let ehl = ecc_extended_header_list(KeyCrt::Sign, &key, 32).unwrap();
        let mut want = vec![
            0x4D, 0x2A, // 4D, 42 bytes
            0xB6, 0x00, // signature slot
            0x7F, 0x48, 0x02, 0x92, 0x20, // template: 92 = 32-byte scalar
            0x5F, 0x48, 0x20, 0x00, // 5F48, 32 bytes, the pad byte
        ];
        want.extend_from_slice(&scalar);
        assert_eq!(ehl, want);
    }

    #[test]
    fn ecc_header_list_with_public_point() {
        let scalar = [0x22u8; 32];
        let mut point = vec![0x04u8];
        point.extend_from_slice(&[0x33u8; 64]);
        let key = EccPrivateKeyParts {
            scalar: &scalar,
            public: Some(&point),
        };
        let ehl = ecc_extended_header_list(KeyCrt::Decrypt, &key, 32).unwrap();
        let mut want = vec![
            0x4D, 0x6D, // 4D, 109 bytes
            0xB8, 0x00, // decryption slot
            0x7F, 0x48, 0x04, 0x92, 0x20, 0x99, 0x41, // scalar 32, public 65
            0x5F, 0x48, 0x61, // 97 bytes: scalar || point
        ];
        want.extend_from_slice(&scalar);
        want.extend_from_slice(&point);
        assert_eq!(ehl, want);
    }

    #[test]
    fn ecc_header_list_ed25519_seed() {
        let seed = [0x44u8; 32];
        let key = EccPrivateKeyParts {
            scalar: &seed,
            public: None,
        };
        let ehl = ecc_extended_header_list(KeyCrt::Auth, &key, Curve::Ed25519.field_len()).unwrap();
        let mut want = vec![
            0x4D, 0x2A, 0xA4, 0x00, 0x7F, 0x48, 0x02, 0x92, 0x20, 0x5F, 0x48, 0x20,
        ];
        want.extend_from_slice(&seed);
        assert_eq!(ehl, want);
    }

    #[test]
    fn ecc_header_list_p521_field() {
        // P-521 scalars are 66 bytes; a 65-byte one is padded to 66.
        let scalar = [0x01u8; 65];
        let key = EccPrivateKeyParts {
            scalar: &scalar,
            public: None,
        };
        let ehl =
            ecc_extended_header_list(KeyCrt::Sign, &key, Curve::NistP521.field_len()).unwrap();
        assert_eq!(
            &ehl[..13],
            &[0x4D, 0x4C, 0xB6, 0x00, 0x7F, 0x48, 0x02, 0x92, 0x42, 0x5F, 0x48, 0x42, 0x00]
        );
        assert_eq!(&ehl[13..], &scalar);
    }

    #[test]
    fn ecc_header_list_scalar_wider_than_field() {
        // One defensive leading zero (a DER INTEGER habit) is dropped.
        let mut scalar = vec![0x00u8];
        scalar.extend_from_slice(&[0x55u8; 32]);
        let key = EccPrivateKeyParts {
            scalar: &scalar,
            public: None,
        };
        let ehl = ecc_extended_header_list(KeyCrt::Sign, &key, 32).unwrap();
        assert_eq!(&ehl[12..], &[0x55u8; 32]);
        // A genuinely wider scalar is a different key: an error, not a cut.
        let wide = [0x55u8; 33];
        let key = EccPrivateKeyParts {
            scalar: &wide,
            public: None,
        };
        let err = ecc_extended_header_list(KeyCrt::Sign, &key, 32).unwrap_err();
        assert_eq!(
            err,
            ScalarTooWide {
                scalar_len: 33,
                field_len: 32
            }
        );
        assert!(import_ecc_key(KeyCrt::Sign, &key, 32).is_err());
        assert!(import_ecc_key_chained(KeyCrt::Sign, &key, 32, 254).is_err());
    }

    #[test]
    fn ecc_scalar_fits_matches_the_builder() {
        let mut zero_led = vec![0x00u8];
        zero_led.extend_from_slice(&[0x55u8; 32]);
        let cases: [(&[u8], bool); 5] = [
            (&[0x55u8; 31], true),
            (&[0x55u8; 32], true),
            (&zero_led, true),
            (&[0x55u8; 33], false),
            (&[0x00u8; 34], false),
        ];
        for (scalar, fits) in cases {
            assert_eq!(ecc_scalar_fits(scalar, 32), fits, "{} bytes", scalar.len());
            let key = EccPrivateKeyParts {
                scalar,
                public: None,
            };
            assert_eq!(
                ecc_extended_header_list(KeyCrt::Sign, &key, 32).is_ok(),
                fits
            );
        }
    }

    #[test]
    fn import_ecc_key_apdu_and_chained_split() {
        // P-521 with its 133-byte public point: a 216-byte 4D object, so
        // 100-byte links split it three ways.
        let scalar = [0x66u8; 66];
        let mut point = vec![0x04u8];
        point.extend_from_slice(&[0x77u8; 132]);
        let key = EccPrivateKeyParts {
            scalar: &scalar,
            public: Some(&point),
        };
        let ehl = ecc_extended_header_list(KeyCrt::Sign, &key, 66).unwrap();
        let apdu = import_ecc_key(KeyCrt::Sign, &key, 66).unwrap();
        let lc = ehl.len() as u16;
        assert_eq!(
            &apdu[..7],
            &[0x00, 0xDB, 0x3F, 0xFF, 0x00, (lc >> 8) as u8, lc as u8]
        );
        assert_eq!(&apdu[7..], &ehl[..]);

        assert_eq!(ehl.len(), 216);
        let chunks = import_ecc_key_chained(KeyCrt::Sign, &key, 66, 100).unwrap();
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0][0], 0x10);
        assert_eq!(chunks[1][0], 0x10);
        assert_eq!(chunks[2][0], 0x00);
        let body: Vec<u8> = chunks.iter().flat_map(|c| c[5..].iter().copied()).collect();
        assert_eq!(body, ehl);
    }

    #[test]
    fn find_nested_caps_recursion_depth() {
        // ~16 000 levels of `73 <len> 73 <len> …` (as deep as 2-byte BER
        // lengths allow) — without the depth cap this overflows the stack,
        // one recursion frame (plus a Vec) per ~4 input bytes. With it, the
        // search just gives up.
        let mut v: Vec<u8> = vec![0x73, 0x00];
        while v.len() < 65_000 {
            let mut w = Vec::with_capacity(v.len() + 4);
            w.push(0x73);
            if v.len() < 0x80 {
                w.push(v.len() as u8);
            } else if v.len() <= 0xFF {
                w.extend([0x81, v.len() as u8]);
            } else {
                w.extend([0x82, (v.len() >> 8) as u8, v.len() as u8]);
            }
            w.extend_from_slice(&v);
            v = w;
        }
        let tlvs = parse_tlvs(&v).unwrap();
        assert_eq!(find_nested(&tlvs, 0xC5), None);
        // Sanity: realistic nesting (6E → 73 → C5) still resolves.
        let inner = [0xC5u8, 0x02, 0xAA, 0xBB];
        let mut mid = vec![0x73, inner.len() as u8];
        mid.extend_from_slice(&inner);
        let mut outer = vec![0x6E, mid.len() as u8];
        outer.extend_from_slice(&mid);
        let tlvs = parse_tlvs(&outer).unwrap();
        assert_eq!(find_nested(&tlvs, 0xC5), Some(&[0xAA, 0xBB][..]));
    }
}

#[cfg(test)]
mod manufacturer_tests {
    use super::*;

    #[test]
    fn touch_setting_and_vendor_rule() {
        assert_eq!(uif_asks_touch(&[0x00, 0x20]), Some(false));
        for on in [0x01, 0x02, 0x03, 0x04] {
            assert_eq!(uif_asks_touch(&[on, 0x20]), Some(true));
        }
        assert_eq!(uif_asks_touch(&[]), None);
        assert_eq!(KeyCrt::Sign.uif_tag(), 0x00D6);
        assert_eq!(KeyCrt::Decrypt.uif_tag(), 0x00D7);
        assert_eq!(KeyCrt::Auth.uif_tag(), 0x00D8);
        assert!(!may_ask_touch_to_write(Some(0x0006)));
        assert!(!may_ask_touch_to_write(Some(0x000F)));
        assert!(may_ask_touch_to_write(Some(MANUFACTURER_ID_TOKEN2)));
        assert!(may_ask_touch_to_write(None));
    }

    fn aid(ver: [u8; 2], mfr: u16) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[..6].copy_from_slice(&AID_PREFIX);
        a[6..8].copy_from_slice(&ver);
        a[8..10].copy_from_slice(&mfr.to_be_bytes());
        a
    }

    #[test]
    fn kdf_tested_families() {
        let y = aid([3, 4], 0x0006);
        assert!(kdf_switch_tested(&y, Some((5, 7, 4))));
        assert!(kdf_switch_tested(&y, Some((5, 2, 3))));
        assert!(!kdf_switch_tested(&y, Some((5, 2, 2))));
        assert!(!kdf_switch_tested(&y, None));
        assert!(kdf_switch_tested(&aid([3, 4], 0x000F), None));
        assert!(!kdf_switch_tested(&aid([3, 3], 0x000F), None));
        assert!(kdf_switch_tested(&aid([3, 4], 0x0011), None));
        assert!(!kdf_switch_tested(&aid([3, 3], 0x0011), None));
        assert!(!kdf_switch_tested(&aid([3, 5], 0x000F), None));
        assert!(!kdf_switch_tested(&aid([4, 0], 0x0011), None));
        assert!(!kdf_switch_tested(&aid([3, 4], 0xF1D0), None));
        assert!(!kdf_switch_tested(&aid([3, 4], 0xF517), None));
        assert!(!kdf_switch_tested(
            &aid([3, 4], 0x0006)[..9],
            Some((5, 7, 4))
        ));
    }

    #[test]
    fn yubico_version_reply() {
        assert_eq!(parse_yubico_version(&[5, 7, 4]), Some((5, 7, 4)));
        assert_eq!(parse_yubico_version(&[0x05, 0x10, 0x02]), Some((5, 10, 2)));
        assert_eq!(parse_yubico_version(&[5, 7]), None);
        assert_eq!(parse_yubico_version(&[5, 0x0A, 0]), None);
        assert_eq!(get_yubico_version(), [0x00, 0xF1, 0x00, 0x00, 0x00]);
        assert_eq!(aid_version(&aid([3, 4], 6)), Some((3, 4)));
        assert_eq!(aid_version(&aid([3, 4], 6)[..7]), None);
        let mut bad = aid([3, 4], 6);
        bad[0] = 0x00;
        assert_eq!(aid_version(&bad), None);
    }

    #[test]
    fn aid_manufacturer_id_extracts_bytes_8_9() {
        // D2 76 00 01 24 01 | 03 04 (version) | 00 11 (Token2) | AA BB CC DD (serial) | 00 00
        let aid = [
            0xD2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x11, 0xAA, 0xBB, 0xCC, 0xDD,
            0x00, 0x00,
        ];
        assert_eq!(aid_manufacturer_id(&aid), Some(0x0011));
        // Yubico example: manufacturer 00 06.
        let mut yk = aid;
        yk[8] = 0x00;
        yk[9] = 0x06;
        assert_eq!(aid_manufacturer_id(&yk), Some(0x0006));
        // Wrong prefix -> None.
        let mut bad = aid;
        bad[0] = 0x00;
        assert_eq!(aid_manufacturer_id(&bad), None);
        // Too short (no manufacturer bytes) -> None.
        assert_eq!(aid_manufacturer_id(&aid[..9]), None);
    }

    #[test]
    fn manufacturer_name_maps_registry_and_rejects_special_ranges() {
        assert_eq!(manufacturer_name(0x0011), Some("Token2"));
        assert_eq!(manufacturer_name(0x0006), Some("Yubico"));
        assert_eq!(manufacturer_name(0x0005), Some("ZeitControl"));
        assert_eq!(manufacturer_name(0x000F), Some("Nitrokey"));
        assert_eq!(manufacturer_name(0xF1D0), Some("CanoKeys"));
        // Unknown, test, and unmanaged-S/N ranges -> None (caller falls back).
        assert_eq!(manufacturer_name(0x1234), None);
        assert_eq!(manufacturer_name(0x0000), None); // test card
        assert_eq!(manufacturer_name(0xFFFF), None); // test card
        assert_eq!(manufacturer_name(0xFF42), None); // unmanaged S/N range
    }

    // --- Key algorithms: curves, attribute bytes ------------------------

    #[test]
    fn curve_oids_round_trip() {
        for c in Curve::ALL {
            assert_eq!(Curve::from_oid(c.oid()), Some(c), "{}", c.label());
        }
        assert_eq!(Curve::from_oid(&[0x2B, 0x65, 0x70]), None); // Ed448: not modelled
        assert_eq!(Curve::from_oid(&[]), None);
    }

    #[test]
    fn key_alg_attribute_bytes_exact() {
        // EdDSA (16) + Ed25519 OID in the signature slot.
        assert_eq!(
            KeyAlg::Ed25519.attributes(KeyCrt::Sign).unwrap(),
            vec![0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01]
        );
        // ECDH (12) + cv25519 OID in the decryption slot — the exact bytes of
        // the in-tree ARD fixture's C2.
        assert_eq!(
            KeyAlg::X25519.attributes(KeyCrt::Decrypt).unwrap(),
            vec![0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01]
        );
        // NIST curves: ECDSA (13) for sign/auth, ECDH (12) for decrypt.
        assert_eq!(
            KeyAlg::NistP256.attributes(KeyCrt::Auth).unwrap(),
            vec![0x13, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        );
        assert_eq!(
            KeyAlg::NistP256.attributes(KeyCrt::Decrypt).unwrap(),
            vec![0x12, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]
        );
        assert_eq!(
            KeyAlg::NistP384.attributes(KeyCrt::Sign).unwrap(),
            vec![0x13, 0x2B, 0x81, 0x04, 0x00, 0x22]
        );
        // RSA: 01 | n_bits | e_bits=0020 | format=00 (standard), as GnuPG writes it.
        assert_eq!(
            KeyAlg::Rsa3072.attributes(KeyCrt::Sign).unwrap(),
            vec![0x01, 0x0C, 0x00, 0x00, 0x20, 0x00]
        );
        assert_eq!(
            KeyAlg::Rsa4096.attributes(KeyCrt::Decrypt).unwrap(),
            vec![0x01, 0x10, 0x00, 0x00, 0x20, 0x00]
        );
    }

    #[test]
    fn key_alg_slot_mismatch_is_an_error_not_a_guess() {
        // Ed25519 only signs; X25519 only agrees keys. Silently swapping one
        // for the other would generate a different key than asked for.
        let e = KeyAlg::Ed25519.attributes(KeyCrt::Decrypt).unwrap_err();
        assert_eq!(
            e,
            SlotMismatch {
                alg: KeyAlg::Ed25519,
                crt: KeyCrt::Decrypt
            }
        );
        assert!(e.to_string().contains("X25519"));
        assert!(KeyAlg::X25519.attributes(KeyCrt::Sign).is_err());
        assert!(KeyAlg::X25519.attributes(KeyCrt::Auth).is_err());
        // Every other algorithm fits every slot.
        for alg in KeyAlg::ALL {
            if matches!(alg, KeyAlg::Ed25519 | KeyAlg::X25519) {
                continue;
            }
            for crt in [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth] {
                assert!(alg.attributes(crt).is_ok(), "{} in {:?}", alg.label(), crt);
            }
        }
    }

    #[test]
    fn put_algorithm_attributes_bytes() {
        // 00 DA 00 C2 <Lc> <attr>
        let attr = KeyAlg::X25519.attributes(KeyCrt::Decrypt).unwrap();
        let apdu = put_algorithm_attributes(KeyCrt::Decrypt, &attr);
        assert_eq!(&apdu[..5], &[0x00, 0xDA, 0x00, 0xC2, 0x0B]);
        assert_eq!(&apdu[5..], &attr[..]);
        assert_eq!(KeyCrt::Sign.algo_attr_tag(), TAG_ALGO_ATTR_SIG);
        assert_eq!(KeyCrt::Auth.algo_attr_tag(), TAG_ALGO_ATTR_AUT);
    }

    #[test]
    fn algorithm_information_parses_per_slot_lists() {
        // FA { C1 rsa2048, C1 ed25519, C2 rsa2048, C2 x25519, C2 p256-ecdh, C3 ed25519, C3 rsa1024 }
        let mut v = Vec::new();
        let mut add = |tag: u8, val: &[u8]| {
            v.push(tag);
            v.push(val.len() as u8);
            v.extend_from_slice(val);
        };
        add(0xC1, &[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
        add(
            0xC1,
            &[0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01],
        );
        add(0xC2, &[0x01, 0x08, 0x00, 0x00, 0x20, 0x00]);
        add(
            0xC2,
            &[
                0x12, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x97, 0x55, 0x01, 0x05, 0x01,
            ],
        );
        add(
            0xC2,
            &[0x12, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
        );
        add(
            0xC3,
            &[0x16, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01],
        );
        add(0xC3, &[0x01, 0x04, 0x00, 0x00, 0x20, 0x00]); // RSA-1024: reported raw, not a KeyAlg
        let mut blob = vec![0xFA, v.len() as u8];
        blob.extend_from_slice(&v);

        let info = parse_algorithm_information(&blob).unwrap();
        assert_eq!(info.sig.len(), 2);
        assert_eq!(info.dec.len(), 3);
        assert_eq!(info.aut.len(), 2);
        assert_eq!(
            info.key_algs(KeyCrt::Sign),
            vec![KeyAlg::Rsa2048, KeyAlg::Ed25519]
        );
        assert_eq!(
            info.key_algs(KeyCrt::Decrypt),
            vec![KeyAlg::Rsa2048, KeyAlg::X25519, KeyAlg::NistP256]
        );
        assert_eq!(info.key_algs(KeyCrt::Auth), vec![KeyAlg::Ed25519]);
        assert_eq!(
            info.raw(KeyCrt::Auth)[1],
            vec![0x01, 0x04, 0x00, 0x00, 0x20, 0x00]
        );
        // Bare value (no FA envelope) parses the same.
        assert_eq!(parse_algorithm_information(&v).unwrap(), info);
        // Nothing usable: error.
        assert_eq!(
            parse_algorithm_information(&[0x99, 0x01, 0x00]),
            Err(ParseError::MissingTag(TAG_ALGORITHM_INFORMATION))
        );
        assert_eq!(
            get_algorithm_information(),
            vec![0x00, 0xCA, 0x00, 0xFA, 0x00]
        );
    }
}
