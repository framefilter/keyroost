//! Tests for the KDF switch, with the model card and journal they run on.

use super::*;
use std::collections::HashMap;

// --- helpers ----------------------------------------------------------

fn hexbytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

/// One BER-TLV with a one-byte tag, in the short or long length form.
fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match value.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(value);
    v
}

/// A command APDU: header, `Lc`, body.
fn apdu(header: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut v = header.to_vec();
    v.push(body.len() as u8);
    v.extend_from_slice(body);
    v
}

/// The spec's example KDF setting (§4.3.2: SHA-256, count 100000, salts
/// "01234567", 10..17, "ABCDEFGH") in the 110-byte form keyroost writes.
/// The low count keeps debug test runs fast.
fn spec_do() -> Vec<u8> {
    pgp::kdf_on_value(
        0x0001_86A0,
        b"01234567",
        &[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17],
        b"ABCDEFGH",
    )
    .unwrap()
}

/// Another "on" value: the spec's count, other salts.
fn other_on_value() -> Vec<u8> {
    pgp::kdf_on_value(0x0001_86A0, b"salt-usr", b"salt-rst", b"salt-adm").unwrap()
}

/// `spec_do`'s derived defaults: "123456" under the user salt,
/// "12345678" under the admin salt.
const SPEC_87: &str = "773784A602B6C81E3F092F4D7D00E17CC822D88F7360FCF2D2EF2D9D901F44B6";
const SPEC_88: &str = "2675D6164A0D4827D1D00C7EEA620D015C00030A1CAB38B4D0DD600B27DC9630";

const OK: u16 = pgp::SW_OK;
const DEFAULT_USER: &[u8] = b"123456";
const DEFAULT_ADMIN: &[u8] = b"12345678";
/// The PINs the switch tests type.
const USER: &[u8] = b"654321";
const ADMIN: &[u8] = b"87654321";
/// Every model card's PIN counters start, and refill, at this.
const MODEL_MAX_TRIES: u8 = 3;

// --- the model card -----------------------------------------------------

/// What a model card does to its PINs when the KDF setting is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// Sets both PINs to the defaults in the new form, and drops the
    /// reset code (YubiKey, Token2).
    ResetsPins,
    /// Keeps both PINs as stored (Nitrokey 3).
    KeepsPins,
    /// Sets only the user PIN to its default in the new form and keeps
    /// the admin PIN: a card fitting neither kind.
    ResetsUserOnly,
    /// Keeps both PINs, but answers the first user-PIN VERIFY after the
    /// write with this status word: a card with a strange probe answer.
    ProbeAnswers(u16),
}

/// A stateful OpenPGP card. It answers from its state the commands the
/// KDF check and switch send, records every APDU in `sent`, and panics
/// on any other command, so a test fails on a command it didn't expect.
///
/// PINs are stored as the bytes the card compares (with KDF on, the
/// derived value). VERIFY with a body checks a PIN; without one it
/// reports the state (`9000`, or `63Cx`). CHANGE REFERENCE DATA splits
/// its body by the stored PIN's length. RESET RETRY COUNTER, PUT F9 and
/// PUT D3 need the admin PIN verified (`6982`).
struct ModelCard {
    manufacturer: u16,
    /// OpenPGP card spec version, AID bytes 6..8.
    version: [u8; 2],
    /// The Extended Capabilities (`C0`) KDF bit.
    kdf_bit: bool,
    /// The stored KDF setting, bare. Empty: never written, GET F9
    /// answers `6A88`.
    f9: Vec<u8>,
    /// Answer GET F9 inside an `F9` envelope.
    f9_enveloped: bool,
    pw1: Vec<u8>,
    pw3: Vec<u8>,
    /// The reset code; `None` when unset.
    rc: Option<Vec<u8>>,
    tries_pw1: u8,
    tries_rc: u8,
    tries_pw3: u8,
    /// `C4` bytes 1 and 3.
    max_pw1: u8,
    max_pw3: u8,
    pw1_verified: bool,
    pw3_verified: bool,
    /// Keys in the signature, decryption and authentication slots. A
    /// Yubico model refuses a KDF write (`6985`) with any present.
    keys: [bool; 3],
    /// The Key Information (`DE`) reply; `None` answers `6A88`.
    de: Option<Vec<u8>>,
    /// The Yubico version (`F1`) reply; `None` answers `6D00`.
    fw: Option<[u8; 3]>,
    behavior: Behavior,
    /// The write drops the admin PIN's verified state (Gnuk, from its
    /// source).
    drops_admin_on_write: bool,
    /// Answer PUT F9 with this. It changes nothing, unless
    /// `f9_write_sw_still_writes`.
    f9_write_sw: Option<u16>,
    /// With `f9_write_sw`: the card takes the write as a normal one would
    /// (stores the value, applies `behavior`) and still answers the
    /// override: a card that reports a refusal but changed its setting.
    f9_write_sw_still_writes: bool,
    /// After a write was taken, GET F9 answers this instead.
    f9_read_back: Option<Vec<u8>>,
    /// A PUT F9 was taken.
    f9_written: bool,
    /// The answer the next user-PIN VERIFY gets ([`Behavior::ProbeAnswers`]).
    probe_answer: Option<u16>,
    sent: Vec<Vec<u8>>,
    /// Wrong admin / user PINs presented.
    admin_failures: u32,
    user_failures: u32,
}

/// The model's Key Information for `keys`, with the attestation key
/// (`81`) a YubiKey also lists.
fn key_info(keys: [bool; 3]) -> Vec<u8> {
    let mut v = Vec::new();
    for (i, present) in keys.iter().enumerate() {
        v.extend([i as u8 + 1, u8::from(*present)]);
    }
    v.extend([0x81, 0x02]);
    v
}

impl ModelCard {
    /// KDF supported and off (`81 01 00`), PINs [`USER`] and [`ADMIN`]
    /// as typed, no reset code, no keys, spec 3.4.
    fn new(manufacturer: u16, behavior: Behavior) -> Self {
        ModelCard {
            manufacturer,
            version: [3, 4],
            kdf_bit: true,
            f9: pgp::KDF_OFF_VALUE.to_vec(),
            f9_enveloped: false,
            pw1: USER.to_vec(),
            pw3: ADMIN.to_vec(),
            rc: None,
            tries_pw1: MODEL_MAX_TRIES,
            tries_rc: 0,
            tries_pw3: MODEL_MAX_TRIES,
            max_pw1: 0x7F,
            max_pw3: 0x7F,
            pw1_verified: false,
            pw3_verified: false,
            keys: [false; 3],
            de: Some(key_info([false; 3])),
            fw: None,
            behavior,
            drops_admin_on_write: false,
            f9_write_sw: None,
            f9_write_sw_still_writes: false,
            f9_read_back: None,
            f9_written: false,
            probe_answer: None,
            sent: Vec::new(),
            admin_failures: 0,
            user_failures: 0,
        }
    }

    /// A Nitrokey 3: keeps its PINs.
    fn nitrokey() -> Self {
        Self::new(pgp::MANUFACTURER_ID_NITROKEY, Behavior::KeepsPins)
    }

    /// A Token2 PIN+: resets its PINs.
    fn token2() -> Self {
        Self::new(pgp::MANUFACTURER_ID_TOKEN2, Behavior::ResetsPins)
    }

    /// A YubiKey 5.7.4: resets its PINs, answers `F1`, and lists its
    /// keys in `DE` (`0100020003008102` with none).
    fn yubikey() -> Self {
        ModelCard {
            fw: Some([0x05, 0x07, 0x04]),
            ..Self::new(pgp::MANUFACTURER_ID_YUBICO, Behavior::ResetsPins)
        }
    }

    /// KDF on as `value` says, with `user` and `admin` stored in that
    /// form.
    fn with_kdf(mut self, value: &[u8], user: &[u8], admin: &[u8]) -> Self {
        let kdf = pgp::parse_kdf(value).unwrap();
        self.f9 = value.to_vec();
        self.pw1 = kdf.derive(pgp::PinRole::User, user).to_vec();
        self.pw3 = kdf.derive(pgp::PinRole::Admin, admin).to_vec();
        self
    }

    /// Keys in these slots, listed in `DE` too.
    fn with_keys(mut self, keys: [bool; 3]) -> Self {
        self.keys = keys;
        self.de = Some(key_info(keys));
        self
    }

    fn tx(&mut self) -> impl FnMut(&[u8]) -> Result<(Vec<u8>, u16), TransportError> + '_ {
        move |apdu| Ok(self.answer(apdu))
    }

    fn aid(&self) -> Vec<u8> {
        let mut aid = vec![0xD2, 0x76, 0x00, 0x01, 0x24, 0x01];
        aid.extend(self.version);
        aid.extend(self.manufacturer.to_be_bytes());
        aid.extend([0x12, 0x34, 0x56, 0x78, 0x00, 0x00]);
        aid
    }

    fn pw_status(&self) -> Vec<u8> {
        vec![
            0x01,
            self.max_pw1,
            0x7F,
            self.max_pw3,
            self.tries_pw1,
            self.tries_rc,
            self.tries_pw3,
        ]
    }

    /// The `6E` reply, in its envelope.
    fn ard(&self) -> Vec<u8> {
        let c0 = [
            if self.kdf_bit { 0x7D } else { 0x7C },
            0,
            0x0B,
            0xFE,
            8,
            0,
            0,
            0xFF,
            0,
            0,
        ];
        let attrs = [0x01, 0x08, 0x00, 0x00, 0x11, 0x00];
        let disc = [
            tlv(0xC0, &c0),
            tlv(0xC1, &attrs),
            tlv(0xC2, &attrs),
            tlv(0xC3, &attrs),
            tlv(0xC4, &self.pw_status()),
            tlv(0xC5, &[0u8; 60]),
        ]
        .concat();
        tlv(0x6E, &[tlv(0x4F, &self.aid()), tlv(0x73, &disc)].concat())
    }

    fn answer(&mut self, apdu: &[u8]) -> (Vec<u8>, u16) {
        self.sent.push(apdu.to_vec());
        let data = apdu.get(5..).unwrap_or_default().to_vec();
        match (apdu[1], u16::from_be_bytes([apdu[2], apdu[3]])) {
            (0xCA, 0x006E) => (self.ard(), OK),
            (0xCA, 0x00F9) => self.get_f9(),
            (0xCA, 0x00DE) => self.de.clone().map_or((vec![], 0x6A88), |d| (d, OK)),
            (0xCA, 0x00C4) => (self.pw_status(), OK),
            (0xF1, 0x0000) => self.fw.map_or((vec![], 0x6D00), |f| (f.to_vec(), OK)),
            (0x20, 0x0081..=0x0083) => (vec![], self.verify(apdu[3], &data)),
            (0x24, 0x0081 | 0x0083) => (vec![], self.change(apdu[3], &data)),
            (0x2C, 0x0281) => (vec![], self.reset_retry_counter(&data)),
            (0xDA, 0x00F9) => (vec![], self.put_f9(&data)),
            (0xDA, 0x00D3) => (vec![], self.put_reset_code(&data)),
            _ => panic!("the model card doesn't know {apdu:02X?}"),
        }
    }

    fn get_f9(&self) -> (Vec<u8>, u16) {
        let value = match &self.f9_read_back {
            Some(v) if self.f9_written => v.clone(),
            _ => self.f9.clone(),
        };
        if value.is_empty() {
            (vec![], 0x6A88)
        } else if self.f9_enveloped {
            (tlv(0xF9, &value), OK)
        } else {
            (value, OK)
        }
    }

    /// Compare a presented PIN, counting a wrong one.
    fn check_pin(stored: &[u8], given: &[u8], tries: &mut u8, failures: &mut u32) -> u16 {
        if *tries == 0 {
            return 0x6983;
        }
        if given == stored {
            *tries = MODEL_MAX_TRIES;
            OK
        } else {
            *tries -= 1;
            *failures += 1;
            0x63C0 | u16::from(*tries)
        }
    }

    fn verify(&mut self, pw_ref: u8, data: &[u8]) -> u16 {
        let admin = pw_ref == pgp::PW3_ADMIN;
        if data.is_empty() {
            let (verified, tries) = if admin {
                (self.pw3_verified, self.tries_pw3)
            } else {
                (self.pw1_verified, self.tries_pw1)
            };
            return if verified {
                OK
            } else {
                0x63C0 | u16::from(tries)
            };
        }
        if !admin {
            if let Some(sw) = self.probe_answer.take() {
                return sw;
            }
        }
        let sw = if admin {
            Self::check_pin(
                &self.pw3,
                data,
                &mut self.tries_pw3,
                &mut self.admin_failures,
            )
        } else {
            Self::check_pin(
                &self.pw1,
                data,
                &mut self.tries_pw1,
                &mut self.user_failures,
            )
        };
        if admin {
            self.pw3_verified = sw == OK;
        } else {
            self.pw1_verified = sw == OK;
        }
        sw
    }

    fn change(&mut self, pw_ref: u8, data: &[u8]) -> u16 {
        let admin = pw_ref == pgp::PW3_ADMIN;
        let stored = if admin { &self.pw3 } else { &self.pw1 }.clone();
        if data.len() <= stored.len() {
            return 0x6700;
        }
        let (old, new) = data.split_at(stored.len());
        let sw = if admin {
            Self::check_pin(&stored, old, &mut self.tries_pw3, &mut self.admin_failures)
        } else {
            Self::check_pin(&stored, old, &mut self.tries_pw1, &mut self.user_failures)
        };
        if sw == OK {
            if admin {
                self.pw3 = new.to_vec();
            } else {
                self.pw1 = new.to_vec();
            }
        }
        sw
    }

    fn reset_retry_counter(&mut self, data: &[u8]) -> u16 {
        if !self.pw3_verified {
            return 0x6982;
        }
        self.pw1 = data.to_vec();
        self.tries_pw1 = MODEL_MAX_TRIES;
        OK
    }

    /// PUT F9: `f9_write_sw` first (see `f9_write_sw_still_writes`), then
    /// `6982` without the admin PIN, `6985` on a Yubico model with a key,
    /// else [`Self::take_f9`].
    fn put_f9(&mut self, data: &[u8]) -> u16 {
        if let Some(sw) = self.f9_write_sw {
            if self.f9_write_sw_still_writes {
                self.take_f9(data);
            }
            return sw;
        }
        if !self.pw3_verified {
            return 0x6982;
        }
        if self.manufacturer == pgp::MANUFACTURER_ID_YUBICO && self.keys.contains(&true) {
            return 0x6985;
        }
        self.take_f9(data)
    }

    /// Store a written setting and apply `behavior`; `6A80` (nothing
    /// stored) for a value that doesn't parse.
    fn take_f9(&mut self, data: &[u8]) -> u16 {
        let Ok(kdf) = pgp::parse_kdf(data) else {
            return 0x6A80;
        };
        self.f9 = data.to_vec();
        self.f9_written = true;
        let default_user = kdf.derive(pgp::PinRole::User, DEFAULT_USER).to_vec();
        match self.behavior {
            Behavior::ResetsPins => {
                self.pw1 = default_user;
                self.pw3 = kdf.derive(pgp::PinRole::Admin, DEFAULT_ADMIN).to_vec();
                self.tries_pw1 = MODEL_MAX_TRIES;
                self.tries_pw3 = MODEL_MAX_TRIES;
                self.rc = None;
                self.tries_rc = 0;
            }
            Behavior::ResetsUserOnly => {
                self.pw1 = default_user;
                self.tries_pw1 = MODEL_MAX_TRIES;
            }
            Behavior::KeepsPins => {}
            Behavior::ProbeAnswers(sw) => self.probe_answer = Some(sw),
        }
        if self.drops_admin_on_write {
            self.pw3_verified = false;
        }
        OK
    }

    fn put_reset_code(&mut self, data: &[u8]) -> u16 {
        if !self.pw3_verified {
            return 0x6982;
        }
        if data.is_empty() {
            self.rc = None;
            self.tries_rc = 0;
        } else {
            self.rc = Some(data.to_vec());
            self.tries_rc = MODEL_MAX_TRIES;
        }
        OK
    }
}

// --- the in-memory journal ----------------------------------------------

/// A [`KdfJournal`] in memory: one record per AID, every saved record
/// in `history`, `cleared` counting clears, `ops` naming every save and
/// clear in order, and `fail_save` making every save fail.
#[derive(Default)]
struct MemJournal {
    records: HashMap<Vec<u8>, KdfJournalRecord>,
    history: Vec<KdfJournalRecord>,
    cleared: usize,
    ops: Vec<&'static str>,
    fail_save: bool,
}

impl MemJournal {
    /// A journal already holding `record` (not in `history`).
    fn holding(record: KdfJournalRecord) -> Self {
        let mut j = MemJournal::default();
        j.records.insert(record.aid.clone(), record);
        j
    }
}

impl KdfJournal for MemJournal {
    fn load(&mut self, aid: &[u8]) -> Option<KdfJournalRecord> {
        self.records.get(aid).cloned()
    }

    fn save(&mut self, record: &KdfJournalRecord) -> std::io::Result<()> {
        self.ops.push("save");
        if self.fail_save {
            return Err(std::io::Error::other("the model journal refuses saves"));
        }
        self.history.push(record.clone());
        self.records.insert(record.aid.clone(), record.clone());
        Ok(())
    }

    fn clear(&mut self, aid: &[u8]) -> std::io::Result<()> {
        self.cleared += 1;
        self.ops.push("clear");
        self.records.remove(aid);
        Ok(())
    }
}

/// The check against `card`, as the session runs it.
fn check_on(card: &mut ModelCard, journal: &mut MemJournal) -> KdfSwitchCheck {
    let mut tx = card.tx();
    read_check(&mut tx, journal).unwrap()
}

/// The record an interrupted "on" leaves on `card`.
fn on_record(card: &ModelCard) -> KdfJournalRecord {
    KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::On,
        old: hexbytes("810100"),
        new: spec_do(),
        pins: None,
        user_pin_set: false,
        admin_pin_set: false,
    }
}

fn is_pin_command(apdu: &[u8]) -> bool {
    matches!(apdu[1], 0x20 | 0x24 | 0x2C)
}

// --- the model itself -----------------------------------------------------

#[test]
fn the_model_card_checks_pins_and_admin_rights() {
    let mut card = ModelCard::nitrokey();
    let mut tx = card.tx();
    // Writes need the admin PIN verified.
    assert_eq!(tx(&pgp::put_kdf(&spec_do())).unwrap().1, 0x6982);
    assert_eq!(tx(&pgp::reset_retry_counter(USER)).unwrap().1, 0x6982);
    assert_eq!(tx(&pgp::clear_resetting_code()).unwrap().1, 0x6982);
    // A wrong PIN counts; a right one refills the counter.
    assert_eq!(tx(&pgp::verify(0x83, b"00000000")).unwrap().1, 0x63C2);
    assert_eq!(tx(&pgp::verify(0x83, &[])).unwrap().1, 0x63C2);
    assert_eq!(tx(&pgp::verify(0x81, b"000000")).unwrap().1, 0x63C2);
    assert_eq!(tx(&pgp::verify(0x83, ADMIN)).unwrap().1, OK);
    assert_eq!(tx(&pgp::verify(0x83, &[])).unwrap().1, OK);
    // CHANGE REFERENCE DATA splits by the stored length.
    assert_eq!(
        tx(&pgp::change_reference_data(0x83, ADMIN, b"abcdefgh"))
            .unwrap()
            .1,
        OK
    );
    assert_eq!(
        tx(&pgp::change_reference_data(0x83, b"abcdefg", b""))
            .unwrap()
            .1,
        0x6700
    );
    drop(tx);
    assert_eq!(card.pw3, b"abcdefgh");
    assert_eq!(card.tries_pw3, MODEL_MAX_TRIES);
    assert_eq!((card.admin_failures, card.user_failures), (1, 1));
    assert_eq!(card.tries_pw1, 2);
    // A blocked PIN answers 6983 whatever is sent.
    card.tries_pw1 = 0;
    let mut tx = card.tx();
    assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, 0x6983);
    assert_eq!(tx(&pgp::reset_retry_counter(USER)).unwrap().1, OK);
    assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, OK);
    drop(tx);
    assert_eq!(card.tries_pw1, MODEL_MAX_TRIES);
    assert_eq!(card.sent.len(), 13);
}

#[test]
fn the_model_card_writes_the_setting_as_its_kind_does() {
    let on = pgp::parse_kdf(&spec_do()).unwrap();
    let derived = |role, pin: &[u8]| on.derive(role, pin).to_vec();
    let write = |mut card: ModelCard| {
        let mut tx = card.tx();
        assert_eq!(tx(&pgp::verify(0x83, ADMIN)).unwrap().1, OK);
        let sw = tx(&pgp::put_kdf(&spec_do())).unwrap().1;
        drop(tx);
        (card, sw)
    };

    let mut reset = ModelCard::token2();
    reset.rc = Some(b"resetcode".to_vec());
    let (reset, sw) = write(reset);
    assert_eq!(sw, OK);
    assert_eq!(reset.pw1, hexbytes(SPEC_87));
    assert_eq!(reset.pw3, hexbytes(SPEC_88));
    assert_eq!(reset.rc, None);
    assert!(reset.pw3_verified);

    let (mut kept, _) = write(ModelCard::nitrokey());
    assert_eq!((kept.pw1.as_slice(), kept.pw3.as_slice()), (USER, ADMIN));
    let mut tx = kept.tx();
    assert_eq!(tx(&pgp::get_kdf()).unwrap(), (spec_do(), OK));
    assert_eq!(
        tx(&apdu([0x00, 0xDA, 0x00, 0xD3], b"resetcode")).unwrap().1,
        OK
    );
    drop(tx);
    assert_eq!(kept.rc.as_deref(), Some(&b"resetcode"[..]));
    assert_eq!(kept.tx()(&pgp::clear_resetting_code()).unwrap().1, OK);
    assert_eq!(kept.rc, None);

    let (user_only, _) = write(ModelCard {
        behavior: Behavior::ResetsUserOnly,
        ..ModelCard::nitrokey()
    });
    assert_eq!(user_only.pw1, derived(pgp::PinRole::User, DEFAULT_USER));
    assert_eq!(user_only.pw3, ADMIN);

    let (mut odd, _) = write(ModelCard {
        behavior: Behavior::ProbeAnswers(0x6A80),
        ..ModelCard::nitrokey()
    });
    let mut tx = odd.tx();
    assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, 0x6A80);
    assert_eq!(tx(&pgp::verify(0x81, USER)).unwrap().1, OK);
    drop(tx);

    let (mut gnuk, _) = write(ModelCard {
        drops_admin_on_write: true,
        ..ModelCard::token2()
    });
    assert_eq!(
        gnuk.tx()(&pgp::reset_retry_counter(USER)).unwrap().1,
        0x6982
    );

    // A YubiKey with a key refuses the write and changes nothing.
    let (with_keys, sw) = write(ModelCard::yubikey().with_keys([false, true, false]));
    assert_eq!(sw, 0x6985);
    assert_eq!(with_keys.f9, pgp::KDF_OFF_VALUE);
    assert_eq!(
        with_keys.de.as_deref(),
        Some(&hexbytes("0100020103008102")[..])
    );

    // The overrides: a write status, then a different read-back.
    let (refused, sw) = write(ModelCard {
        f9_write_sw: Some(0x6A80),
        ..ModelCard::nitrokey()
    });
    assert_eq!(
        (sw, refused.f9.as_slice()),
        (0x6A80, &pgp::KDF_OFF_VALUE[..])
    );
    assert!(!refused.f9_written);
    // A refusal that changed the setting anyway, PIN behavior included.
    let (mut changed, sw) = write(ModelCard {
        f9_write_sw: Some(0x6985),
        f9_write_sw_still_writes: true,
        ..ModelCard::yubikey()
    });
    assert_eq!(sw, 0x6985);
    assert!(changed.f9_written);
    assert_eq!(changed.tx()(&pgp::get_kdf()).unwrap(), (spec_do(), OK));
    assert_eq!(changed.pw3, hexbytes(SPEC_88));
    let mut differs = ModelCard {
        f9_read_back: Some(other_on_value()),
        ..ModelCard::nitrokey()
    };
    assert_eq!(differs.tx()(&pgp::get_kdf()).unwrap().0, pgp::KDF_OFF_VALUE);
    let (mut differs, _) = write(differs);
    assert_eq!(differs.tx()(&pgp::get_kdf()).unwrap().0, other_on_value());
    assert_eq!(differs.f9, spec_do());
}

#[test]
fn the_memory_journal_keeps_one_record_per_card() {
    let card = ModelCard::nitrokey();
    let rec = on_record(&card);
    let mut j = MemJournal::default();
    assert_eq!(j.load(&rec.aid), None);
    j.save(&rec).unwrap();
    let later = KdfJournalRecord {
        pins: Some(PinBehavior::Kept),
        ..rec.clone()
    };
    j.save(&later).unwrap();
    assert_eq!(j.load(&rec.aid), Some(later.clone()));
    assert_eq!(j.history, [rec.clone(), later]);
    j.clear(&rec.aid).unwrap();
    assert_eq!((j.load(&rec.aid), j.cleared), (None, 1));
    j.fail_save = true;
    assert!(j.save(&rec).is_err());
    assert_eq!(j.load(&rec.aid), None);
    assert_eq!(MemJournal::holding(rec.clone()).load(&rec.aid), Some(rec));
}

// --- the check ----------------------------------------------------------

#[test]
fn check_reads_only_public_data() {
    let mut card = ModelCard::nitrokey();
    let mut journal = MemJournal::default();
    let check = check_on(&mut card, &mut journal);
    assert_eq!(card.sent, [hexbytes("00CA006E00"), hexbytes("00CA00F900")]);
    assert!(!card.sent.iter().any(|a| is_pin_command(a)));
    assert_eq!(check.aid, card.aid());
    assert_eq!(check.kdf, OpenPgpKdf::Off);
    assert!(check.tested);
    assert_eq!(check.yubikey_keys_present, None);
    assert_eq!((check.tries_pw1, check.tries_pw3), (3, 3));
    assert_eq!(check.pending, KdfPending::None);
    assert_eq!(check.offered(), Some(KdfTarget::On));
    assert_eq!(check.refusal(KdfTarget::On), None);
    assert_eq!(
        check.refusal(KdfTarget::Off).unwrap().to_string(),
        "KDF is already off; nothing was changed."
    );
    assert_eq!(check.current, pgp::KDF_OFF_VALUE);
    assert_eq!((check.max_pw1, check.max_pw3), (0x7F, 0x7F));
    // Nothing written to the journal.
    assert!(journal.history.is_empty());
    assert_eq!(journal.cleared, 0);
}

#[test]
fn check_takes_the_setting_bare_enveloped_or_missing() {
    let mut card = ModelCard {
        f9_enveloped: true,
        ..ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN)
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.current, spec_do());
    assert_eq!(check.kdf, OpenPgpKdf::On(pgp::KdfHash::Sha256));
    assert_eq!(check.offered(), Some(KdfTarget::Off));

    // A card that never stored a setting answers 6A88: off.
    let mut card = ModelCard {
        f9: Vec::new(),
        ..ModelCard::nitrokey()
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.current, b"");
    assert_eq!(check.kdf, OpenPgpKdf::Off);

    // C4's top bit is a format flag, not part of the length.
    let mut card = ModelCard {
        max_pw1: 0xA0,
        max_pw3: 0x40,
        ..ModelCard::nitrokey()
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!((check.max_pw1, check.max_pw3), (0x20, 0x40));
}

#[test]
fn check_stops_on_a_failed_read() {
    let mut card = ModelCard::nitrokey();
    let mut tx = |apdu: &[u8]| {
        let reply = card.answer(apdu);
        Ok(if apdu == pgp::get_kdf() {
            (vec![], 0x6F00)
        } else {
            reply
        })
    };
    let err = read_check(&mut tx, &mut MemJournal::default()).unwrap_err();
    assert!(matches!(
        err,
        TransportError::Apdu {
            label: "openpgp get kdf setting",
            sw1: 0x6F,
            sw2: 0x00
        }
    ));

    let mut tx = |_: &[u8]| Ok((vec![], 0x6A82));
    let err = read_check(&mut tx, &mut MemJournal::default()).unwrap_err();
    assert!(matches!(err, TransportError::Apdu { sw1: 0x6A, .. }));
}

#[test]
fn check_reads_the_yubikey_firmware_and_key_information() {
    let mut card = ModelCard::yubikey();
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(
        card.sent,
        [
            hexbytes("00CA006E00"),
            hexbytes("00CA00F900"),
            hexbytes("00F1000000"),
            hexbytes("00CA00DE00"),
        ]
    );
    assert!(check.tested);
    assert_eq!(check.yubikey_keys_present, Some(false));
    assert_eq!(check.refusal(KdfTarget::On), None);

    let mut card = ModelCard {
        de: Some(hexbytes("0101020003008102")),
        ..ModelCard::yubikey()
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.yubikey_keys_present, Some(true));
    let refusal = check.refusal(KdfTarget::On);
    assert_eq!(refusal, Some(KdfRefusal::KeysOnYubiKey));
    assert_eq!(
        refusal.unwrap().to_string(),
        "this YubiKey only allows changing the KDF setting with no keys on it; \
         nothing was changed"
    );

    let mut card = ModelCard {
        fw: Some([0x05, 0x02, 0x02]),
        ..ModelCard::yubikey()
    };
    assert!(!check_on(&mut card, &mut MemJournal::default()).tested);

    let mut card = ModelCard {
        fw: None,
        ..ModelCard::yubikey()
    };
    assert!(!check_on(&mut card, &mut MemJournal::default()).tested);
    assert_eq!(card.sent.len(), 4);

    let mut card = ModelCard {
        de: None,
        ..ModelCard::yubikey()
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.yubikey_keys_present, None);
    assert_eq!(check.refusal(KdfTarget::On), None);
}

#[test]
fn check_refusals_in_order() {
    let check = |card: &mut ModelCard| check_on(card, &mut MemJournal::default());

    // No KDF bit: nothing read past 6E, nothing offered.
    let mut card = ModelCard {
        kdf_bit: false,
        tries_pw3: 0,
        ..ModelCard::yubikey()
    };
    let c = check(&mut card);
    assert_eq!(card.sent, [hexbytes("00CA006E00")]);
    assert_eq!(c.kdf, OpenPgpKdf::NotSupported);
    assert_eq!(c.refusal(KdfTarget::On), Some(KdfRefusal::NotSupported));
    assert_eq!(c.refusal(KdfTarget::Off), Some(KdfRefusal::NotSupported));
    assert_eq!(c.offered(), None);
    assert_eq!(
        KdfRefusal::NotSupported.to_string(),
        "this card doesn't support the KDF setting; nothing was changed"
    );

    // A setting keyroost doesn't recognize.
    let mut card = ModelCard {
        f9: hexbytes("810105"),
        tries_pw3: 0,
        ..ModelCard::nitrokey()
    };
    let c = check(&mut card);
    let unknown = KdfRefusal::Unrecognized(pgp::KdfError::UnknownAlgorithm(5));
    assert_eq!(c.refusal(KdfTarget::On), Some(unknown.clone()));
    assert_eq!(c.refusal(KdfTarget::Off), Some(unknown.clone()));
    assert_eq!(c.offered(), None);
    assert_eq!(
        unknown.to_string(),
        "this card's KDF setting is one keyroost doesn't recognize (algorithm 0x05); \
         nothing was changed"
    );

    // Already in the asked-for state comes before keys and tries.
    let mut card = ModelCard {
        tries_pw3: 0,
        tries_pw1: 0,
        ..ModelCard::yubikey().with_keys([true, false, false])
    };
    let c = check(&mut card);
    assert_eq!(
        c.refusal(KdfTarget::Off),
        Some(KdfRefusal::AlreadyInState(KdfTarget::Off))
    );
    // Keys on a YubiKey come before the tries.
    assert_eq!(c.refusal(KdfTarget::On), Some(KdfRefusal::KeysOnYubiKey));

    // Admin tries below 2, before a blocked user PIN.
    let mut card = ModelCard {
        tries_pw3: 1,
        tries_pw1: 0,
        ..ModelCard::nitrokey()
    };
    let c = check(&mut card);
    let low = c.refusal(KdfTarget::On);
    assert_eq!(low, Some(KdfRefusal::AdminTriesLow(1)));
    assert_eq!(
        low.unwrap().to_string(),
        "the admin PIN has 1 try left, and this change needs at least 2; \
         nothing was changed"
    );
    // No tries left: the PIN is blocked, said like a blocked user PIN.
    assert_eq!(
        KdfRefusal::AdminTriesLow(0).to_string(),
        "the admin PIN is blocked, and this change needs it; nothing was changed"
    );
    let mut card = ModelCard {
        tries_pw3: KDF_MIN_ADMIN_TRIES,
        ..ModelCard::nitrokey()
    };
    assert_eq!(check(&mut card).refusal(KdfTarget::On), None);

    // A blocked user PIN.
    let mut card = ModelCard {
        tries_pw1: 0,
        ..ModelCard::nitrokey()
    };
    let blocked = check(&mut card).refusal(KdfTarget::On);
    assert_eq!(blocked, Some(KdfRefusal::UserPinBlocked));
    assert_eq!(
        blocked.unwrap().to_string(),
        "the user PIN is blocked, and this change needs it; nothing was changed"
    );

    // Already on.
    let mut card = ModelCard::token2().with_kdf(&spec_do(), USER, ADMIN);
    let c = check(&mut card);
    assert_eq!(c.offered(), Some(KdfTarget::Off));
    assert_eq!(
        c.refusal(KdfTarget::On).unwrap().to_string(),
        "KDF is already on; nothing was changed."
    );
    assert_eq!(c.refusal(KdfTarget::Off), None);
    assert!(card.sent.iter().all(|a| !is_pin_command(a)));
}

#[test]
fn check_sorts_out_an_earlier_unfinished_change() {
    // The write went through: the card holds the record's new value.
    let mut card = ModelCard::token2().with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN);
    let record = on_record(&card);
    let mut journal = MemJournal::holding(record.clone());
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.pending, KdfPending::Finish(record.clone()));
    assert_eq!(check.offered(), Some(KdfTarget::On));
    assert_eq!(check.refusal(KdfTarget::On), None);
    let unfinished = check.refusal(KdfTarget::Off);
    assert_eq!(
        unfinished,
        Some(KdfRefusal::OtherChangeUnfinished(KdfTarget::On))
    );
    assert_eq!(
        unfinished.unwrap().to_string(),
        "an earlier change turning KDF on didn't finish; turn KDF on again to \
         finish it; nothing was changed"
    );
    // The check only reads the journal.
    assert_eq!(journal.load(&record.aid), Some(record.clone()));
    assert!(journal.history.is_empty());
    assert_eq!(journal.cleared, 0);

    // The finish still probes (no PIN kind recorded), so a blocked user
    // PIN is refused, saying the change is unfinished and where the card
    // is; once the kind is recorded, no probe is needed.
    card.tries_pw1 = 0;
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.finish_state(), Some(KdfCardState::NotSetBack));
    assert_eq!(
        check.refusal(KdfTarget::On),
        Some(KdfRefusal::FinishUserPinBlocked {
            target: KdfTarget::On,
            state: KdfCardState::NotSetBack,
        })
    );
    let kept = KdfJournalRecord {
        pins: Some(PinBehavior::Kept),
        user_pin_set: true,
        ..record.clone()
    };
    let check = check_on(&mut card, &mut MemJournal::holding(kept));
    assert_eq!(check.refusal(KdfTarget::On), None);
    // Admin tries still count on a finish.
    card.tries_pw3 = 1;
    let check = check_on(&mut card, &mut journal);
    assert_eq!(
        check.refusal(KdfTarget::On),
        Some(KdfRefusal::FinishAdminTriesLow {
            target: KdfTarget::On,
            state: KdfCardState::NotSetBack,
            tries: 1,
        })
    );

    // A YubiKey that got keys after the write can still be finished:
    // the finish writes no setting.
    let mut yk = ModelCard::yubikey()
        .with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN)
        .with_keys([true, true, true]);
    let mut journal = MemJournal::holding(on_record(&yk));
    let check = check_on(&mut yk, &mut journal);
    assert_eq!(check.refusal(KdfTarget::On), None);

    // The card still holds the old value: the write never happened.
    let mut card = ModelCard::token2();
    let mut journal = MemJournal::holding(on_record(&card));
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.pending, KdfPending::Stale);
    assert_eq!(check.offered(), Some(KdfTarget::On));
    assert_eq!(check.refusal(KdfTarget::On), None);
    assert_eq!(journal.cleared, 0);

    // The card holds some other "on" value: stale too.
    let mut card = ModelCard::token2().with_kdf(&other_on_value(), USER, ADMIN);
    let mut journal = MemJournal::holding(on_record(&card));
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.pending, KdfPending::Stale);
    assert_eq!(check.offered(), Some(KdfTarget::Off));
    assert_eq!(
        check.refusal(KdfTarget::On),
        Some(KdfRefusal::AlreadyInState(KdfTarget::On))
    );

    // Another card's record doesn't count.
    let mut card = ModelCard::token2().with_kdf(&spec_do(), USER, ADMIN);
    let other = KdfJournalRecord {
        aid: ModelCard::nitrokey().aid(),
        ..on_record(&card)
    };
    let check = check_on(&mut card, &mut MemJournal::holding(other));
    assert_eq!(check.pending, KdfPending::None);
}

#[test]
fn finish_refusals_say_the_change_is_unfinished_and_where_the_card_is() {
    use KdfCardState as S;
    // On a card an earlier change left unfinished, a refusal for the
    // tries never says "nothing was changed": it says the change is
    // unfinished and where the record left the card. Mid-change the card
    // holds the admin PIN in the old form or as the default, so a PIN
    // command hashing it per the new setting could spend the last tries.
    // A record with the user PIN set and the admin PIN not may hide a
    // CHANGE REFERENCE DATA that ran, so it never claims the admin PIN's
    // form: on the reset kind "still the default" could lead the user to
    // spend the last try on 12345678.
    let (mut card, rec) = interrupted(true, (Some(PinBehavior::Reset), true, false));
    let mut journal = MemJournal::holding(rec.clone());
    card.tries_pw3 = 1;
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.finish_state(), Some(S::AdminFormUnknown));
    let low = check.refusal(KdfTarget::On).unwrap();
    assert_eq!(
        low,
        KdfRefusal::FinishAdminTriesLow {
            target: KdfTarget::On,
            state: S::AdminFormUnknown,
            tries: 1,
        }
    );
    assert_eq!(
        low.to_string(),
        "an earlier change turning KDF on didn't finish, and the admin PIN has 1 try left; \
         finishing it needs at least 2. KDF is now on and your user PIN is set; keyroost \
         couldn't tell which form the admin PIN is in."
    );
    card.tries_pw3 = 0;
    let blocked = check_on(&mut card, &mut journal)
        .refusal(KdfTarget::On)
        .unwrap();
    assert_eq!(
        blocked.to_string(),
        "an earlier change turning KDF on didn't finish, and the admin PIN is blocked, so \
         keyroost can't finish it. KDF is now on and your user PIN is set; keyroost couldn't \
         tell which form the admin PIN is in."
    );
    // The kept kind's record doesn't claim "the old form" either.
    let (mut card, rec) = interrupted(false, (Some(PinBehavior::Kept), true, false));
    card.tries_pw3 = 1;
    let check = check_on(&mut card, &mut MemJournal::holding(rec));
    assert_eq!(check.finish_state(), Some(S::AdminFormUnknown));
    // A blocked user PIN, while the probe is still needed; turning off.
    let mut card = ModelCard {
        tries_pw1: 0,
        ..ModelCard::nitrokey()
    };
    let rec = KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::Off,
        old: spec_do(),
        new: pgp::KDF_OFF_VALUE.to_vec(),
        pins: None,
        user_pin_set: false,
        admin_pin_set: false,
    };
    let check = check_on(&mut card, &mut MemJournal::holding(rec));
    assert_eq!(check.finish_state(), Some(S::NotSetBack));
    let user = check.refusal(KdfTarget::Off).unwrap();
    assert_eq!(
        user,
        KdfRefusal::FinishUserPinBlocked {
            target: KdfTarget::Off,
            state: S::NotSetBack,
        }
    );
    assert_eq!(
        user.to_string(),
        "an earlier change turning KDF off didn't finish, and the user PIN is blocked, so \
         keyroost can't finish it. KDF is now off, but keyroost hasn't set your PINs back yet."
    );
    for r in [low, blocked, user] {
        let text = r.to_string();
        assert!(!text.contains("nothing was changed"), "{text}");
        assert!(!text.contains("still the default"), "{text}");
        assert!(!text.contains("still in the old form"), "{text}");
    }
    // No record: no finish state, and the plain refusals.
    let mut card = ModelCard {
        tries_pw3: 1,
        ..ModelCard::nitrokey()
    };
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.finish_state(), None);
    assert_eq!(
        check.refusal(KdfTarget::On),
        Some(KdfRefusal::AdminTriesLow(1))
    );
}

#[test]
fn finish_run_confirmation() {
    let mut card = ModelCard::token2().with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN);
    let record = on_record(&card);
    let check = check_on(&mut card, &mut MemJournal::holding(record.clone()));
    assert_eq!(check.pending, KdfPending::Finish(record.clone()));
    assert!(!check.has_reset_code);
    assert_eq!(
        check.confirmation(KdfTarget::On),
        "keyroost will finish the earlier change and set your PINs to the ones you \
         type now."
    );
    // The opposite change isn't the one being finished.
    assert_eq!(
        check.confirmation(KdfTarget::Off),
        KdfTarget::Off.confirmation(false)
    );
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(check.pending, KdfPending::None);
    assert_eq!(
        check.confirmation(KdfTarget::On),
        KdfTarget::On.confirmation(false)
    );
    assert_eq!(
        check.confirmation(KdfTarget::Off),
        KdfTarget::Off.confirmation(false)
    );

    // A card with a reset code (its tries above 0): the finish text and
    // the fresh one both say it stops working.
    card.tries_rc = MODEL_MAX_TRIES;
    let check = check_on(&mut card, &mut MemJournal::holding(record));
    assert!(check.has_reset_code);
    assert_eq!(
        check.confirmation(KdfTarget::On),
        "keyroost will finish the earlier change and set your PINs to the ones you \
         type now. Your reset code will stop working."
    );
    let check = check_on(&mut card, &mut MemJournal::default());
    assert_eq!(
        check.confirmation(KdfTarget::Off),
        KdfTarget::Off.confirmation(true)
    );
}

#[test]
fn confirmation_words() {
    assert_eq!(KdfTarget::On.word(), "on");
    assert_eq!(KdfTarget::Off.word(), "off");
    assert_eq!(
        KdfTarget::On.confirmation(false),
        "Turning KDF on changes how your PINs are sent to this card. Your PINs stay the \
         same, and the keys on the card stay."
    );
    assert_eq!(
        KdfTarget::Off.confirmation(false),
        "Turning KDF off changes how your PINs are sent to this card. Your PINs stay the \
         same, and the keys on the card stay."
    );
    // The reset code only on a card that has one.
    assert_eq!(
        KdfTarget::On.confirmation(true),
        "Turning KDF on changes how your PINs are sent to this card. Your PINs stay the \
         same, and the keys on the card stay. Your reset code will stop working."
    );
    assert_eq!(KDF_RESET_CODE_NOTE, "Your reset code will stop working.");
    assert_eq!(KDF_RESET_CODE_GONE, "Your reset code no longer works.");
    // The step's words, in an error text: the step keyroost takes.
    assert_eq!(
        KdfStep::ClearResetCode.to_string(),
        "removing the reset code"
    );
}

#[test]
fn check_passes_on_a_host_error_reading_the_yubikey_extras() {
    // The card can't answer F1 or DE: the run goes on. The host can't
    // reach the card: that is an error, not "untested" or "no keys".
    for failing in [pgp::get_yubico_version(), pgp::get_key_information()] {
        let mut card = ModelCard::yubikey();
        let mut tx = |apdu: &[u8]| {
            if apdu == failing {
                return Err(TransportError::Pcsc(pcsc::Error::RemovedCard));
            }
            Ok(card.answer(apdu))
        };
        let err = read_check(&mut tx, &mut MemJournal::default()).unwrap_err();
        assert!(
            matches!(err, TransportError::Pcsc(pcsc::Error::RemovedCard)),
            "{failing:02X?}: {err:?}"
        );
    }
}

#[test]
fn check_does_not_trust_a_record_that_disagrees_with_itself() {
    // A record for another card, filed under this card's AID: no record.
    let mut card = ModelCard::token2().with_kdf(&spec_do(), DEFAULT_USER, DEFAULT_ADMIN);
    let mut journal = MemJournal::default();
    journal.records.insert(
        card.aid(),
        KdfJournalRecord {
            aid: ModelCard::nitrokey().aid(),
            ..on_record(&card)
        },
    );
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.pending, KdfPending::None);
    assert_eq!(
        check.refusal(KdfTarget::On),
        Some(KdfRefusal::AlreadyInState(KdfTarget::On))
    );

    // "Off" whose new value is an "on" setting, the card holding it: stale.
    let off_to_on = KdfJournalRecord {
        target: KdfTarget::Off,
        old: spec_do(),
        new: spec_do(),
        ..on_record(&card)
    };
    let check = check_on(&mut card, &mut MemJournal::holding(off_to_on));
    assert_eq!(check.pending, KdfPending::Stale);

    // "On" whose new value is off, on a card that is off: stale.
    let mut off_card = ModelCard::token2();
    let on_to_off = KdfJournalRecord {
        new: pgp::KDF_OFF_VALUE.to_vec(),
        ..on_record(&off_card)
    };
    let check = check_on(&mut off_card, &mut MemJournal::holding(on_to_off));
    assert_eq!(check.pending, KdfPending::Stale);

    // A consistent "off" record on a card that took it: finish.
    let mut card = ModelCard::nitrokey();
    let off = KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::Off,
        old: spec_do(),
        new: pgp::KDF_OFF_VALUE.to_vec(),
        pins: None,
        user_pin_set: false,
        admin_pin_set: false,
    };
    let check = check_on(&mut card, &mut MemJournal::holding(off.clone()));
    assert_eq!(check.pending, KdfPending::Finish(off));
    assert_eq!(check.offered(), Some(KdfTarget::Off));
}

// --- the switch ---------------------------------------------------------

/// [`USER`] and [`ADMIN`] under `spec_do`'s user and admin salts,
/// computed independently of keyroost's S2K.
const U: &str = "1D77F68C5B95929812AAE9C6530BB3B50F5F6717916F50CCBBE5F4991FFE10C2";
const A: &str = "134912A3AAFB0AFB702EA28509A7674C123BB1BA733656A43303B92B6D55FFC8";

fn verify_apdu(pw_ref: u8, pin: &[u8]) -> Vec<u8> {
    apdu([0x00, 0x20, 0x00, pw_ref], pin)
}

fn put_f9_apdu(value: &[u8]) -> Vec<u8> {
    apdu([0x00, 0xDA, 0x00, 0xF9], value)
}

fn rrc_apdu(pw1: &[u8]) -> Vec<u8> {
    apdu([0x00, 0x2C, 0x02, 0x81], pw1)
}

fn change_admin_apdu(old: &[u8], new: &[u8]) -> Vec<u8> {
    apdu([0x00, 0x24, 0x00, 0x83], &[old, new].concat())
}

const CLEAR_RESET_CODE: &str = "00DA00D300";
const READ_F9: &str = "00CA00F900";

/// What one run of the switch did after its check.
struct Run {
    result: Result<KdfSwitchDone, KdfSwitchError>,
    /// The APDUs sent after the check, and the status word each got.
    sent: Vec<Vec<u8>>,
    sws: Vec<u16>,
    /// The session's cached setting afterwards.
    cache: Option<pgp::Kdf>,
}

/// Check `card`, then run the switch to `target` writing `new_value`
/// with [`USER`] and [`ADMIN`], the cache starting as `cache`.
fn run_on(
    card: &mut ModelCard,
    journal: &mut MemJournal,
    target: KdfTarget,
    new_value: &[u8],
    cache: Option<pgp::Kdf>,
) -> Run {
    run_typed(card, journal, target, new_value, cache, USER, ADMIN)
}

/// [`run_on`] with the PINs `user` and `admin` typed.
fn run_typed(
    card: &mut ModelCard,
    journal: &mut MemJournal,
    target: KdfTarget,
    new_value: &[u8],
    cache: Option<pgp::Kdf>,
    user: &[u8],
    admin: &[u8],
) -> Run {
    run_through(
        card,
        journal,
        target,
        new_value,
        cache,
        (user, admin),
        &mut |card, apdu| Ok(card.answer(apdu)),
    )
}

/// How the switch's exchange reaches the card: `card.answer` for a card
/// that answers, or a lost APDU or reply.
type Exchange<'a> =
    &'a mut dyn FnMut(&mut ModelCard, &[u8]) -> Result<(Vec<u8>, u16), TransportError>;

/// [`run_typed`] with each APDU after the check sent through `exchange`.
/// `sent` holds every APDU the switch sent, `sws` the status words it got.
fn run_through(
    card: &mut ModelCard,
    journal: &mut MemJournal,
    target: KdfTarget,
    new_value: &[u8],
    cache: Option<pgp::Kdf>,
    (user, admin): (&[u8], &[u8]),
    exchange: Exchange,
) -> Run {
    let check = check_on(card, journal);
    let mut cache = cache;
    let mut sent = Vec::new();
    let mut sws = Vec::new();
    let result = {
        let mut tx = |apdu: &[u8]| {
            sent.push(apdu.to_vec());
            let reply = exchange(card, apdu)?;
            sws.push(reply.1);
            Ok(reply)
        };
        run_switch(
            &mut tx, &mut cache, journal, &check, target, new_value, admin, user,
        )
    };
    Run {
        result,
        sent,
        sws,
        cache,
    }
}

/// [`run_through`] with [`USER`] and [`ADMIN`], turning on to
/// [`spec_do`] from no cached setting.
fn run_on_through(card: &mut ModelCard, journal: &mut MemJournal, exchange: Exchange) -> Run {
    run_through(
        card,
        journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
        (USER, ADMIN),
        exchange,
    )
}

/// A host that lost its connection to the card.
fn card_gone() -> TransportError {
    TransportError::Pcsc(pcsc::Error::RemovedCard)
}

/// The cause a stopped run gives.
fn cause_of(run: &Run) -> &TransportError {
    match &run.result {
        Err(KdfSwitchError::Stopped { cause, .. }) => cause,
        other => panic!("{other:?}"),
    }
}

fn is_put_f9(apdu: &[u8]) -> bool {
    apdu.starts_with(&hexbytes("00DA00F9"))
}

fn is_read_f9(apdu: &[u8]) -> bool {
    apdu == hexbytes(READ_F9)
}

/// The records a run saves, in order, from its first one.
fn progress(first: &KdfJournalRecord, pins: PinBehavior) -> Vec<KdfJournalRecord> {
    let probed = KdfJournalRecord {
        pins: Some(pins),
        ..first.clone()
    };
    let user = KdfJournalRecord {
        user_pin_set: true,
        ..probed.clone()
    };
    let admin = KdfJournalRecord {
        admin_pin_set: true,
        ..user.clone()
    };
    vec![first.clone(), probed, user, admin]
}

#[test]
fn reset_kind_turns_on_and_sets_the_pins_back() {
    let mut card = ModelCard::token2();
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, USER),
            verify_apdu(0x83, ADMIN),
            put_f9_apdu(&spec_do()),
            verify_apdu(0x81, &hexbytes(SPEC_87)),
            rrc_apdu(&hexbytes(U)),
            change_admin_apdu(&hexbytes(SPEC_88), &hexbytes(A)),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK; 7]);
    assert_eq!(
        run.result.unwrap(),
        KdfSwitchDone {
            target: KdfTarget::On,
            pins: PinBehavior::Reset,
            finished_earlier_change: false,
            tested: true,
            has_reset_code: false,
        }
    );
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));
    assert_eq!((card.tries_pw1, card.tries_pw3), (3, 3));
    assert_eq!(card.admin_failures, 0);
    assert_eq!(
        journal.history,
        progress(&on_record(&card), PinBehavior::Reset)
    );
    assert_eq!(journal.cleared, 1);
    assert!(journal.records.is_empty());
    assert_eq!(run.cache, None);
}

#[test]
fn kept_kind_turns_on_and_clears_the_reset_code() {
    let mut card = ModelCard {
        rc: Some(b"resetcode".to_vec()),
        tries_rc: MODEL_MAX_TRIES,
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, USER),
            verify_apdu(0x83, ADMIN),
            put_f9_apdu(&spec_do()),
            verify_apdu(0x81, &hexbytes(SPEC_87)),
            rrc_apdu(&hexbytes(U)),
            // The old admin PIN as the card still holds it: as typed.
            change_admin_apdu(ADMIN, &hexbytes(A)),
            hexbytes(CLEAR_RESET_CODE),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK, OK, OK, 0x63C2, OK, OK, OK, OK]);
    let done = run.result.unwrap();
    assert_eq!(done.pins, PinBehavior::Kept);
    assert_eq!(done.target, KdfTarget::On);
    assert!(!done.finished_earlier_change);
    // The card had a reset code (its tries above 0), so the message says
    // it no longer works.
    assert!(done.has_reset_code);
    assert!(done
        .to_string()
        .ends_with(" Your reset code no longer works."));
    assert!(done
        .message(Some("`x`"))
        .ends_with(" Your reset code no longer works; set a new one with `x`."));
    assert_eq!(card.rc, None);
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));
    assert_eq!((card.tries_pw1, card.tries_pw3), (3, 3));
    assert_eq!((card.user_failures, card.admin_failures), (1, 0));
    assert_eq!(
        journal.history,
        progress(&on_record(&card), PinBehavior::Kept)
    );
    assert_eq!(journal.cleared, 1);
    assert_eq!(run.cache, None);
}

#[test]
fn kept_kind_turns_off() {
    let mut card = ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN);
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::Off,
        &pgp::KDF_OFF_VALUE,
        pgp::parse_kdf(&spec_do()).ok(),
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, &hexbytes(U)),
            verify_apdu(0x83, &hexbytes(A)),
            hexbytes("00DA00F903810100"),
            verify_apdu(0x81, DEFAULT_USER),
            rrc_apdu(USER),
            change_admin_apdu(&hexbytes(A), ADMIN),
            hexbytes(CLEAR_RESET_CODE),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK, OK, OK, 0x63C2, OK, OK, OK, OK]);
    let done = run.result.unwrap();
    assert_eq!(
        (done.target, done.pins),
        (KdfTarget::Off, PinBehavior::Kept)
    );
    assert_eq!((card.pw1.as_slice(), card.pw3.as_slice()), (USER, ADMIN));
    assert_eq!(card.f9, pgp::KDF_OFF_VALUE);
    let first = KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::Off,
        old: spec_do(),
        new: pgp::KDF_OFF_VALUE.to_vec(),
        pins: None,
        user_pin_set: false,
        admin_pin_set: false,
    };
    assert_eq!(journal.history, progress(&first, PinBehavior::Kept));
    assert_eq!(journal.cleared, 1);
    assert_eq!(run.cache, None);
}

#[test]
fn reset_kind_turns_off() {
    let mut card = ModelCard::yubikey().with_kdf(&spec_do(), USER, ADMIN);
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::Off,
        &pgp::KDF_OFF_VALUE,
        None,
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, &hexbytes(U)),
            verify_apdu(0x83, &hexbytes(A)),
            hexbytes("00DA00F903810100"),
            verify_apdu(0x81, DEFAULT_USER),
            rrc_apdu(USER),
            change_admin_apdu(DEFAULT_ADMIN, ADMIN),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK; 7]);
    assert!(!run.sent.contains(&hexbytes(CLEAR_RESET_CODE)));
    let done = run.result.unwrap();
    assert_eq!(
        (done.target, done.pins, done.tested),
        (KdfTarget::Off, PinBehavior::Reset, true)
    );
    assert_eq!((card.pw1.as_slice(), card.pw3.as_slice()), (USER, ADMIN));
    assert_eq!(card.admin_failures, 0);
    assert_eq!(journal.cleared, 1);
}

#[test]
fn a_card_that_drops_admin_rights_on_the_write_is_asked_for_the_admin_pin_again() {
    let mut card = ModelCard {
        drops_admin_on_write: true,
        ..ModelCard::token2()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, USER),
            verify_apdu(0x83, ADMIN),
            put_f9_apdu(&spec_do()),
            verify_apdu(0x81, &hexbytes(SPEC_87)),
            rrc_apdu(&hexbytes(U)),
            // The admin PIN in the form the probe implies: the default,
            // derived under the new setting.
            verify_apdu(0x83, &hexbytes(SPEC_88)),
            rrc_apdu(&hexbytes(U)),
            change_admin_apdu(&hexbytes(SPEC_88), &hexbytes(A)),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK, OK, OK, OK, 0x6982, OK, OK, OK, OK]);
    assert_eq!(run.result.unwrap().pins, PinBehavior::Reset);
    assert_eq!(card.admin_failures, 0);
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));

    // On a kept card the implied form is the user's admin PIN as the card
    // still holds it (here: as typed).
    let mut card = ModelCard {
        drops_admin_on_write: true,
        ..ModelCard::nitrokey()
    };
    let run = run_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &spec_do(),
        None,
    );
    assert_eq!(run.sent[5], verify_apdu(0x83, ADMIN));
    assert_eq!(run.sent[6], rrc_apdu(&hexbytes(U)));
    assert!(run.result.is_ok());
    assert_eq!(card.admin_failures, 0);
}

#[test]
fn a_second_refusal_of_the_user_pin_reset_stops() {
    // The admin PIN went through again and RESET RETRY COUNTER still
    // answers 6982: one retry only, then stop.
    let mut card = ModelCard {
        drops_admin_on_write: true,
        ..ModelCard::token2()
    };
    let mut journal = MemJournal::default();
    let check = check_on(&mut card, &mut journal);
    let before = card.sent.len();
    let mut cache = None;
    let mut tx = |apdu: &[u8]| {
        let reply = card.answer(apdu);
        Ok(if apdu[1] == 0x2C {
            (vec![], 0x6982)
        } else {
            reply
        })
    };
    let err = run_switch(
        &mut tx,
        &mut cache,
        &mut journal,
        &check,
        KdfTarget::On,
        &spec_do(),
        ADMIN,
        USER,
    )
    .unwrap_err();
    assert!(
        matches!(
            &err,
            KdfSwitchError::Stopped {
                step: KdfStep::SetUserPin,
                state: KdfCardState::PinsDefault,
                ..
            }
        ),
        "{err:?}"
    );
    let sent = &card.sent[before..];
    assert_eq!(sent.len(), 7);
    assert_eq!(sent[6], rrc_apdu(&hexbytes(U)));
    // The record stays for the next run to finish.
    assert_eq!(
        journal.load(&card.aid()).unwrap().pins,
        Some(PinBehavior::Reset)
    );
}

#[test]
fn pins_are_checked_on_the_host_first() {
    // Each run stops on the host: nothing sent after the check, no record.
    let host_stop = |card: &mut ModelCard, target, value: &[u8], user: &[u8], admin: &[u8]| {
        let mut journal = MemJournal::default();
        let run = run_typed(card, &mut journal, target, value, None, user, admin);
        assert!(run.sent.is_empty());
        assert!(journal.history.is_empty());
        match run.result {
            Err(KdfSwitchError::Stopped {
                step,
                state: KdfCardState::Unchanged,
                cause,
                ..
            }) => (step, *cause),
            other => panic!("{other:?}"),
        }
    };

    // Turning on: the new setting's minimum lengths.
    let on = KdfTarget::On;
    let (step, cause) = host_stop(&mut ModelCard::nitrokey(), on, &spec_do(), b"12345", ADMIN);
    assert_eq!(step, KdfStep::CheckUserPin);
    assert!(matches!(
        cause,
        TransportError::OpenPgpPinTooShort {
            pin: "user PIN",
            min: 6
        }
    ));
    let (step, cause) = host_stop(&mut ModelCard::nitrokey(), on, &spec_do(), USER, b"1234567");
    assert_eq!(step, KdfStep::CheckAdminPin);
    assert_eq!(
        cause.to_string(),
        "OpenPGP admin PIN must be at least 8 characters"
    );

    // Turning off: the card's longest PINs (C4 bytes 1 and 3, format
    // bit cleared).
    let off = KdfTarget::Off;
    let mut card = ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN);
    let (step, cause) = host_stop(&mut card, off, &pgp::KDF_OFF_VALUE, &[b'1'; 128], ADMIN);
    assert_eq!(step, KdfStep::CheckUserPin);
    assert!(matches!(
        cause,
        TransportError::OpenPgpPinTooLong {
            pin: "user PIN",
            max: 127
        }
    ));
    assert_eq!(
        cause.to_string(),
        "OpenPGP user PIN must be at most 127 characters"
    );
    let mut card = ModelCard {
        max_pw3: 0x80 | 20,
        ..ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN)
    };
    let (step, cause) = host_stop(&mut card, off, &pgp::KDF_OFF_VALUE, USER, &[b'8'; 21]);
    assert_eq!(step, KdfStep::CheckAdminPin);
    assert_eq!(
        cause.to_string(),
        "OpenPGP admin PIN must be at most 20 characters"
    );
    // At the limit is fine (the card then says whether the PIN is right).
    let run = run_typed(
        &mut card,
        &mut MemJournal::default(),
        off,
        &pgp::KDF_OFF_VALUE,
        None,
        USER,
        &[b'8'; 20],
    );
    assert_eq!(run.sent.len(), 2);
}

/// The step and state a run stopped at.
fn stopped_at(run: &Run) -> (KdfStep, KdfCardState) {
    match &run.result {
        Err(KdfSwitchError::Stopped { step, state, .. }) => (*step, *state),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_wrong_pin_stops_before_the_write() {
    // RESET RETRY COUNTER doesn't check the old user PIN: without the
    // first VERIFY, a typo would become the card's user PIN.
    for (user, admin, step, last) in [
        (
            &b"111111"[..],
            ADMIN,
            KdfStep::CheckUserPin,
            verify_apdu(0x81, b"111111"),
        ),
        (
            USER,
            &b"11111111"[..],
            KdfStep::CheckAdminPin,
            verify_apdu(0x83, b"11111111"),
        ),
    ] {
        let mut card = ModelCard::token2();
        let mut journal = MemJournal::default();
        let run = run_typed(
            &mut card,
            &mut journal,
            KdfTarget::On,
            &spec_do(),
            Some(pgp::Kdf::Off),
            user,
            admin,
        );
        assert_eq!(stopped_at(&run), (step, KdfCardState::Unchanged));
        assert_eq!(run.sent.last(), Some(&last));
        assert!(!run
            .sent
            .iter()
            .any(|a| a.starts_with(&hexbytes("00DA00F9"))));
        assert!(journal.history.is_empty());
        assert_eq!(card.f9, pgp::KDF_OFF_VALUE);
        // Nothing was written, so the cached setting still holds.
        assert_eq!(run.cache, Some(pgp::Kdf::Off));
    }
}

#[test]
fn a_failed_record_save_sends_nothing() {
    let mut card = ModelCard::token2();
    let mut journal = MemJournal {
        fail_save: true,
        ..MemJournal::default()
    };
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        stopped_at(&run),
        (KdfStep::SaveRecord, KdfCardState::Unchanged)
    );
    assert_eq!(run.sent.last(), Some(&verify_apdu(0x83, ADMIN)));
    assert!(!card.f9_written);
}

#[test]
fn an_unknown_probe_answer_stops_before_any_admin_try() {
    let mut card = ModelCard {
        behavior: Behavior::ProbeAnswers(0x6A80),
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(stopped_at(&run), (KdfStep::Probe, KdfCardState::Unexpected));
    assert_eq!(
        run.sent.last(),
        Some(&verify_apdu(0x81, &hexbytes(SPEC_87)))
    );
    assert_eq!(card.admin_failures, 0);
    assert_eq!(journal.load(&card.aid()), Some(on_record(&card)));
}

#[test]
fn a_card_fitting_neither_kind_costs_at_most_one_admin_try() {
    // The probe says "reset", but the card kept the admin PIN.
    let mut card = ModelCard {
        behavior: Behavior::ResetsUserOnly,
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(&run.sws[3..], [OK, OK, 0x63C2]);
    assert_eq!(
        stopped_at(&run),
        (KdfStep::SetAdminPin, KdfCardState::Unexpected)
    );
    assert!(matches!(
        run.result,
        Err(KdfSwitchError::Stopped { ref cause, .. })
            if matches!(**cause, TransportError::OpenPgpPinRejected { tries_remaining: Some(2) })
    ));
    assert_eq!(card.admin_failures, 1);
    assert_eq!(run.sent.last().unwrap()[..4], hexbytes("00240083")[..]);
    // The record stays: the card holds the new setting.
    let rec = journal.load(&card.aid()).unwrap();
    assert_eq!(
        (rec.pins, rec.user_pin_set, rec.admin_pin_set),
        (Some(PinBehavior::Reset), true, false)
    );
    assert_eq!(journal.cleared, 0);
}

#[test]
fn a_read_back_that_differs_is_reported() {
    let mut card = ModelCard {
        f9_read_back: Some(pgp::KDF_OFF_VALUE.to_vec()),
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        stopped_at(&run),
        (KdfStep::ReadBack, KdfCardState::NotConfirmed)
    );
    assert_eq!(run.sent.last(), Some(&hexbytes(READ_F9)));
    // The record stays.
    assert!(journal.load(&card.aid()).is_some());
    assert_eq!(journal.cleared, 0);

    // An "on" value other than the one written doesn't count either.
    let mut card = ModelCard {
        f9_read_back: Some(other_on_value()),
        ..ModelCard::nitrokey()
    };
    let run = run_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &spec_do(),
        None,
    );
    assert_eq!(stopped_at(&run).1, KdfCardState::NotConfirmed);

    // The same setting in an envelope does.
    let mut card = ModelCard {
        f9_enveloped: true,
        ..ModelCard::nitrokey()
    };
    let run = run_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &spec_do(),
        None,
    );
    assert!(run.result.is_ok());
}

#[test]
fn done_carries_what_the_check_found() {
    // An untested family says so in the result.
    let mut card = ModelCard {
        version: [3, 3],
        ..ModelCard::nitrokey()
    };
    let run = run_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &spec_do(),
        None,
    );
    assert!(!run.result.unwrap().tested);
}

// --- the whole switch, from the check ------------------------------------

/// Run [`switch_with`] on `card` with the random bytes `fill` gives.
fn switch_on(
    card: &mut ModelCard,
    journal: &mut MemJournal,
    target: KdfTarget,
    fill: &mut dyn FnMut(&mut [u8]) -> Result<(), TransportError>,
    tx_override: Option<(Vec<u8>, u16)>,
) -> Result<KdfSwitchDone, KdfSwitchError> {
    let mut cache = None;
    let mut tx = |apdu: &[u8]| {
        let reply = card.answer(apdu);
        Ok(match &tx_override {
            Some((prefix, sw)) if apdu.starts_with(prefix) => (vec![], *sw),
            _ => reply,
        })
    };
    switch_with(&mut tx, &mut cache, journal, target, ADMIN, USER, fill)
}

#[test]
fn switch_refuses_before_any_pin() {
    let mut card = ModelCard::token2().with_kdf(&spec_do(), USER, ADMIN);
    let mut fill = |_: &mut [u8]| -> Result<(), TransportError> { panic!("no salts needed") };
    let err = switch_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &mut fill,
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        KdfSwitchError::Refused(KdfRefusal::AlreadyInState(KdfTarget::On))
    ));
    assert_eq!(err.to_string(), "KDF is already on; nothing was changed.");
    assert!(card.sent.iter().all(|a| !is_pin_command(a)));
}

#[test]
fn switch_needs_the_host_rng_before_any_pin() {
    let mut card = ModelCard::nitrokey();
    let mut fill = |_: &mut [u8]| Err(TransportError::HostRngFailed);
    let err = switch_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &mut fill,
        None,
    )
    .unwrap_err();
    assert!(
        matches!(err, KdfSwitchError::Read(TransportError::HostRngFailed)),
        "{err:?}"
    );
    assert!(card.sent.iter().all(|a| !is_pin_command(a)));
}

#[test]
fn switch_writes_fresh_salts_at_the_write_count() {
    // Stop at the write (refused) to keep the run short: only the value
    // written matters here.
    let mut card = ModelCard::nitrokey();
    let mut journal = MemJournal::default();
    let mut fill = |buf: &mut [u8]| {
        assert_eq!(buf.len(), 24);
        for (i, b) in buf.iter_mut().enumerate() {
            *b = i as u8;
        }
        Ok(())
    };
    let result = switch_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &mut fill,
        Some((hexbytes("00DA00F9"), 0x6A80)),
    );
    assert!(result.is_err());
    let written = card
        .sent
        .iter()
        .find(|a| a.starts_with(&hexbytes("00DA00F9")))
        .unwrap();
    let value = &written[5..];
    assert_eq!(value.len(), 110);
    assert_eq!(
        value[..42],
        hexbytes(
            "810103 820108 830400780000 \
             8408 0001020304050607 8508 08090A0B0C0D0E0F 8608 1011121314151617"
        )[..]
    );
    // The record saved before the write names the same value.
    assert_eq!(journal.history[0].new, value);
    assert_eq!(journal.history[0].old, pgp::KDF_OFF_VALUE);

    // Off writes the off value and needs no salts.
    let mut card = ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN);
    let mut fill = |_: &mut [u8]| -> Result<(), TransportError> { panic!("no salts needed") };
    let done = switch_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::Off,
        &mut fill,
        None,
    )
    .unwrap();
    assert_eq!(done.target, KdfTarget::Off);
    assert!(card.sent.contains(&hexbytes("00DA00F903810100")));
}

#[test]
fn switch_drops_a_stale_record_and_starts_fresh() {
    // The record's change never reached the card (it still holds the old
    // value): dropped before the run, which then starts from the checks.
    let mut card = ModelCard::token2();
    let mut journal = MemJournal::holding(on_record(&card));
    let mut fill = |buf: &mut [u8]| {
        buf.fill(7);
        Ok(())
    };
    // A wrong user PIN stops the fresh run at its first VERIFY.
    let mut cache = None;
    let mut tx = card.tx();
    let err = switch_with(
        &mut tx,
        &mut cache,
        &mut journal,
        KdfTarget::On,
        ADMIN,
        b"111111",
        &mut fill,
    )
    .unwrap_err();
    drop(tx);
    assert!(matches!(
        err,
        KdfSwitchError::Stopped {
            step: KdfStep::CheckUserPin,
            ..
        }
    ));
    assert_eq!(journal.cleared, 1);
    assert!(journal.records.is_empty());
    assert!(journal.history.is_empty());
}

#[test]
fn stop_messages_say_where_the_card_is() {
    let stopped = KdfSwitchError::Stopped {
        target: KdfTarget::On,
        step: KdfStep::SetUserPin,
        state: KdfCardState::PinsDefault,
        cause: Box::new(TransportError::Apdu {
            label: "openpgp reset retry counter",
            sw1: 0x6A,
            sw2: 0x80,
        }),
    };
    let message = stopped.to_string();
    assert!(
        message.starts_with(
            "setting the user PIN failed: device rejected openpgp reset retry counter: SW=6A80"
        ),
        "{message}"
    );
    assert!(
        message.ends_with(
            "KDF is now on, and the card set its PINs to the defaults \
             (user 123456, admin 12345678)."
        ),
        "{message}"
    );
    assert!(std::error::Error::source(&stopped).is_some());

    // Every state's sentence, can_finish and changed.
    use KdfCardState as S;
    let rows: [(KdfCardState, &str, bool); 12] = [
        (S::Unchanged, "Nothing was changed.", false),
        (
            S::NotSetBack,
            "KDF is now off, but keyroost hasn't set your PINs back yet.",
            true,
        ),
        (
            S::PinsDefault,
            "KDF is now off, and the card set its PINs to the defaults \
             (user 123456, admin 12345678).",
            true,
        ),
        (
            S::PinsOldForm,
            "KDF is now off, but the card still holds your PINs in the old form.",
            true,
        ),
        (
            S::UserPinSet {
                admin_default: true,
            },
            "KDF is now off and your user PIN is set; the admin PIN is still the default 12345678.",
            true,
        ),
        (
            S::UserPinSet {
                admin_default: false,
            },
            "KDF is now off and your user PIN is set; the admin PIN is still in the old form.",
            true,
        ),
        (
            S::ResetCodeLeft,
            "KDF is now off and both PINs are yours. Your old reset code no longer works, but \
             keyroost couldn't remove it from the card.",
            true,
        ),
        (
            S::NoAnswer,
            "KDF is now off, but the card stopped answering partway, so keyroost can't tell \
             which PINs it holds now.",
            true,
        ),
        (
            S::SettingUnknown,
            "keyroost couldn't tell whether the card took the new KDF setting.",
            true,
        ),
        (
            S::Unexpected,
            "KDF is now off, but the card answered unexpectedly, so keyroost doesn't know which \
             PINs it holds.",
            false,
        ),
        (
            S::NotConfirmed,
            "The card reports a different KDF setting than the one keyroost wrote.",
            false,
        ),
        (
            S::NotReadBack,
            "Your PINs are set, but keyroost couldn't read the KDF setting back to confirm it is \
             now off.",
            true,
        ),
    ];
    for (state, sentence, can_finish) in rows {
        assert_eq!(state.sentence(KdfTarget::Off), sentence, "{state:?}");
        assert_eq!(state.can_finish(), can_finish, "{state:?}");
        assert_eq!(state.changed(), state != S::Unchanged, "{state:?}");
    }
    assert_eq!(
        S::NotSetBack.sentence(KdfTarget::On),
        "KDF is now on, but keyroost hasn't set your PINs back yet."
    );
    assert!(S::PinsDefault.can_finish());
    assert!(!S::Unexpected.can_finish());
    assert!(!S::Unchanged.changed());
}

#[test]
fn done_message() {
    let done = |finished, has_reset_code| KdfSwitchDone {
        target: if finished {
            KdfTarget::Off
        } else {
            KdfTarget::On
        },
        pins: PinBehavior::Kept,
        finished_earlier_change: finished,
        tested: true,
        has_reset_code,
    };
    assert_eq!(
        done(false, false).to_string(),
        "KDF is now on. Your PINs are the same."
    );
    // A run that finished an earlier change set the PINs just typed.
    assert_eq!(
        done(true, false).to_string(),
        "KDF is now off. keyroost finished the earlier change; your PINs are the ones you \
         just typed."
    );
    // The reset code only when the card had one.
    assert_eq!(
        done(false, true).to_string(),
        "KDF is now on. Your PINs are the same. Your reset code no longer works."
    );
    assert_eq!(
        done(false, true).message(Some("\"Set reset code\"")),
        "KDF is now on. Your PINs are the same. Your reset code no longer works; set a new one \
         with \"Set reset code\"."
    );
    // No reset code: no pointer, with or without one offered.
    assert_eq!(
        done(false, false).message(Some("\"x\"")),
        done(false, false).to_string()
    );
    assert_eq!(
        done(true, true).to_string(),
        "KDF is now off. keyroost finished the earlier change; your PINs are the ones you \
         just typed. Your reset code no longer works."
    );
}

#[test]
fn a_yubikey_with_keys_refuses_the_write_and_nothing_changes() {
    // Key Information couldn't be read, so the check let the run go on;
    // the card refuses the write (6985) and keeps its setting.
    let mut card = ModelCard {
        de: None,
        ..ModelCard::yubikey().with_keys([true, false, false])
    };
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
    );
    assert!(
        matches!(
            run.result,
            Err(KdfSwitchError::Refused(KdfRefusal::KeysOnYubiKey))
        ),
        "{:?}",
        run.result
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, USER),
            verify_apdu(0x83, ADMIN),
            put_f9_apdu(&spec_do()),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK, OK, 0x6985, OK]);
    assert_eq!(journal.history, [on_record(&card)]);
    assert_eq!(journal.cleared, 1);
    assert!(journal.records.is_empty());
    assert_eq!(card.f9, pgp::KDF_OFF_VALUE);
    // R8: the write was sent, so the cached setting is dropped whatever
    // the card answered.
    assert_eq!(run.cache, None);

    // A YubiKey whose Key Information lists no keys: a 6985 is then not
    // about keys; nothing changed, and that is all that is said.
    let mut card = ModelCard {
        f9_write_sw: Some(0x6985),
        ..ModelCard::yubikey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        stopped_at(&run),
        (KdfStep::WriteSetting, KdfCardState::Unchanged)
    );
    assert!(journal.records.is_empty());

    // Another card's 6985 isn't the YubiKey refusal either.
    let mut card = ModelCard {
        f9_write_sw: Some(0x6985),
        ..ModelCard::nitrokey()
    };
    let run = run_on(
        &mut card,
        &mut MemJournal::default(),
        KdfTarget::On,
        &spec_do(),
        None,
    );
    assert_eq!(
        stopped_at(&run),
        (KdfStep::WriteSetting, KdfCardState::Unchanged)
    );
}

#[test]
fn a_refused_write_that_changed_the_setting_is_unexpected() {
    // The card answers 6985 but took the write: the refusal isn't
    // trusted, the record stays, and nothing follows the re-read.
    let mut card = ModelCard {
        de: None,
        f9_write_sw: Some(0x6985),
        f9_write_sw_still_writes: true,
        ..ModelCard::yubikey().with_keys([true, false, false])
    };
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
    );
    assert_eq!(
        stopped_at(&run),
        (KdfStep::WriteSetting, KdfCardState::Unexpected)
    );
    assert_eq!(run.sent.len(), 4);
    assert_eq!(run.sent.last(), Some(&hexbytes(READ_F9)));
    assert_eq!(journal.load(&card.aid()), Some(on_record(&card)));
    assert_eq!(journal.cleared, 0);
    assert_eq!(card.admin_failures, 0);
    assert_eq!(run.cache, None);
    assert!(matches!(
        cause_of(&run),
        TransportError::Apdu {
            sw1: 0x69,
            sw2: 0x85,
            ..
        }
    ));
}

#[test]
fn a_refused_write_reports_nothing_changed() {
    let mut card = ModelCard {
        f9_write_sw: Some(0x6A80),
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        Some(pgp::Kdf::Off),
    );
    assert_eq!(
        stopped_at(&run),
        (KdfStep::WriteSetting, KdfCardState::Unchanged)
    );
    assert_eq!(
        run.result.as_ref().unwrap_err().to_string(),
        "writing the KDF setting failed: device rejected openpgp put kdf setting: SW=6A80 \
         (incorrect parameters in the command data field). Nothing was changed."
    );
    assert_eq!(run.sent.last(), Some(&hexbytes(READ_F9)));
    assert_eq!(run.sws.last(), Some(&OK));
    assert_eq!(journal.history.len(), 1);
    assert!(journal.records.is_empty());
    assert_eq!(journal.cleared, 1);
    assert_eq!(run.cache, None);
}

/// How one APDU of a run fails.
#[derive(Debug, Clone, Copy)]
enum Fault {
    /// The card doesn't run it and answers this status word.
    Status(u16),
    /// The card never gets it; no answer.
    NotSent,
    /// The card runs it, and its answer is lost.
    AnswerLost,
}

/// An exchange answering as `card` does, but `fault` on the first APDU
/// after the write that `hit` matches.
fn faulting(
    hit: impl Fn(&[u8]) -> bool,
    fault: Fault,
) -> impl FnMut(&mut ModelCard, &[u8]) -> Result<(Vec<u8>, u16), TransportError> {
    faulting_nth(hit, 1, fault)
}

/// [`faulting`], on the `nth` APDU (from 1) that `hit` matches.
fn faulting_nth(
    hit: impl Fn(&[u8]) -> bool,
    nth: usize,
    fault: Fault,
) -> impl FnMut(&mut ModelCard, &[u8]) -> Result<(Vec<u8>, u16), TransportError> {
    let mut seen = 0;
    move |card, apdu| {
        if hit(apdu) {
            seen += 1;
        }
        if !(seen == nth && hit(apdu)) {
            return Ok(card.answer(apdu));
        }
        seen += 1;
        match fault {
            Fault::Status(sw) => Ok((vec![], sw)),
            Fault::NotSent => Err(card_gone()),
            Fault::AnswerLost => {
                card.answer(apdu);
                Err(card_gone())
            }
        }
    }
}

/// A record's progress: `pins`, `user_pin_set`, `admin_pin_set`.
type Progress = (Option<PinBehavior>, bool, bool);

/// The progress of `card`'s record, if any.
fn flags(journal: &mut MemJournal, card: &ModelCard) -> Option<Progress> {
    journal
        .load(&card.aid())
        .map(|r| (r.pins, r.user_pin_set, r.admin_pin_set))
}

#[test]
fn a_write_without_an_answer_is_read_back_before_saying_anything() {
    use KdfCardState as S;
    let none = Some((None, false, false));
    // The write's fault, the re-read's (`None`: as the card answers, or
    // this value with 9000), and where that leaves the card and record.
    let rows = [
        // Never reached the card: the re-read finds the old value.
        (Fault::NotSent, None, None, S::Unchanged, None),
        // Taken, answer lost: the re-read finds the new value, so the
        // card is written and the PINs aren't set back.
        (Fault::AnswerLost, None, None, S::NotSetBack, none),
        // Refused (or no answer) and the re-read fails or finds a third
        // setting: whether the card took the write is unknown.
        (
            Fault::Status(0x6A80),
            Some(Fault::Status(0x6F00)),
            None,
            S::SettingUnknown,
            none,
        ),
        (
            Fault::Status(0x6A80),
            Some(Fault::NotSent),
            None,
            S::SettingUnknown,
            none,
        ),
        (
            Fault::Status(0x6A80),
            None,
            Some(other_on_value()),
            S::SettingUnknown,
            none,
        ),
        (
            Fault::NotSent,
            Some(Fault::NotSent),
            None,
            S::SettingUnknown,
            none,
        ),
        (
            Fault::NotSent,
            None,
            Some(other_on_value()),
            S::SettingUnknown,
            none,
        ),
    ];
    for (write, reread, third, state, record) in rows {
        let mut card = ModelCard::token2();
        let mut journal = MemJournal::default();
        let mut put = faulting(is_put_f9, write);
        let mut get = reread.map(|f| faulting(is_read_f9, f));
        let run = run_on_through(&mut card, &mut journal, &mut |card, apdu| {
            if is_put_f9(apdu) {
                return put(card, apdu);
            }
            if is_read_f9(apdu) {
                if let Some(value) = &third {
                    return Ok((value.clone(), OK));
                }
                if let Some(get) = &mut get {
                    return get(card, apdu);
                }
            }
            Ok(card.answer(apdu))
        });
        let row = format!("{write:?} / {reread:?} / {third:?}");
        assert_eq!(stopped_at(&run), (KdfStep::WriteSetting, state), "{row}");
        assert!(is_read_f9(run.sent.last().unwrap()), "{row}");
        assert_eq!(run.sent.len(), 4, "{row}");
        // The cause is the write's answer, not the re-read's.
        match write {
            Fault::Status(_) => assert!(
                matches!(
                    cause_of(&run),
                    TransportError::Apdu {
                        sw1: 0x6A,
                        sw2: 0x80,
                        ..
                    }
                ),
                "{row}"
            ),
            _ => assert!(matches!(cause_of(&run), TransportError::Pcsc(_)), "{row}"),
        }
        assert_eq!(flags(&mut journal, &card), record, "{row}");
        assert_eq!(journal.cleared, usize::from(record.is_none()), "{row}");
        assert_eq!(card.admin_failures, 0, "{row}");
        assert_eq!(run.cache, None, "{row}");
    }
}

#[test]
fn each_stop_after_the_write_says_where_the_card_is() {
    use KdfCardState as S;
    type Hit = fn(&[u8]) -> bool;
    let probe: Hit = |a| a == verify_apdu(0x81, &hexbytes(SPEC_87));
    let rrc: Hit = |a| a.starts_with(&hexbytes("002C0281"));
    let crd: Hit = |a| a.starts_with(&hexbytes("00240083"));
    let d3: Hit = |a| a == hexbytes(CLEAR_RESET_CODE);
    let reset = Some(PinBehavior::Reset);
    let kept = Some(PinBehavior::Kept);
    // The card, the APDU that fails and how, and the state and record
    // progress that leaves.
    let rows = [
        // A reset-kind card (Token2).
        (
            true,
            probe,
            Fault::AnswerLost,
            S::NotSetBack,
            (None, false, false),
        ),
        (
            true,
            rrc,
            Fault::Status(0x6A80),
            S::PinsDefault,
            (reset, false, false),
        ),
        (
            true,
            rrc,
            Fault::AnswerLost,
            S::NoAnswer,
            (reset, false, false),
        ),
        (
            true,
            crd,
            Fault::Status(0x6A80),
            S::UserPinSet {
                admin_default: true,
            },
            (reset, true, false),
        ),
        (
            true,
            crd,
            Fault::AnswerLost,
            S::NoAnswer,
            (reset, true, false),
        ),
        // A kept-kind card (Nitrokey).
        (
            false,
            probe,
            Fault::AnswerLost,
            S::NotSetBack,
            (None, false, false),
        ),
        (
            false,
            rrc,
            Fault::Status(0x6A80),
            S::PinsOldForm,
            (kept, false, false),
        ),
        (
            false,
            rrc,
            Fault::NotSent,
            S::NoAnswer,
            (kept, false, false),
        ),
        (
            false,
            crd,
            Fault::Status(0x6A80),
            S::UserPinSet {
                admin_default: false,
            },
            (kept, true, false),
        ),
        (false, crd, Fault::NotSent, S::NoAnswer, (kept, true, false)),
        (
            false,
            d3,
            Fault::Status(0x6A80),
            S::ResetCodeLeft,
            (kept, true, true),
        ),
        (
            false,
            d3,
            Fault::AnswerLost,
            S::ResetCodeLeft,
            (kept, true, true),
        ),
    ];
    for (i, (reset_kind, hit, fault, state, record)) in rows.into_iter().enumerate() {
        let mut card = if reset_kind {
            ModelCard::token2()
        } else {
            ModelCard {
                rc: Some(b"resetcode".to_vec()),
                tries_rc: MODEL_MAX_TRIES,
                ..ModelCard::nitrokey()
            }
        };
        let mut journal = MemJournal::default();
        let run = run_on_through(&mut card, &mut journal, &mut faulting(hit, fault));
        assert_eq!(stopped_at(&run).1, state, "row {i}");
        assert!(
            hit(run.sent.last().unwrap()),
            "row {i}: nothing after the failure"
        );
        assert_eq!(flags(&mut journal, &card), Some(record), "row {i}");
        assert_eq!(journal.cleared, 0, "row {i}");
        assert_eq!(card.admin_failures, 0, "row {i}");
        assert!(state.can_finish(), "row {i}");
    }

    // A card that drops admin rights on the write answers the first RESET
    // RETRY COUNTER 6982, takes the admin PIN again in the form the probe
    // implies, and the retry gets no answer: whether the card ran it is
    // unknown.
    for (i, (reset_kind, fault)) in [
        (true, Fault::AnswerLost),
        (true, Fault::NotSent),
        (false, Fault::AnswerLost),
        (false, Fault::NotSent),
    ]
    .into_iter()
    .enumerate()
    {
        let (mut card, kind, implied) = if reset_kind {
            (ModelCard::token2(), PinBehavior::Reset, hexbytes(SPEC_88))
        } else {
            (ModelCard::nitrokey(), PinBehavior::Kept, ADMIN.to_vec())
        };
        card.drops_admin_on_write = true;
        let mut journal = MemJournal::default();
        let run = run_on_through(&mut card, &mut journal, &mut faulting_nth(rrc, 2, fault));
        assert_eq!(
            stopped_at(&run),
            (KdfStep::SetUserPin, S::NoAnswer),
            "retry row {i}"
        );
        let n = run.sent.len();
        assert_eq!(
            run.sent[n - 3..],
            [
                rrc_apdu(&hexbytes(U)),
                verify_apdu(0x83, &implied),
                rrc_apdu(&hexbytes(U)),
            ],
            "retry row {i}"
        );
        assert_eq!(run.sws[n - 3..n - 1], [0x6982, OK], "retry row {i}");
        assert_eq!(
            flags(&mut journal, &card),
            Some((Some(kind), false, false)),
            "retry row {i}"
        );
        assert_eq!(journal.cleared, 0, "retry row {i}");
        assert_eq!(card.admin_failures, 0, "retry row {i}");
        assert!(S::NoAnswer.can_finish(), "retry row {i}");
    }
}

#[test]
fn a_refused_reset_code_removal_says_removed_not_cleared() {
    // The step's words reach the user in the error text: "removing", the
    // step keyroost takes, never "clearing".
    let mut card = ModelCard {
        rc: Some(b"resetcode".to_vec()),
        tries_rc: MODEL_MAX_TRIES,
        ..ModelCard::nitrokey()
    };
    let d3 = hexbytes(CLEAR_RESET_CODE);
    let run = run_on_through(
        &mut card,
        &mut MemJournal::default(),
        &mut faulting(|a| a == d3, Fault::Status(0x6A80)),
    );
    let Err(e @ KdfSwitchError::Stopped { cause, .. }) = &run.result else {
        panic!("{:?}", run.result);
    };
    assert!(
        cause.to_string().contains("openpgp remove reset code"),
        "{cause}"
    );
    assert!(!e.to_string().contains("clear"), "{e}");
}

#[test]
fn a_failed_read_back_is_not_reported_as_a_different_setting() {
    // Everything went through but the last read: the PINs are set, the
    // setting is unconfirmed, and the record stays so the next run can
    // confirm it.
    for (reply, is_apdu) in [(Ok((vec![], 0x6F00)), true), (Err(card_gone()), false)] {
        let mut card = ModelCard::nitrokey();
        let mut journal = MemJournal::default();
        let mut reply = Some(reply);
        let run = run_on_through(&mut card, &mut journal, &mut |card, apdu| {
            let answer = card.answer(apdu);
            if is_read_f9(apdu) {
                reply.take().unwrap()
            } else {
                Ok(answer)
            }
        });
        assert_eq!(
            stopped_at(&run),
            (KdfStep::ReadBack, KdfCardState::NotReadBack)
        );
        assert_eq!(
            matches!(cause_of(&run), TransportError::Apdu { .. }),
            is_apdu
        );
        assert!(is_read_f9(run.sent.last().unwrap()));
        assert_eq!(
            flags(&mut journal, &card),
            Some((Some(PinBehavior::Kept), true, true))
        );
        assert_eq!(journal.cleared, 0);
        assert_eq!(card.admin_failures, 0);
    }
}

#[test]
fn a_refused_implied_admin_pin_is_unexpected() {
    // Drops admin rights on the write and resets only the user PIN: the
    // probe says "reset", so the default admin PIN in the new form is
    // tried, and the card refuses it. One admin try, then stop.
    let mut card = ModelCard {
        drops_admin_on_write: true,
        behavior: Behavior::ResetsUserOnly,
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        stopped_at(&run),
        (KdfStep::SetUserPin, KdfCardState::Unexpected)
    );
    assert_eq!(&run.sws[3..], [OK, 0x6982, 0x63C2]);
    assert_eq!(
        run.sent.last(),
        Some(&verify_apdu(0x83, &hexbytes(SPEC_88)))
    );
    assert!(matches!(
        cause_of(&run),
        TransportError::OpenPgpPinRejected {
            tries_remaining: Some(2)
        }
    ));
    assert_eq!(card.admin_failures, 1);
    assert_eq!(
        journal.load(&card.aid()).unwrap().pins,
        Some(PinBehavior::Reset)
    );

    // Any other answer to that VERIFY isn't about the PIN: the card is
    // where the probe left it.
    let mut card = ModelCard {
        drops_admin_on_write: true,
        ..ModelCard::token2()
    };
    let mut journal = MemJournal::default();
    let run = run_on_through(&mut card, &mut journal, &mut |card, apdu| {
        if apdu.starts_with(&hexbytes("00200083")) && card.f9_written {
            Ok((vec![], 0x6A80))
        } else {
            Ok(card.answer(apdu))
        }
    });
    assert_eq!(
        stopped_at(&run),
        (KdfStep::SetUserPin, KdfCardState::PinsDefault)
    );
    assert_eq!(run.sent.len(), 6);
    assert_eq!(
        run.sent.last(),
        Some(&verify_apdu(0x83, &hexbytes(SPEC_88)))
    );
    let rec = journal.load(&card.aid()).unwrap();
    assert_eq!(
        (rec.pins, rec.user_pin_set, rec.admin_pin_set),
        (Some(PinBehavior::Reset), false, false)
    );
    assert_eq!(card.admin_failures, 0);
}

#[test]
fn a_card_without_a_stored_setting_turns_on() {
    // GET F9 answers 6A88: off, and the record's old value is empty.
    let mut card = ModelCard {
        f9: Vec::new(),
        ..ModelCard::nitrokey()
    };
    let mut journal = MemJournal::default();
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        run.sent[..2],
        [verify_apdu(0x81, USER), verify_apdu(0x83, ADMIN)]
    );
    assert_eq!(run.result.unwrap().pins, PinBehavior::Kept);
    assert_eq!(journal.history[0].old, b"");
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));
}

// --- finishing an interrupted change ---------------------------------------

/// A card an interrupted "on" (to [`spec_do`]) left at `progress`, and
/// the record it left: a reset-kind card (Token2) or a kept-kind one
/// (Nitrokey, with a reset code), holding the PINs that progress implies.
fn interrupted(reset_kind: bool, progress: Progress) -> (ModelCard, KdfJournalRecord) {
    let (_, user_set, admin_set) = progress;
    let mut card = if reset_kind {
        ModelCard::token2()
    } else {
        ModelCard {
            rc: Some(b"resetcode".to_vec()),
            tries_rc: MODEL_MAX_TRIES,
            ..ModelCard::nitrokey()
        }
    };
    let kdf = pgp::parse_kdf(&spec_do()).unwrap();
    card.f9 = spec_do();
    if reset_kind {
        card.pw1 = kdf.derive(pgp::PinRole::User, DEFAULT_USER).to_vec();
        card.pw3 = kdf.derive(pgp::PinRole::Admin, DEFAULT_ADMIN).to_vec();
        card.rc = None;
    }
    if user_set {
        card.pw1 = hexbytes(U);
    }
    if admin_set {
        card.pw3 = hexbytes(A);
    }
    let (pins, user_pin_set, admin_pin_set) = progress;
    let rec = KdfJournalRecord {
        pins,
        user_pin_set,
        admin_pin_set,
        ..on_record(&card)
    };
    (card, rec)
}

/// Every point an interrupted run can leave a record at, per card kind.
fn progress_points(reset_kind: bool) -> [Progress; 4] {
    let kind = Some(if reset_kind {
        PinBehavior::Reset
    } else {
        PinBehavior::Kept
    });
    [
        (None, false, false),
        (kind, false, false),
        (kind, true, false),
        (kind, true, true),
    ]
}

/// Finish the change `rec` records on `card`, through `exchange`, with
/// the PINs `user` and `admin` typed.
fn finish_through(
    card: &mut ModelCard,
    rec: KdfJournalRecord,
    (user, admin): (&[u8], &[u8]),
    exchange: Exchange,
) -> (Run, MemJournal) {
    let mut journal = MemJournal::holding(rec);
    let run = run_through(
        card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        None,
        (user, admin),
        exchange,
    );
    (run, journal)
}

/// [`finish_through`] with [`USER`] and [`ADMIN`] on a card that answers.
fn finish(card: &mut ModelCard, rec: KdfJournalRecord) -> (Run, MemJournal) {
    finish_through(card, rec, (USER, ADMIN), &mut |card, apdu| {
        Ok(card.answer(apdu))
    })
}

#[test]
fn finishing_after_the_write_probes_and_sets_the_pins() {
    let (mut card, rec) = interrupted(true, (None, false, false));
    let mut journal = MemJournal::holding(rec.clone());
    let check = check_on(&mut card, &mut journal);
    assert_eq!(check.pending, KdfPending::Finish(rec.clone()));
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::On,
        &spec_do(),
        pgp::parse_kdf(&spec_do()).ok(),
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x81, &hexbytes(SPEC_87)),
            verify_apdu(0x83, &hexbytes(SPEC_88)),
            rrc_apdu(&hexbytes(U)),
            change_admin_apdu(&hexbytes(SPEC_88), &hexbytes(A)),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK; 5]);
    assert!(!run.sent.iter().any(|a| is_put_f9(a)));
    assert_eq!(
        run.result.unwrap(),
        KdfSwitchDone {
            target: KdfTarget::On,
            pins: PinBehavior::Reset,
            finished_earlier_change: true,
            tested: true,
            has_reset_code: false,
        }
    );
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));
    assert_eq!(card.admin_failures, 0);
    // Progress saved after each step, then the record dropped.
    assert_eq!(
        journal.history,
        progress(&rec, PinBehavior::Reset)[1..].to_vec()
    );
    assert_eq!(journal.cleared, 1);
    assert!(journal.records.is_empty());
}

#[test]
fn finishing_a_kept_card_after_the_user_pin() {
    let (mut card, rec) = interrupted(false, (Some(PinBehavior::Kept), true, false));
    assert_eq!(
        (card.pw1.as_slice(), card.pw3.as_slice()),
        (&hexbytes(U)[..], ADMIN)
    );
    card.tries_pw1 = 0;
    let mut journal = MemJournal::holding(rec.clone());
    // No probe is needed, so a blocked user PIN doesn't stop it.
    assert_eq!(
        check_on(&mut card, &mut journal).refusal(KdfTarget::On),
        None
    );
    let run = run_on(&mut card, &mut journal, KdfTarget::On, &spec_do(), None);
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x83, b"87654321"),
            change_admin_apdu(b"87654321", &hexbytes(A)),
            hexbytes(CLEAR_RESET_CODE),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK; 4]);
    let done = run.result.unwrap();
    assert_eq!(
        (done.pins, done.finished_earlier_change),
        (PinBehavior::Kept, true)
    );
    assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &hexbytes(A)));
    assert_eq!(card.rc, None);
    assert_eq!(
        journal.history,
        progress(&rec, PinBehavior::Kept)[3..].to_vec()
    );
    assert!(journal.records.is_empty());
}

#[test]
fn finishing_after_the_admin_pin_only_clears_and_confirms() {
    let (mut card, rec) = interrupted(false, (Some(PinBehavior::Kept), true, true));
    let (run, journal) = finish(&mut card, rec);
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x83, &hexbytes(A)),
            hexbytes(CLEAR_RESET_CODE),
            hexbytes(READ_F9),
        ]
    );
    let done = run.result.unwrap();
    assert!(done.finished_earlier_change);
    assert_eq!(card.rc, None);
    assert!(journal.history.is_empty());
    assert!(journal.records.is_empty());
}

#[test]
fn finishing_goes_on_from_each_point_a_run_can_stop_at() {
    let v83 = |pin: &[u8]| verify_apdu(0x83, pin);
    let (spec_88, u, a) = (hexbytes(SPEC_88), hexbytes(U), hexbytes(A));
    let probe = verify_apdu(0x81, &hexbytes(SPEC_87));
    let rrc = rrc_apdu(&u);
    let d3 = hexbytes(CLEAR_RESET_CODE);
    let read = hexbytes(READ_F9);
    let reset_tail = [change_admin_apdu(&spec_88, &a), read.clone()];
    let kept_tail = [change_admin_apdu(ADMIN, &a), d3.clone(), read.clone()];
    let expected: [Vec<Vec<u8>>; 8] = [
        [
            vec![probe.clone(), v83(&spec_88), rrc.clone()],
            reset_tail.to_vec(),
        ]
        .concat(),
        [vec![v83(&spec_88), rrc.clone()], reset_tail.to_vec()].concat(),
        [vec![v83(&spec_88)], reset_tail.to_vec()].concat(),
        vec![v83(&a), read.clone()],
        [vec![probe, v83(ADMIN), rrc.clone()], kept_tail.to_vec()].concat(),
        [vec![v83(ADMIN), rrc], kept_tail.to_vec()].concat(),
        [vec![v83(ADMIN)], kept_tail.to_vec()].concat(),
        vec![v83(&a), d3, read],
    ];
    let points = [progress_points(true), progress_points(false)].concat();
    for (i, (point, sent)) in points.into_iter().zip(expected).enumerate() {
        let reset_kind = i < 4;
        let (mut card, rec) = interrupted(reset_kind, point);
        let (run, journal) = finish(&mut card, rec.clone());
        assert_eq!(run.sent, sent, "row {i}");
        let done = run.result.unwrap();
        let kind = if reset_kind {
            PinBehavior::Reset
        } else {
            PinBehavior::Kept
        };
        assert_eq!(
            (done.pins, done.finished_earlier_change),
            (kind, true),
            "row {i}"
        );
        assert_eq!((&card.pw1, &card.pw3), (&u, &a), "row {i}");
        assert_eq!(card.rc, None, "row {i}");
        assert_eq!(card.admin_failures, 0, "row {i}");
        let steps_done = [rec.pins.is_some(), rec.user_pin_set, rec.admin_pin_set]
            .iter()
            .filter(|d| **d)
            .count();
        assert_eq!(
            journal.history,
            progress(&rec, kind)[steps_done + 1..].to_vec(),
            "row {i}"
        );
        assert_eq!(journal.ops.last(), Some(&"clear"), "row {i}");
        assert!(journal.records.is_empty(), "row {i}");
    }
}

#[test]
fn a_finish_run_stopped_on_the_host_says_what_the_record_says() {
    use KdfCardState as S;
    // Nothing is sent this run, so the card is where the record left it,
    // not "unchanged".
    // A record with the user PIN set and the admin PIN not doesn't say
    // which form the admin PIN is in.
    let states = [
        S::NotSetBack,
        S::PinsDefault,
        S::AdminFormUnknown,
        S::NotReadBack,
        S::NotSetBack,
        S::PinsOldForm,
        S::AdminFormUnknown,
        S::ResetCodeLeft,
    ];
    let points = [progress_points(true), progress_points(false)].concat();
    for (i, (point, state)) in points.into_iter().zip(states).enumerate() {
        let (mut card, rec) = interrupted(i < 4, point);
        let (run, mut journal) = finish_through(
            &mut card,
            rec.clone(),
            (USER, b"1234567"),
            &mut |card, apdu| Ok(card.answer(apdu)),
        );
        assert_eq!(stopped_at(&run), (KdfStep::CheckAdminPin, state), "row {i}");
        assert!(run.sent.is_empty(), "row {i}");
        assert!(state.changed(), "row {i}");
        assert_eq!(state.can_finish(), state != S::AdminFormUnknown, "row {i}");
        assert_eq!(journal.load(&rec.aid), Some(rec), "row {i}");
        assert!(journal.ops.is_empty(), "row {i}");
    }
}

#[test]
fn each_stop_on_a_finish_run_says_where_the_card_is() {
    use KdfCardState as S;
    type Hit = fn(&[u8]) -> bool;
    let probe: Hit = |a| a == verify_apdu(0x81, &hexbytes(SPEC_87));
    let v83: Hit = |a| a.starts_with(&hexbytes("00200083"));
    let rrc: Hit = |a| a.starts_with(&hexbytes("002C0281"));
    let crd: Hit = |a| a.starts_with(&hexbytes("00240083"));
    let d3: Hit = |a| a == hexbytes(CLEAR_RESET_CODE);
    let read: Hit = is_read_f9;
    let reset = Some(PinBehavior::Reset);
    let kept = Some(PinBehavior::Kept);
    let lost = Fault::AnswerLost;
    let other_status = Fault::Status(0x6A80);
    let user_set = |admin_default| S::UserPinSet { admin_default };
    // The card kind, the record's progress, the APDU that fails and how,
    // where that leaves the card and the record's progress after.
    let rows: [(bool, Progress, Hit, Fault, S, Progress); 18] = [
        // A reset-kind card (Token2).
        (
            true,
            (None, false, false),
            probe,
            lost,
            S::NotSetBack,
            (None, false, false),
        ),
        (
            true,
            (None, false, false),
            probe,
            Fault::Status(0x6A80),
            S::Unexpected,
            (None, false, false),
        ),
        (
            true,
            (reset, false, false),
            v83,
            other_status,
            S::PinsDefault,
            (reset, false, false),
        ),
        (
            true,
            (reset, false, false),
            v83,
            Fault::NotSent,
            S::PinsDefault,
            (reset, false, false),
        ),
        // Admin rights were just given: a 6982 isn't retried.
        (
            true,
            (reset, false, false),
            rrc,
            Fault::Status(0x6982),
            S::PinsDefault,
            (reset, false, false),
        ),
        (
            true,
            (reset, false, false),
            rrc,
            lost,
            S::NoAnswer,
            (reset, false, false),
        ),
        // The first VERIFY 83 doesn't answer about the PIN: the record
        // alone says where the card is, without the admin PIN's form.
        (
            true,
            (reset, true, false),
            v83,
            other_status,
            S::AdminFormUnknown,
            (reset, true, false),
        ),
        (
            true,
            (reset, true, false),
            crd,
            other_status,
            user_set(true),
            (reset, true, false),
        ),
        (
            true,
            (reset, true, false),
            crd,
            lost,
            S::NoAnswer,
            (reset, true, false),
        ),
        (
            true,
            (reset, true, true),
            v83,
            other_status,
            S::NotReadBack,
            (reset, true, true),
        ),
        (
            true,
            (reset, true, true),
            read,
            Fault::Status(0x6F00),
            S::NotReadBack,
            (reset, true, true),
        ),
        // A kept-kind card (Nitrokey, with a reset code).
        (
            false,
            (None, false, false),
            probe,
            lost,
            S::NotSetBack,
            (None, false, false),
        ),
        (
            false,
            (kept, false, false),
            v83,
            other_status,
            S::PinsOldForm,
            (kept, false, false),
        ),
        (
            false,
            (kept, false, false),
            rrc,
            Fault::NotSent,
            S::NoAnswer,
            (kept, false, false),
        ),
        (
            false,
            (kept, true, false),
            v83,
            Fault::NotSent,
            S::AdminFormUnknown,
            (kept, true, false),
        ),
        (
            false,
            (kept, true, false),
            crd,
            other_status,
            user_set(false),
            (kept, true, false),
        ),
        (
            false,
            (kept, true, true),
            v83,
            other_status,
            S::ResetCodeLeft,
            (kept, true, true),
        ),
        (
            false,
            (kept, true, true),
            d3,
            lost,
            S::ResetCodeLeft,
            (kept, true, true),
        ),
    ];
    for (i, (reset_kind, point, hit, fault, state, after)) in rows.into_iter().enumerate() {
        let (mut card, rec) = interrupted(reset_kind, point);
        let (run, mut journal) =
            finish_through(&mut card, rec, (USER, ADMIN), &mut faulting(hit, fault));
        assert_eq!(stopped_at(&run).1, state, "row {i}");
        assert!(
            hit(run.sent.last().unwrap()),
            "row {i}: nothing after the failure"
        );
        assert!(!run.sent.iter().any(|a| is_put_f9(a)), "row {i}");
        assert_eq!(flags(&mut journal, &card), Some(after), "row {i}");
        assert_eq!(journal.cleared, 0, "row {i}");
        assert_eq!(card.admin_failures, 0, "row {i}");
        assert_eq!(
            state.can_finish(),
            !matches!(state, S::Unexpected | S::AdminFormUnknown),
            "row {i}"
        );
    }
}

#[test]
fn a_mistyped_admin_pin_on_a_finish_run_says_where_the_record_left_the_card() {
    use KdfCardState as S;
    // A finish run checks the typed admin PIN for the first time at its
    // first VERIFY 83, so a refusal there is a typo, not a strange card:
    // one admin try, nothing more, the PIN-rejected cause, and the state
    // the record describes, so running again finishes.
    let wrong = b"11111111".as_slice();
    let new_form = pgp::parse_kdf(&spec_do())
        .unwrap()
        .derive(pgp::PinRole::Admin, wrong)
        .to_vec();
    let kept = Some(PinBehavior::Kept);
    let reset = Some(PinBehavior::Reset);
    // The card kind, the record's progress, the VERIFY sent, where the
    // card is, and the record's progress after (the probe's is saved).
    let cases: [(bool, Progress, Vec<u8>, S, Progress); 4] = [
        (
            false,
            (None, false, false),
            verify_apdu(0x83, wrong),
            S::PinsOldForm,
            (kept, false, false),
        ),
        (
            false,
            (kept, false, false),
            verify_apdu(0x83, wrong),
            S::PinsOldForm,
            (kept, false, false),
        ),
        // (kept, true, false): the admin PIN's form is unknown there, see
        // `finishing_when_the_admin_pins_form_is_unknown`.
        (
            false,
            (kept, true, true),
            verify_apdu(0x83, &new_form),
            S::ResetCodeLeft,
            (kept, true, true),
        ),
        (
            true,
            (reset, true, true),
            verify_apdu(0x83, &new_form),
            S::NotReadBack,
            (reset, true, true),
        ),
    ];
    for (i, (reset_kind, point, last, state, after)) in cases.into_iter().enumerate() {
        let (mut card, rec) = interrupted(reset_kind, point);
        let (run, mut journal) =
            finish_through(&mut card, rec, (USER, wrong), &mut |card, apdu| {
                Ok(card.answer(apdu))
            });
        assert_eq!(stopped_at(&run).1, state, "case {i}");
        assert!(state.can_finish(), "case {i}");
        assert!(
            matches!(
                cause_of(&run),
                TransportError::OpenPgpPinRejected {
                    tries_remaining: Some(2)
                }
            ),
            "case {i}"
        );
        assert_eq!(run.sent.last(), Some(&last), "case {i}");
        assert_eq!(
            run.sent.iter().filter(|a| a[3] == 0x83).count(),
            1,
            "case {i}"
        );
        assert_eq!(card.admin_failures, 1, "case {i}");
        assert_eq!(flags(&mut journal, &card), Some(after), "case {i}");
        assert_eq!(journal.cleared, 0, "case {i}");
        // The message names the rejected PIN and where the card is.
        let message = run.result.unwrap_err().to_string();
        assert!(
            message.contains("PIN rejected; 2 attempt(s) remaining"),
            "case {i}: {message}"
        );
        assert!(
            message.ends_with(&state.sentence(KdfTarget::On)),
            "case {i}: {message}"
        );
    }
}

#[test]
fn a_refused_default_admin_pin_on_a_finish_run_is_unexpected() {
    // On a card that reset its PINs, the first VERIFY 83 before the admin
    // PIN is set sends the default, not a typed PIN: a refusal means the
    // card holds PINs a known kind wouldn't. One admin try, then stop.
    let reset = Some(PinBehavior::Reset);
    // (reset, true, false) isn't one: the record may have lost its "admin
    // PIN set" flag, see `finishing_when_the_admin_pins_form_is_unknown`.
    for (i, point) in [(None, false, false), (reset, false, false)]
        .into_iter()
        .enumerate()
    {
        let (mut card, rec) = interrupted(true, point);
        card.pw3 = hexbytes(A);
        let (run, mut journal) =
            finish_through(&mut card, rec.clone(), (USER, ADMIN), &mut |card, apdu| {
                Ok(card.answer(apdu))
            });
        assert_eq!(stopped_at(&run).1, KdfCardState::Unexpected, "case {i}");
        assert!(
            matches!(
                cause_of(&run),
                TransportError::OpenPgpPinRejected {
                    tries_remaining: Some(2)
                }
            ),
            "case {i}"
        );
        assert_eq!(
            run.sent.last(),
            Some(&verify_apdu(0x83, &hexbytes(SPEC_88))),
            "case {i}"
        );
        assert_eq!(card.admin_failures, 1, "case {i}");
        let pins_after = rec.pins.or(reset);
        assert_eq!(
            flags(&mut journal, &card),
            Some((pins_after, rec.user_pin_set, rec.admin_pin_set)),
            "case {i}"
        );
    }
}

#[test]
fn a_stale_record_is_dropped_and_the_run_starts_fresh() {
    // The record's change ("off") never reached the card, which still
    // holds the record's old value: dropped before anything new is saved,
    // and the run writes the setting.
    let mut card = ModelCard::nitrokey().with_kdf(&spec_do(), USER, ADMIN);
    let rec = KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::Off,
        old: spec_do(),
        new: pgp::KDF_OFF_VALUE.to_vec(),
        pins: Some(PinBehavior::Kept),
        user_pin_set: true,
        admin_pin_set: false,
    };
    let mut journal = MemJournal::holding(rec);
    assert_eq!(check_on(&mut card, &mut journal).pending, KdfPending::Stale);
    let mut fill = |_: &mut [u8]| -> Result<(), TransportError> { panic!("no salts needed") };
    let done = switch_on(&mut card, &mut journal, KdfTarget::Off, &mut fill, None).unwrap();
    assert!(!done.finished_earlier_change);
    assert_eq!(journal.ops.first(), Some(&"clear"));
    assert_eq!(journal.ops.iter().filter(|o| **o == "clear").count(), 2);
    assert_eq!(journal.cleared, 2);
    assert!(card.sent.contains(&put_f9_apdu(&pgp::KDF_OFF_VALUE)));
    assert_eq!(journal.history[0].pins, None);
    assert_eq!((card.pw1.as_slice(), card.pw3.as_slice()), (USER, ADMIN));
}

#[test]
fn finishing_a_change_to_off_checks_the_admin_pin_in_the_records_old_form() {
    // The card already holds "off"; its PINs are still in the record's
    // old "on" form, under that value's own salts (not the spec
    // example's, and not as typed, which the card's setting implies).
    let old_value = other_on_value();
    let old = pgp::parse_kdf(&old_value).unwrap();
    let held_admin = old.derive(pgp::PinRole::Admin, ADMIN).to_vec();
    let mut card = ModelCard {
        rc: Some(b"resetcode".to_vec()),
        tries_rc: MODEL_MAX_TRIES,
        ..ModelCard::nitrokey()
    };
    card.pw1 = old.derive(pgp::PinRole::User, USER).to_vec();
    card.pw3 = held_admin.clone();
    let rec = KdfJournalRecord {
        aid: card.aid(),
        target: KdfTarget::Off,
        old: old_value,
        new: pgp::KDF_OFF_VALUE.to_vec(),
        pins: Some(PinBehavior::Kept),
        user_pin_set: false,
        admin_pin_set: false,
    };
    let mut journal = MemJournal::holding(rec.clone());
    assert_eq!(
        check_on(&mut card, &mut journal).pending,
        KdfPending::Finish(rec)
    );
    let run = run_on(
        &mut card,
        &mut journal,
        KdfTarget::Off,
        &pgp::KDF_OFF_VALUE,
        None,
    );
    assert_eq!(
        run.sent,
        [
            verify_apdu(0x83, &held_admin),
            rrc_apdu(USER),
            change_admin_apdu(&held_admin, ADMIN),
            hexbytes(CLEAR_RESET_CODE),
            hexbytes(READ_F9),
        ]
    );
    assert_eq!(run.sws, [OK; 5]);
    let done = run.result.unwrap();
    assert_eq!(
        (done.target, done.pins, done.finished_earlier_change),
        (KdfTarget::Off, PinBehavior::Kept, true)
    );
    assert_eq!((card.pw1.as_slice(), card.pw3.as_slice()), (USER, ADMIN));
    assert_eq!(card.rc, None);
    assert_eq!(card.admin_failures, 0);
    assert!(journal.records.is_empty());
}

#[test]
fn the_first_admin_check_on_a_finish_run_tells_a_typo_from_a_blocked_pin() {
    use KdfCardState as S;
    // A typo leaves tries (the check refuses with fewer than two); a card
    // may refuse one with 6982 and no count. A first check of the typed
    // admin PIN that finds it blocked, or with no tries left, isn't a
    // typo: nothing to finish by running again.
    let kept = Some(PinBehavior::Kept);
    let reset = Some(PinBehavior::Reset);
    let v83: fn(&[u8]) -> bool = |a| a.starts_with(&hexbytes("00200083"));
    let rows: [(bool, Progress, u16, S); 8] = [
        (false, (kept, false, false), 0x6983, S::Unexpected),
        (false, (kept, true, false), 0x6983, S::Unexpected),
        (false, (kept, true, true), 0x6983, S::Unexpected),
        (false, (kept, false, false), 0x63C0, S::Unexpected),
        (false, (kept, false, false), 0x6982, S::PinsOldForm),
        // With the user PIN set, the admin PIN's form is unknown: a typo
        // there gets one more VERIFY, in the new form, which the card
        // (still holding the old one) refuses.
        (false, (kept, true, false), 0x6982, S::AdminFormUnknown),
        (false, (kept, true, true), 0x6982, S::ResetCodeLeft),
        (true, (reset, true, true), 0x6982, S::NotReadBack),
    ];
    for (i, (reset_kind, point, sw, expected)) in rows.into_iter().enumerate() {
        let (mut card, rec) = interrupted(reset_kind, point);
        let (run, mut journal) = finish_through(
            &mut card,
            rec.clone(),
            (USER, ADMIN),
            &mut faulting(v83, Fault::Status(sw)),
        );
        let state = stopped_at(&run).1;
        assert_eq!(state, expected, "row {i}");
        assert_eq!(
            state.can_finish(),
            !matches!(expected, S::Unexpected | S::AdminFormUnknown),
            "row {i}"
        );
        assert!(
            matches!(cause_of(&run), TransportError::OpenPgpPinRejected { .. }),
            "row {i}"
        );
        assert!(v83(run.sent.last().unwrap()), "row {i}");
        let sends = if expected == S::AdminFormUnknown {
            2
        } else {
            1
        };
        assert_eq!(run.sent.len(), sends, "row {i}");
        assert_eq!(
            flags(&mut journal, &card),
            Some((rec.pins, rec.user_pin_set, rec.admin_pin_set)),
            "row {i}"
        );
        assert_eq!(journal.cleared, 0, "row {i}");
    }
}

#[test]
fn finishing_when_the_admin_pins_form_is_unknown() {
    use KdfCardState as S;
    // A record with the user PIN set and the admin PIN not: CHANGE
    // REFERENCE DATA may have run anyway (its answer, or the save after
    // it, lost). The expected form goes first; a typo answer with at
    // least 2 tries left gets one VERIFY of the typed PIN in the new
    // form. Verified: the admin PIN is set, so no CHANGE REFERENCE DATA.
    // Refused, or too few tries for it: stop, without claiming a form.
    let kdf = pgp::parse_kdf(&spec_do()).unwrap();
    let wrong = b"11111111".as_slice();
    let wrong_new = kdf.derive(pgp::PinRole::Admin, wrong).to_vec();
    let (spec_88, a) = (hexbytes(SPEC_88), hexbytes(A));
    let v83 = |pin: &[u8]| verify_apdu(0x83, pin);
    for reset_kind in [false, true] {
        let kind = if reset_kind {
            PinBehavior::Reset
        } else {
            PinBehavior::Kept
        };
        // What the card is sent first: the admin PIN as the record says
        // the card holds it.
        let (expected_form, wrong_expected) = if reset_kind {
            (spec_88.clone(), spec_88.clone())
        } else {
            (ADMIN.to_vec(), wrong.to_vec())
        };

        // (i) CHANGE REFERENCE DATA ran earlier: the new form verifies.
        let (mut card, rec) = interrupted(reset_kind, (Some(kind), true, false));
        card.pw3 = a.clone();
        let (run, journal) = finish(&mut card, rec.clone());
        let mut tail = vec![hexbytes(READ_F9)];
        if !reset_kind {
            tail.insert(0, hexbytes(CLEAR_RESET_CODE));
        }
        assert_eq!(
            run.sent,
            [vec![v83(&expected_form), v83(&a)], tail.clone()].concat(),
            "{kind:?} (i)"
        );
        assert_eq!(
            run.sws,
            [vec![0x63C2, OK], vec![OK; tail.len()]].concat(),
            "{kind:?} (i)"
        );
        assert!(!run
            .sent
            .iter()
            .any(|x| x.starts_with(&hexbytes("00240083"))));
        let done = run.result.unwrap();
        assert_eq!(
            (done.pins, done.finished_earlier_change),
            (kind, true),
            "{kind:?} (i)"
        );
        assert_eq!((&card.pw1, &card.pw3), (&hexbytes(U), &a), "{kind:?} (i)");
        assert_eq!(card.rc, None, "{kind:?} (i)");
        assert_eq!(card.admin_failures, 1, "{kind:?} (i)");
        assert_eq!(
            journal.history,
            progress(&rec, kind)[3..].to_vec(),
            "{kind:?} (i)"
        );
        assert!(journal.records.is_empty(), "{kind:?} (i)");

        // (ii) A genuine typo with 3 tries: two VERIFYs, then stop.
        let (mut card, rec) = interrupted(reset_kind, (Some(kind), true, false));
        if reset_kind {
            // The earlier run set the admin PIN; the one typed now is wrong.
            card.pw3 = a.clone();
        }
        let (run, mut journal) =
            finish_through(&mut card, rec.clone(), (USER, wrong), &mut |card, apdu| {
                Ok(card.answer(apdu))
            });
        assert_eq!(
            stopped_at(&run),
            (KdfStep::SetAdminPin, S::AdminFormUnknown),
            "{kind:?} (ii)"
        );
        assert_eq!(
            run.sent,
            [v83(&wrong_expected), v83(&wrong_new)],
            "{kind:?} (ii)"
        );
        assert_eq!(run.sws, [0x63C2, 0x63C1], "{kind:?} (ii)");
        assert!(matches!(
            cause_of(&run),
            TransportError::OpenPgpPinRejected {
                tries_remaining: Some(1)
            }
        ));
        assert_eq!(card.admin_failures, 2, "{kind:?} (ii)");
        assert_eq!(
            flags(&mut journal, &card),
            Some((Some(kind), true, false)),
            "{kind:?} (ii)"
        );
        assert_eq!(journal.cleared, 0, "{kind:?} (ii)");
        let message = run.result.unwrap_err().to_string();
        assert!(
            message.ends_with(
                "KDF is now on and your user PIN is set; keyroost couldn't tell which form the \
                 admin PIN is in."
            ),
            "{message}"
        );
        // The next check, with 1 try left, says the same, never "still
        // the default" or "in the old form".
        let next = check_on(&mut card, &mut journal);
        assert_eq!(
            next.refusal(KdfTarget::On),
            Some(KdfRefusal::FinishAdminTriesLow {
                target: KdfTarget::On,
                state: S::AdminFormUnknown,
                tries: 1,
            }),
            "{kind:?} (ii)"
        );

        // (iii) The same typo with 2 tries at the start: the first refusal
        // leaves 1, too few for a second VERIFY.
        let (mut card, rec) = interrupted(reset_kind, (Some(kind), true, false));
        if reset_kind {
            card.pw3 = a.clone();
        }
        card.tries_pw3 = 2;
        let (run, mut journal) =
            finish_through(&mut card, rec.clone(), (USER, wrong), &mut |card, apdu| {
                Ok(card.answer(apdu))
            });
        assert_eq!(
            stopped_at(&run),
            (KdfStep::SetAdminPin, S::AdminFormUnknown),
            "{kind:?} (iii)"
        );
        assert_eq!(run.sent, [v83(&wrong_expected)], "{kind:?} (iii)");
        assert_eq!(run.sws, [0x63C1], "{kind:?} (iii)");
        assert_eq!(card.admin_failures, 1, "{kind:?} (iii)");
        assert_eq!(
            flags(&mut journal, &card),
            Some((Some(kind), true, false)),
            "{kind:?} (iii)"
        );
    }

    // (iv) The reset kind with 12345678 typed: both forms are the same
    // bytes, so a refused default gets no second VERIFY.
    let (mut card, rec) = interrupted(true, (Some(PinBehavior::Reset), true, false));
    card.pw3 = a.clone();
    let (run, mut journal) =
        finish_through(&mut card, rec, (USER, DEFAULT_ADMIN), &mut |card, apdu| {
            Ok(card.answer(apdu))
        });
    assert_eq!(
        stopped_at(&run),
        (KdfStep::SetAdminPin, S::AdminFormUnknown)
    );
    assert_eq!(run.sent, [v83(&spec_88)]);
    assert_eq!(run.sws, [0x63C2]);
    assert_eq!(card.admin_failures, 1);
    assert_eq!(
        flags(&mut journal, &card),
        Some((Some(PinBehavior::Reset), true, false))
    );

    // The new state: the card changed and the record stays, but running
    // the same command again may not finish it (the admin PIN's form is
    // unknown), so the front ends point to the reset.
    assert!(S::AdminFormUnknown.changed() && !S::AdminFormUnknown.can_finish());
    assert_eq!(
        S::AdminFormUnknown.sentence(KdfTarget::Off),
        "KDF is now off and your user PIN is set; keyroost couldn't tell which form the admin \
         PIN is in."
    );
}
