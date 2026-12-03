//! The OpenPGP KDF switch's recovery record, kept as one small JSON file per
//! card in `config_dir()/openpgp-kdf/<AID hex>.json`.
//!
//! The file holds public card data only: the card's AID, the old and new `F9`
//! (KDF setting) bytes, and the progress flags. It never holds a PIN. An
//! interrupted switch reads it on the next run and finishes.

use crate::private_file::{write_private_file, OutMode};
use keyroost_proto::codec::{hex_decode, hex_encode};
use keyroost_transport::{KdfJournal, KdfJournalRecord, KdfTarget, PinBehavior};
use serde::{Deserialize, Serialize};
use std::io::{Error, ErrorKind};
use std::path::PathBuf;

const VERSION: u32 = 1;

/// The on-disk shape; kept apart from the transport types.
#[derive(Serialize, Deserialize)]
struct FileRecord {
    version: u32,
    aid: String,
    target: String,
    old: String,
    new: String,
    pins: Option<String>,
    user_pin_set: bool,
    admin_pin_set: bool,
}

fn to_file(r: &KdfJournalRecord) -> FileRecord {
    FileRecord {
        version: VERSION,
        aid: hex_encode(&r.aid),
        target: match r.target {
            KdfTarget::On => "on",
            KdfTarget::Off => "off",
        }
        .to_string(),
        old: hex_encode(&r.old),
        new: hex_encode(&r.new),
        pins: r.pins.map(|p| {
            match p {
                PinBehavior::Reset => "reset",
                PinBehavior::Kept => "kept",
            }
            .to_string()
        }),
        user_pin_set: r.user_pin_set,
        admin_pin_set: r.admin_pin_set,
    }
}

fn from_file(f: FileRecord) -> Option<KdfJournalRecord> {
    if f.version != VERSION {
        return None;
    }
    let target = match f.target.as_str() {
        "on" => KdfTarget::On,
        "off" => KdfTarget::Off,
        _ => return None,
    };
    let pins = match f.pins.as_deref() {
        None => None,
        Some("reset") => Some(PinBehavior::Reset),
        Some("kept") => Some(PinBehavior::Kept),
        Some(_) => return None,
    };
    Some(KdfJournalRecord {
        aid: hex_decode(&f.aid).ok()?,
        target,
        old: hex_decode(&f.old).ok()?,
        new: hex_decode(&f.new).ok()?,
        pins,
        user_pin_set: f.user_pin_set,
        admin_pin_set: f.admin_pin_set,
    })
}

/// A [`KdfJournal`] kept in files, one per card.
#[derive(Debug)]
pub struct FileJournal {
    dir: Option<PathBuf>,
}

impl FileJournal {
    /// A journal keeping its files in `dir`.
    pub fn in_dir(dir: PathBuf) -> Self {
        Self { dir: Some(dir) }
    }

    /// The journal in the config directory (`openpgp-kdf`); keeps nothing when
    /// there is no config directory.
    pub fn open_default() -> Self {
        Self {
            dir: keyroost_keyring::config_dir().map(|d| d.join("openpgp-kdf")),
        }
    }

    /// The file for the card with this AID.
    pub fn path_for(&self, aid: &[u8]) -> Option<PathBuf> {
        self.dir
            .as_ref()
            .map(|d| d.join(format!("{}.json", hex_encode(aid))))
    }

    /// Drop the record of the card with this AID after a factory reset of
    /// its OpenPGP applet. The reset sets the card's KDF setting and PINs
    /// back to its defaults, so a record left behind would read as an
    /// unfinished change on the next KDF run. Best effort: the warning to
    /// show when the file couldn't be removed (the reset itself went
    /// through), else `None`.
    pub fn forget_after_reset(&mut self, aid: &[u8]) -> Option<String> {
        self.clear(aid).err().map(|e| {
            let file = self
                .path_for(aid)
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            format!(
                "the OpenPGP applet was reset, but keyroost couldn't remove its KDF recovery \
                 file {file} ({e}); remove it before turning KDF on or off on this card"
            )
        })
    }
}

impl KdfJournal for FileJournal {
    fn load(&mut self, aid: &[u8]) -> Option<KdfJournalRecord> {
        let bytes = std::fs::read(self.path_for(aid)?).ok()?;
        let file: FileRecord = serde_json::from_slice(&bytes).ok()?;
        let record = from_file(file)?;
        (record.aid == aid).then_some(record)
    }

    fn save(&mut self, record: &KdfJournalRecord) -> std::io::Result<()> {
        let path = self.path_for(&record.aid).ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                "no config directory to keep the recovery file in",
            )
        })?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_vec(&to_file(record)).map_err(Error::other)?;
        write_private_file(&path, &json, OutMode::Replace)
    }

    fn clear(&mut self, aid: &[u8]) -> std::io::Result<()> {
        let Some(path) = self.path_for(aid) else {
            return Ok(());
        };
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AID: [u8; 16] = [
        0xd2, 0x76, 0x00, 0x01, 0x24, 0x01, 0x03, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00,
    ];

    fn dir(case: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "keyroost-kdf-journal-{}-{case}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn record(aid: &[u8]) -> KdfJournalRecord {
        KdfJournalRecord {
            aid: aid.to_vec(),
            target: KdfTarget::On,
            old: vec![0x81, 0x01, 0x00],
            new: vec![0x81, 0x01, 0x03, 0x82, 0x01, 0x08],
            pins: None,
            user_pin_set: false,
            admin_pin_set: true,
        }
    }

    #[test]
    fn a_record_round_trips_through_its_file() {
        let d = dir("roundtrip");
        let mut j = FileJournal::in_dir(d.clone());
        let r = record(&AID);
        j.save(&r).unwrap();
        let path = j.path_for(&AID).unwrap();
        assert!(path
            .to_string_lossy()
            .ends_with("d2760001240103040006000000010000.json"));
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"target\":\"on\""), "{text}");
        assert!(text.contains("\"pins\":null"), "{text}");
        assert_eq!(j.load(&AID), Some(r));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        j.clear(&AID).unwrap();
        assert!(!path.exists());
        assert_eq!(j.load(&AID), None);
        j.clear(&AID).unwrap();
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn another_cards_record_is_not_loaded() {
        let d = dir("other");
        let mut j = FileJournal::in_dir(d.clone());
        j.save(&record(&AID)).unwrap();
        assert_eq!(j.load(&[1, 2, 3]), None);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_damaged_file_reads_as_no_record() {
        let d = dir("damaged");
        std::fs::create_dir_all(&d).unwrap();
        let mut j = FileJournal::in_dir(d.clone());
        let path = j.path_for(&AID).unwrap();
        std::fs::write(&path, "{").unwrap();
        assert_eq!(j.load(&AID), None);
        let r = record(&AID);
        j.save(&r).unwrap();
        assert_eq!(j.load(&AID), Some(r));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn an_unknown_version_or_bad_hex_reads_as_no_record() {
        let d = dir("fields");
        std::fs::create_dir_all(&d).unwrap();
        let mut j = FileJournal::in_dir(d.clone());
        let path = j.path_for(&AID).unwrap();
        let good = std::fs::read_to_string({
            j.save(&record(&AID)).unwrap();
            &path
        })
        .unwrap();
        assert!(good.contains("\"version\":1") && good.contains("\"old\":\"810100\""));
        std::fs::write(&path, good.replace("\"version\":1", "\"version\":2")).unwrap();
        assert_eq!(j.load(&AID), None);
        std::fs::write(&path, good.replace("\"old\":\"810100\"", "\"old\":\"zz\"")).unwrap();
        assert_eq!(j.load(&AID), None);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn a_reset_card_forgets_its_record() {
        let d = dir("forget");
        let mut j = FileJournal::in_dir(d.clone());
        j.save(&record(&AID)).unwrap();
        j.save(&record(&[1, 2, 3])).unwrap();
        assert_eq!(j.forget_after_reset(&AID), None);
        assert_eq!(j.load(&AID), None);
        // Another card's record stays.
        assert!(j.load(&[1, 2, 3]).is_some());
        // No record: nothing to say.
        assert_eq!(j.forget_after_reset(&AID), None);
        // A file that can't be removed is a warning, never an error.
        std::fs::create_dir_all(j.path_for(&AID).unwrap()).unwrap();
        let warning = j.forget_after_reset(&AID).unwrap();
        assert!(
            warning.starts_with(
                "the OpenPGP applet was reset, but keyroost couldn't remove its KDF recovery \
                 file "
            ),
            "{warning}"
        );
        assert!(
            warning.ends_with("; remove it before turning KDF on or off on this card"),
            "{warning}"
        );
        // No config directory: nothing kept, nothing to remove.
        assert_eq!(FileJournal { dir: None }.forget_after_reset(&AID), None);
        assert!(format!("{j:?}").contains("FileJournal"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn no_config_dir_keeps_no_record() {
        let mut j = FileJournal { dir: None };
        assert_eq!(j.load(&AID), None);
        let e = j.save(&record(&AID)).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::NotFound);
        assert_eq!(
            e.to_string(),
            "no config directory to keep the recovery file in"
        );
    }

    #[test]
    fn the_default_location_is_the_isolated_config_dir() {
        let p = FileJournal::open_default().path_for(&AID).unwrap();
        assert!(p.starts_with(keyroost_keyring::config_dir().unwrap().join("openpgp-kdf")));
        assert!(p.starts_with(std::env::temp_dir()));
    }
}
