//! The paste-able compatibility report behind `doctor --report`. It leaves
//! out names, accounts, passkeys and certificate details, and shortens
//! serial numbers.
//!
//! The CLI and the desktop app both build the report through this module, so
//! the two cannot drift. Everything but `collect` is pure: no hardware, no
//! config; `collect` makes only the reads keyroost's `list` and `info`
//! commands already make.

pub mod collect;
pub mod facts;
pub mod redact;
pub mod render;

pub use facts::{
    CanoKeyFacts, FeitianOtpFacts, FidoFacts, KeyFacts, MoltoFacts, OathFacts, OpenPgpFacts,
    PartOutcome, PgpSlotFacts, PivFacts, PivSlotFacts, ProgFacts, UsbFacts, YubiKeyOtpFacts,
};

pub use collect::{
    collect_key, header_text, key_report, key_section, known_serials, os_description, run_part,
    Budget, ReportHeader, SharedReads,
};
pub use redact::{
    config_file_text, home_relative, redact_device_text, sanitize_text, serial_agreement,
    shorten_serial, KnownSerials, SerialAgreement, SerialPart,
};
pub use render::{cose_algorithm_name, fido_info_rows, hid_cap_words, hid_caps_text, render_key};
