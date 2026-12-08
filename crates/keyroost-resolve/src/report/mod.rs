//! The paste-able, privacy-safe compatibility report behind `doctor --report`.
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
    collect_key, header_text, key_report, key_section, known_serials, os_description, os_line,
    parse_os_release, parse_windows_ver, run_part, Budget, ReportHeader, SharedReads,
};
pub use redact::{
    home_relative, redact_device_text, sanitize_text, serial_agreement, serials_agree,
    shorten_serial, KnownSerials, SerialAgreement, SerialPart,
};
pub use render::{cose_algorithm_name, fido_info_rows, hid_cap_words, hid_caps_text, render_key};
