//! The paste-able, privacy-safe compatibility report behind `doctor --report`.
//!
//! The CLI and the desktop app both build the report through this module, so
//! the two cannot drift. Everything here is pure: no hardware, no config.

pub mod redact;

pub use redact::{
    home_relative, redact_device_text, sanitize_text, serial_agreement, serials_agree,
    shorten_serial, KnownSerials, SerialAgreement, SerialPart,
};
