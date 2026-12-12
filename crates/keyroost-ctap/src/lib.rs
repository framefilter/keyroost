//! CTAP HID transport and CTAP2 command layer.
//!
//! Phase 1 of extending keyroost toward FIDO2/U2F support. This crate sits
//! above [`keyroost_hid`]: HID enumeration finds candidates, this crate opens
//! a CTAP HID channel and issues CTAP2 commands.
//!
//! No external dependencies (per CLAUDE.md's vendor-over-depend rule):
//! - [`cbor`] is a from-scratch canonical-CBOR codec scoped to what CTAP
//!   actually emits and consumes.
//! - [`hid`] frames CTAP HID over a plain `/dev/hidraw*` file handle.
//! - [`cmd`] turns CTAP2 commands into typed Rust calls.
//!
//! Currently Linux-only; cross-platform HID backends are a later phase.

pub mod auth_data;
pub mod bio_enroll;
pub mod cbor;
pub mod client_pin;
pub mod cmd;
pub mod config;
pub mod cred_mgmt;
pub mod device_label;
pub mod get_assertion;
pub mod hid;
pub mod hmac_secret;
pub mod large_blobs;
pub mod make_credential;
pub mod pin;
pub mod ssh_cert;
pub mod transport;
pub mod trustkey;

pub use bio_enroll::{BioEnrollment, CaptureStatus, Enrollment, SensorInfo};
pub use cmd::{get_info, reset, AuthenticatorInfo, CtapError, FingerprintError};
pub use config::Configurator;
pub use hid::{set_trace, CtapHidDevice, InitResponse};
