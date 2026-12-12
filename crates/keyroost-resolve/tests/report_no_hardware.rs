//! The compatibility report for a key that can't be reached. Its own test
//! binary with a single test: it sets `KEYROOST_DEVICE_TEST=none` for the
//! whole process, which would race any other test reading it.

use keyroost_resolve::report::{key_report, ReportHeader};
use keyroost_resolve::{Caps, Device, DeviceKind, Naming};

#[test]
fn key_report_with_no_hardware_still_renders() {
    std::env::set_var("KEYROOST_DEVICE_TEST", "none");
    let mut caps = Caps::default();
    caps.insert(Caps::OATH);
    caps.insert(Caps::PIV);
    let dev = Device {
        id: "row".into(),
        name: Some("my work key".into()),
        vendor: "Vendor".into(),
        model: "Model".into(),
        serial: "1234567890".into(),
        transport: String::new(),
        firmware: String::new(),
        caps,
        unverified: Caps::default(),
        kind: DeviceKind::Key,
        hid_path: None,
        reader: Some("Vendor Model (1234567890) 00 00".into()),
        hid_serial: None,
        former_serial: None,
        naming: Naming::default(),
        smart_card_unlisted: false,
        key_serial: None,
    };
    let text = key_report(
        &dev,
        std::slice::from_ref(&dev),
        &["Vendor Model (1234567890) 00 00".to_string()],
        &ReportHeader {
            program: "keyroostctl",
            version: "0.0.0",
        },
    );
    assert!(
        text.starts_with("keyroost compatibility report\nProgram: keyroostctl 0.0.0\nOS: "),
        "{text}"
    );
    assert!(text.contains("\n\nKey: Vendor Model\n"), "{text}");
    for heading in ["OATH", "PIV"] {
        let block = text
            .split("\n\n")
            .find(|b| b.starts_with(&format!("{heading}\n")))
            .unwrap_or_else(|| panic!("no {heading} block in {text}"));
        assert!(block.contains("(unavailable"), "{block}");
    }
    // Neither the name on this computer nor the full serial.
    assert!(!text.contains("my work key"), "{text}");
    assert!(!text.contains("1234567890"), "{text}");
}
