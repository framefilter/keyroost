//! Serial shortening and redaction for the compatibility report.
//!
//! A report is pasted into public issues, so a full serial never appears in
//! it: only its length, its shape and (for longer serials) the last four
//! characters.

use std::path::{Path, MAIN_SEPARATOR};

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn strip_hex_prefix(s: &str) -> &str {
    s.strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s)
}

/// Describe a serial without revealing it: its shape, length and, from eight
/// characters up, the last four.
pub fn shorten_serial(serial: &str) -> String {
    let s = strip_hex_prefix(serial.trim());
    if s.is_empty() {
        return "(none)".to_string();
    }
    let n = s.chars().count();
    let tail: String = s.chars().skip(n.saturating_sub(4)).collect();
    let (head, tail) = if s.chars().all(|c| c.is_ascii_digit()) {
        (format!("{n} digits"), tail)
    } else if is_hex(s) {
        (format!("hex, {n} chars"), tail.to_ascii_uppercase())
    } else {
        (format!("{n} chars"), tail)
    };
    if n >= 8 {
        format!("{head}, ends …{tail}")
    } else {
        head
    }
}

/// Replace every spoofing character (control, bidi, zero-width, …) with a
/// space, one for one, so column alignment is unaffected.
pub fn sanitize_text(s: &str) -> String {
    s.chars()
        .map(|c| {
            if keyroost_keyring::is_spoofing_char(c) {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// The serials this run knows about, so they can be found inside free text.
#[derive(Default)]
pub struct KnownSerials {
    serials: Vec<String>,
}

impl KnownSerials {
    pub fn new() -> Self {
        Self::default()
    }

    /// Remember a serial. Values shorter than 4 characters are ignored: they
    /// would match unrelated text.
    pub fn add(&mut self, serial: &str) {
        let t = serial.trim();
        if t.chars().count() >= 4 && !self.serials.iter().any(|s| s == t) {
            self.serials.push(t.to_string());
        }
    }

    /// Replace every case-insensitive occurrence of each known serial
    /// (longest first) with its shortened form.
    pub fn redact(&self, text: &str) -> String {
        let mut order: Vec<&String> = self.serials.iter().collect();
        order.sort_by_key(|s| std::cmp::Reverse(s.len()));
        let mut out = text.to_string();
        for serial in order {
            let needle = serial.to_ascii_lowercase();
            let short = shorten_serial(serial);
            let hay = out.to_ascii_lowercase(); // same byte offsets as `out`
            let mut result = String::with_capacity(out.len());
            let mut last = 0;
            while let Some(pos) = hay[last..].find(&needle) {
                let start = last + pos;
                result.push_str(&out[last..start]);
                result.push_str(&short);
                last = start + needle.len();
            }
            result.push_str(&out[last..]);
            out = result;
        }
        out
    }
}

/// Clean text that came from a device (reader names, USB strings, model and
/// vendor text, error messages): flatten control characters, shorten known
/// serials, then shorten any other long hex run that contains a decimal digit.
/// Never use this on FIDO getInfo rows: an AAGUID group would match.
pub fn redact_device_text(text: &str, known: &KnownSerials) -> String {
    let text = known.redact(&sanitize_text(text));
    let mut out = String::with_capacity(text.len());
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if run.len() >= 8
            && run.chars().all(|c| c.is_ascii_hexdigit())
            && run.chars().any(|c| c.is_ascii_digit())
        {
            out.push_str(&shorten_serial(run));
        } else {
            out.push_str(run);
        }
        run.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            run.push(c);
        } else {
            flush(&mut run, &mut out);
            out.push(c);
        }
    }
    flush(&mut run, &mut out);
    out
}

/// `path` without its leading `home`, comparing component by component;
/// `fold_case` ignores letter case, as Windows paths do.
fn strip_home<'p>(path: &'p Path, home: &Path, fold_case: bool) -> Option<&'p Path> {
    if !fold_case {
        return path.strip_prefix(home).ok();
    }
    let mut rest = path.components();
    for h in home.components() {
        let p = rest.next()?;
        let same = p.as_os_str().to_string_lossy().to_lowercase()
            == h.as_os_str().to_string_lossy().to_lowercase();
        if !same {
            return None;
        }
    }
    Some(rest.as_path())
}

fn home_relative_with(path: &Path, home: Option<&Path>, fold_case: bool) -> String {
    if let Some(home) = home.filter(|h| !h.as_os_str().is_empty()) {
        if let Some(rest) = strip_home(path, home, fold_case) {
            return if rest.as_os_str().is_empty() {
                "~".to_string()
            } else {
                format!("~{MAIN_SEPARATOR}{}", rest.display())
            };
        }
    }
    path.display().to_string()
}

/// Show a path relative to the home directory (`~/…`) so a username in it
/// never reaches the report. On Windows the home matches in any letter case.
pub fn home_relative(path: &Path) -> String {
    let var = if cfg!(windows) { "USERPROFILE" } else { "HOME" };
    let home = std::env::var_os(var);
    home_relative_with(path, home.as_deref().map(Path::new), cfg!(windows))
}

/// One serial read from one source (USB descriptor, PIV, OpenPGP, …). Holds a
/// full serial, so it deliberately has no `Debug` or `Display`.
pub struct SerialPart {
    pub label: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SerialAgreement {
    Match,
    Differ,
}

/// Normalize for comparison; the flag says the value is marked as hex (a
/// `0x` prefix or a letter a-f).
fn normalize(s: &str) -> (String, bool) {
    let compact: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    let (body, prefixed) = match lower.strip_prefix("0x") {
        Some(b) => (b, true),
        None => (lower.as_str(), false),
    };
    let stripped = body.trim_start_matches('0');
    let value = if stripped.is_empty() && !body.is_empty() {
        "0".to_string()
    } else {
        stripped.to_string()
    };
    let hexy = prefixed || value.chars().any(|c| matches!(c, 'a'..='f'));
    (value, hexy)
}

/// Do two serials name the same number? Equal ignoring case, spaces and
/// leading zeros; or, when exactly one side is marked hex and the other is
/// all digits, equal as hex versus decimal. Two all-digit strings compare as
/// decimal only.
pub fn serials_agree(a: &str, b: &str) -> bool {
    let (na, ha) = normalize(a);
    let (nb, hb) = normalize(b);
    if na == nb {
        return true;
    }
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    let (hex, dec) = match (ha, hb) {
        (true, false) if digits(&nb) => (&na, &nb),
        (false, true) if digits(&na) => (&nb, &na),
        _ => return false,
    };
    if !is_hex(hex) {
        return false;
    }
    match (u128::from_str_radix(hex, 16), dec.parse::<u128>()) {
        (Ok(h), Ok(d)) => h == d,
        _ => false,
    }
}

/// Compare the serials read from different sources for one key. A value equal
/// to `alias.0` (a device's former serial) counts as `alias.1` (its serial).
/// `None` when fewer than two sources gave one.
pub fn serial_agreement(
    parts: &[SerialPart],
    alias: Option<(&str, &str)>,
) -> Option<SerialAgreement> {
    if parts.len() < 2 {
        return None;
    }
    let values: Vec<&str> = parts
        .iter()
        .map(|p| match alias {
            Some((old, new)) if serials_agree(&p.value, old) => new,
            _ => p.value.as_str(),
        })
        .collect();
    let all = values
        .iter()
        .enumerate()
        .all(|(i, a)| values[i + 1..].iter().all(|b| serials_agree(a, b)));
    Some(if all {
        SerialAgreement::Match
    } else {
        SerialAgreement::Differ
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_decimal() {
        assert_eq!(shorten_serial("123456780018"), "12 digits, ends …0018");
    }
    #[test]
    fn shorten_hex() {
        assert_eq!(
            shorten_serial("a1b2c3d4e5f6245b"),
            "hex, 16 chars, ends …245B"
        );
    }
    #[test]
    fn shorten_hex_prefix() {
        assert_eq!(shorten_serial("0x1A2B3C4D"), "hex, 8 chars, ends …3C4D");
    }
    #[test]
    fn shorten_other() {
        assert_eq!(shorten_serial("TK-2203-77"), "10 chars, ends …3-77");
    }
    #[test]
    fn shorten_short_serials_hide_every_character() {
        assert_eq!(shorten_serial("1234567"), "7 digits");
        assert_eq!(shorten_serial("ab12cd3"), "hex, 7 chars");
        assert_eq!(shorten_serial("1234"), "4 digits");
        assert_eq!(shorten_serial("ab1"), "hex, 3 chars");
        assert_eq!(shorten_serial("x-"), "2 chars");
        assert_eq!(shorten_serial("  "), "(none)");
    }
    #[test]
    fn known_serial_inside_text_is_shortened() {
        let mut k = KnownSerials::new();
        k.add("2203041234567");
        let out = k.redact("Token2 Molto2 (2203041234567) 00 00");
        assert!(!out.contains("2203041234567"));
        assert!(out.contains("13 digits, ends …4567"));
    }
    #[test]
    fn known_serial_match_is_case_insensitive() {
        let mut k = KnownSerials::new();
        k.add("ABCDEF12");
        let out = k.redact("x abcdef12 y");
        assert!(!out.contains("abcdef12"));
        assert!(out.contains("hex, 8 chars, ends …EF12"));
    }
    #[test]
    fn known_serials_shorter_than_four_are_ignored() {
        let mut k = KnownSerials::new();
        k.add(" 123 ");
        assert_eq!(k.redact("a 123 b"), "a 123 b");
    }
    #[test]
    fn unknown_long_hex_run_in_reader_name_is_shortened() {
        let out = redact_device_text(
            "SoloKeys Solo 2 (0A1B2C3D4E5F6071) 00",
            &KnownSerials::new(),
        );
        assert!(!out.contains("0A1B2C3D4E5F6071"));
        assert!(out.contains("hex, 16 chars, ends …6071"));
    }
    #[test]
    fn ordinary_reader_words_survive() {
        let r = "Yubico YubiKey OTP+FIDO+CCID 00 00";
        assert_eq!(redact_device_text(r, &KnownSerials::new()), r);
    }
    #[test]
    fn control_chars_are_flattened() {
        assert!(!redact_device_text("a\x1b[31mb", &KnownSerials::new()).contains('\x1b'));
    }
    #[test]
    fn serials_agree_across_hex_and_decimal() {
        assert!(serials_agree("1A2B3C4D", "439041101"));
        assert!(serials_agree(" 0012 ", "12"));
        assert!(!serials_agree("1234", "1235"));
    }
    #[test]
    fn all_digit_serials_compare_as_decimal_only() {
        assert!(!serials_agree("10", "16"));
        assert!(!serials_agree("16", "10"));
        assert!(serials_agree("0x10", "16"));
    }
    #[test]
    fn agreement_needs_two_parts_and_honors_alias() {
        let p = |l, v: &str| SerialPart {
            label: l,
            value: v.into(),
        };
        assert_eq!(serial_agreement(&[p("USB", "1")], None), None);
        assert_eq!(
            serial_agreement(&[p("USB", "OLD1"), p("PIV", "777")], Some(("OLD1", "777"))),
            Some(SerialAgreement::Match)
        );
        assert_eq!(
            serial_agreement(&[p("USB", "5"), p("PIV", "6")], None),
            Some(SerialAgreement::Differ)
        );
    }
    #[test]
    fn home_relative_ignores_letter_case_where_the_platform_does() {
        // Windows paths ignore letter case: the same home spelled with other
        // capitals is still the home.
        let (home, path) = if cfg!(windows) {
            ("C:\\Users\\Someone", "c:\\users\\SOMEONE\\x\\keys.json")
        } else {
            ("/home/Someone", "/HOME/someone/x/keys.json")
        };
        let (home, path) = (Path::new(home), Path::new(path));
        assert_eq!(
            home_relative_with(path, Some(home), true),
            format!("~{MAIN_SEPARATOR}x{MAIN_SEPARATOR}keys.json")
        );
        if !cfg!(windows) {
            // Elsewhere letter case counts.
            assert_eq!(
                home_relative_with(path, Some(home), false),
                path.display().to_string()
            );
        }
        // A longer name that only starts like the home is not the home.
        let near = if cfg!(windows) {
            "C:\\Users\\Someone2\\keys.json"
        } else {
            "/home/Someone2/keys.json"
        };
        assert_eq!(
            home_relative_with(Path::new(near), Some(home), true),
            Path::new(near).display().to_string()
        );
    }

    #[test]
    fn home_relative_hides_the_home_dir() {
        let home = Path::new(if cfg!(windows) {
            "C:\\Users\\someone"
        } else {
            "/home/someone"
        });
        let p = home.join("x").join("keys.json");
        let out = home_relative_with(&p, Some(home), cfg!(windows));
        assert!(out.starts_with('~'));
        assert!(!out.contains("someone"));
        assert!(out.ends_with("keys.json"));
        let other = Path::new("/elsewhere/keys.json");
        assert_eq!(
            home_relative_with(other, Some(home), cfg!(windows)),
            other.display().to_string()
        );
    }
}
