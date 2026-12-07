//! Host-side RSA key material (2048, 3072 or 4096 bits) for OpenPGP card import.
//!
//! A small front-end helper shared by `keyroostctl` and `keyroost`. It owns the one
//! external-dependency exception in the workspace — the `rsa` crate — so the
//! protocol crates stay dependency-free and the security-critical parse logic lives
//! in exactly one place. It produces the full CRT component set
//! (`e, p, q, u, dp, dq, n`, minimal big-endian) that `keyroost_openpgp`'s import
//! path frames into the card's Extended Header List; the card selects which of
//! those parts it actually wants per its declared algorithm attributes.

use std::path::Path;

/// RSA private-key components for OpenPGP import, minimal big-endian.
///
/// Holds the full CRT set so the transport layer can satisfy whichever import
/// format the card declares (standard `e,p,q` or CRT `e,p,q,u,dp,dq`, with or
/// without the modulus). Borrow these as `keyroost_openpgp::RsaPrivateKeyParts`.
pub struct RsaKeyParts {
    pub e: Vec<u8>,
    pub p: Vec<u8>,
    pub q: Vec<u8>,
    /// `u = q⁻¹ mod p`.
    pub u: Vec<u8>,
    /// `dp = d mod (p−1)`.
    pub dp: Vec<u8>,
    /// `dq = d mod (q−1)`.
    pub dq: Vec<u8>,
    pub n: Vec<u8>,
}

/// The `rsa` crate zeroizes its own `PrivateKey` on drop; these extracted
/// copies deserve the same so a full private key doesn't linger in freed heap
/// pages (or swap / core dumps) after the card import finishes. `e` and `n`
/// are public but wiping them too costs nothing.
impl Drop for RsaKeyParts {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for buf in [
            &mut self.e,
            &mut self.p,
            &mut self.q,
            &mut self.u,
            &mut self.dp,
            &mut self.dq,
            &mut self.n,
        ] {
            buf.zeroize();
        }
    }
}

/// Why obtaining RSA key parts failed. The `Display` strings are user-facing.
#[non_exhaustive]
#[derive(Debug)]
pub enum RsaKeyError {
    /// Reading the key file failed.
    Io(std::io::Error),
    /// The key could not be parsed as PKCS#1 or PKCS#8 (PEM or DER).
    Parse(String),
    /// The key is not 2048, 3072 or 4096 bits (carries the actual modulus
    /// bit length).
    WrongSize(usize),
    /// The CRT precompute failed inside the `rsa` crate.
    Crypto(String),
    /// A required component was missing after CRT precompute.
    MissingComponent(&'static str),
}

impl std::fmt::Display for RsaKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RsaKeyError::Io(e) => write!(f, "cannot read key file: {e}"),
            RsaKeyError::Parse(e) => write!(f, "could not parse RSA private key: {e}"),
            RsaKeyError::WrongSize(bits) => write!(
                f,
                "key is RSA-{bits}; import supports 2048-, 3072- and 4096-bit keys"
            ),
            RsaKeyError::Crypto(e) => write!(f, "RSA operation failed: {e}"),
            RsaKeyError::MissingComponent(c) => write!(f, "RSA key missing precomputed {c}"),
        }
    }
}

impl std::error::Error for RsaKeyError {}

impl From<std::io::Error> for RsaKeyError {
    fn from(e: std::io::Error) -> Self {
        RsaKeyError::Io(e)
    }
}

/// Load an RSA private key from `path` and extract its import parts.
///
/// Accepts PKCS#8 or PKCS#1, PEM or DER, auto-detected: PEM by its
/// `-----BEGIN ... PRIVATE KEY-----` header, otherwise DER. The key must be
/// 2048, 3072 or 4096 bits, the RSA sizes OpenPGP cards hold. The file
/// bytes are read locally; this crate never logs them.
pub fn load_from_file(path: &Path) -> Result<RsaKeyParts, RsaKeyError> {
    // The raw file *is* the private key — wipe the read buffer on drop, the
    // same hygiene `RsaKeyParts` applies to the parsed components.
    let bytes = zeroize::Zeroizing::new(std::fs::read(path)?);
    parts_from_encoded(&bytes)
}

/// Decode PKCS#1/PKCS#8 (PEM or DER) key bytes and extract the import parts.
/// Split out from [`load_from_file`] so the parsing path can be unit-tested
/// without touching the filesystem.
fn parts_from_encoded(bytes: &[u8]) -> Result<RsaKeyParts, RsaKeyError> {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::pkcs8::DecodePrivateKey;

    let key = if bytes.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(bytes)
            .map_err(|_| RsaKeyError::Parse("key file is not valid PEM/UTF-8".into()))?;
        // PKCS#8 ("BEGIN PRIVATE KEY") vs PKCS#1 ("BEGIN RSA PRIVATE KEY").
        WideKey::from_pkcs8_pem(text)
            .or_else(|_| WideKey::from_pkcs1_pem(text))
            .map_err(|e| RsaKeyError::Parse(e.to_string()))?
    } else {
        // Raw DER: try PKCS#8 then PKCS#1.
        WideKey::from_pkcs8_der(bytes)
            .or_else(|_| WideKey::from_pkcs1_der(bytes))
            .map_err(|e| RsaKeyError::Parse(e.to_string()))?
    };
    parts_from_key(key.0)
}

/// An RSA private key decoded from PKCS#1 or PKCS#8 and built with
/// [`rsa::PrivateKey::from_components_with_wide_primes`].
///
/// It accepts exactly the keys `rsa` 0.9 accepted, where `rsa` 0.10's own
/// decoders differ:
/// - a key whose primes are not each at most half the modulus width loads
///   (the wide-primes constructor, used for every key);
/// - a private exponent `d ≥ n` loads, reduced mod φ(n) first (see
///   [`usable_d`]); a key with `d < n` is built from `d` as it is;
/// - PKCS#8 takes only the rsaEncryption algorithm, not RSASSA-PSS.
///
/// The decoding steps are otherwise `rsa`'s own (the `pkcs1`/`pkcs8`
/// structures and their PEM handling, the same errors).
struct WideKey(rsa::PrivateKey);

impl WideKey {
    fn from_pkcs1(key: &rsa::pkcs1::RsaPrivateKeyRef<'_>) -> rsa::pkcs1::Result<Self> {
        use rsa::pkcs1::Error::KeyMalformed;
        use zeroize::Zeroizing;
        // Multi-prime keys are not supported.
        if key.version() != rsa::pkcs1::Version::TwoPrime {
            return Err(rsa::pkcs1::Error::Version);
        }
        let bits = |b: &[u8]| {
            u32::try_from(b.len())
                .map_err(|_| KeyMalformed)?
                .checked_mul(8)
                .ok_or(KeyMalformed)
        };
        let int = |b: &[u8], width: u32| {
            rsa::BoxedUint::from_be_slice(b, width).map_err(|_| KeyMalformed)
        };
        // Secrets are decoded at the modulus width, the width the key keeps
        // them at, so the constructor does not copy them into a wider buffer.
        let width = bits(key.modulus.as_bytes())?;
        let n = int(key.modulus.as_bytes(), width)?;
        let e = int(
            key.public_exponent.as_bytes(),
            bits(key.public_exponent.as_bytes())?,
        )?;
        let d_bytes = key.private_exponent.as_bytes();
        let d = Zeroizing::new(int(d_bytes, width.max(bits(d_bytes)?))?);
        let p = Zeroizing::new(int(key.prime1.as_bytes(), width)?);
        let q = Zeroizing::new(int(key.prime2.as_bytes(), width)?);
        let d = usable_d(&d, &n, &p, &q);
        rsa::PrivateKey::from_components_with_wide_primes(n, e, d, vec![(*p).clone(), (*q).clone()])
            .map(WideKey)
            .map_err(|_| KeyMalformed)
    }
}

/// The private exponent to build the key with: `d` itself when `d < n`, else
/// `d mod φ(n)`. `rsa` 0.10 refuses `d ≥ n`, which `rsa` 0.9 took; φ(n) =
/// (p−1)(q−1) is a multiple of p−1 and q−1, so reducing mod φ(n) keeps
/// `d mod (p−1)` and `d mod (q−1)`, and with them the CRT parts and every
/// signature. Nothing here checks the key; the constructor does. If `p` or
/// `q` is 1, φ is 0 and `d` is passed on as it is. If `p` or `q` is 0, the
/// subtraction wraps and the reduction still runs on a meaningless φ. In
/// both cases the constructor refuses the key, as p·q ≠ n or d ≥ n. Every
/// intermediate is wiped.
fn usable_d(
    d: &rsa::BoxedUint,
    n: &rsa::BoxedUint,
    p: &rsa::BoxedUint,
    q: &rsa::BoxedUint,
) -> rsa::BoxedUint {
    use zeroize::Zeroizing;
    if *d < *n {
        return d.clone();
    }
    let one = rsa::BoxedUint::one();
    let p1 = Zeroizing::new(p.wrapping_sub(&one));
    let q1 = Zeroizing::new(q.wrapping_sub(&one));
    match p1.wrapping_mul(&*q1).into_nz().into_option() {
        Some(phi) => {
            let phi = Zeroizing::new(phi);
            let (quotient, rem) = d.div_rem(&phi);
            drop(Zeroizing::new(quotient));
            rem
        }
        None => d.clone(),
    }
}

impl rsa::pkcs1::DecodeRsaPrivateKey for WideKey {
    fn from_pkcs1_der(bytes: &[u8]) -> rsa::pkcs1::Result<Self> {
        use rsa::pkcs1::der::Decode;
        Self::from_pkcs1(&rsa::pkcs1::RsaPrivateKeyRef::from_der(bytes)?)
    }
}

impl TryFrom<rsa::pkcs8::PrivateKeyInfoRef<'_>> for WideKey {
    type Error = rsa::pkcs8::Error;

    fn try_from(info: rsa::pkcs8::PrivateKeyInfoRef<'_>) -> rsa::pkcs8::Result<Self> {
        use rsa::pkcs8::spki;
        // rsaEncryption with NULL parameters only, as in `rsa` 0.9: a key
        // tagged RSASSA-PSS is refused like any other algorithm.
        match info.algorithm.oid {
            rsa::pkcs1::ALGORITHM_OID => {
                if info.algorithm.parameters_any()? != rsa::pkcs8::der::asn1::Null.into() {
                    return Err(spki::Error::KeyMalformed.into());
                }
            }
            oid => return Err(spki::Error::OidUnknown { oid }.into()),
        }
        rsa::pkcs1::RsaPrivateKeyRef::try_from(info.private_key)
            .and_then(|key| Self::from_pkcs1(&key))
            .map_err(|e| match e {
                rsa::pkcs1::Error::Asn1(e) => rsa::pkcs8::Error::Asn1(e),
                _ => rsa::pkcs8::KeyError::Invalid.into(),
            })
    }
}

/// Validate the key is 2048, 3072 or 4096 bits, ensure the CRT values are
/// precomputed, and extract the components (e, p, q, u, dp, dq, n) as minimal
/// big-endian bytes.
fn parts_from_key(mut key: rsa::PrivateKey) -> Result<RsaKeyParts, RsaKeyError> {
    use rsa::traits::{PrivateKeyParts, PublicKeyParts};

    let bits = key.n().bit_width() as usize;
    if !matches!(bits, 2048 | 3072 | 4096) {
        return Err(RsaKeyError::WrongSize(bits));
    }
    // The decoders already precompute the CRT values; calling precompute again
    // is a no-op then, and guarantees dp/dq/qinv are present either way.
    key.precompute()
        .map_err(|e| RsaKeyError::Crypto(e.to_string()))?;

    let primes = key.primes();
    if primes.len() != 2 {
        return Err(RsaKeyError::Crypto("expected a 2-prime RSA key".into()));
    }
    let dp = minimal_be(key.dp().ok_or(RsaKeyError::MissingComponent("dp"))?);
    let dq = minimal_be(key.dq().ok_or(RsaKeyError::MissingComponent("dq"))?);
    // qinv = q⁻¹ mod p, held in Montgomery form; take its plain value.
    let u = zeroize::Zeroizing::new(
        key.qinv()
            .ok_or(RsaKeyError::MissingComponent("qinv"))?
            .retrieve(),
    );
    Ok(RsaKeyParts {
        e: minimal_be(key.e()),
        n: minimal_be(key.n()),
        p: minimal_be(&primes[0]),
        q: minimal_be(&primes[1]),
        u: minimal_be(&u),
        dp,
        dq,
    })
}

/// `x` as minimal big-endian bytes (a single `0x00` for zero). The `rsa`
/// integers are fixed-width, so the full-width serialization is wiped once
/// the leading zero bytes are cut off: for p, q, dp, dq and u it is key
/// material.
fn minimal_be(x: &rsa::BoxedUint) -> Vec<u8> {
    let full = zeroize::Zeroizing::new(x.to_be_bytes());
    let start = full
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(full.len().saturating_sub(1));
    full[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::EncodePrivateKey;

    #[test]
    fn load_round_trips_through_der() {
        // Make a key, serialize it to PKCS#8 DER, parse it back, and confirm
        // the public modulus survives the round trip.
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("keygen");
        let der = key.to_pkcs8_der().expect("encode der");
        let parsed = parts_from_encoded(der.as_bytes()).expect("parse der");
        use rsa::traits::PublicKeyParts;
        assert_eq!(*parsed.n, *key.n_bytes());
        assert_eq!(*parsed.e, *key.e_bytes());
    }

    #[test]
    fn crt_parts_agree_with_the_key() {
        use rsa::traits::PrivateKeyParts;
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("keygen");
        let der = key.to_pkcs8_der().expect("encode der");
        let parsed = parts_from_encoded(der.as_bytes()).expect("parse der");
        let int = |b: &[u8]| rsa::BoxedUint::from_be_slice_vartime(b);
        let (p, q, u) = (int(&parsed.p), int(&parsed.q), int(&parsed.u));
        assert_eq!(p, *key.primes()[0]);
        assert_eq!(q, *key.primes()[1]);
        // u = q⁻¹ mod p, checked against the crate's separate inversion and
        // by multiplying back.
        assert_eq!(u, key.crt_coefficient().expect("coefficient"));
        let p_nz = p.to_nz().expect("p is non-zero");
        assert_eq!(u.mul_mod(&q, &p_nz), rsa::BoxedUint::one());
        // Minimal encoding: no leading zero byte on any part.
        for part in [
            &parsed.p, &parsed.q, &parsed.u, &parsed.dp, &parsed.dq, &parsed.n,
        ] {
            assert_ne!(part[0], 0);
        }
    }

    #[test]
    fn accepts_3072() {
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 3072).expect("keygen");
        let der = key.to_pkcs8_der().expect("encode der");
        let parsed = parts_from_encoded(der.as_bytes()).expect("parse der");
        assert_eq!(parsed.n.len(), 384);
    }

    #[test]
    fn rejects_unsupported_sizes() {
        // A 1024-bit key (faster to generate) must be size-rejected.
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, 1024).expect("keygen");
        let der = key.to_pkcs8_der().expect("encode der");
        // Avoid `{:?}` on the Ok value — RsaKeyParts deliberately isn't Debug
        // (it holds private-key bytes). Match on the error via Display.
        match parts_from_encoded(der.as_bytes()) {
            Err(RsaKeyError::WrongSize(1024)) => {}
            Err(e) => panic!("expected WrongSize(1024), got error: {e}"),
            Ok(_) => panic!("expected WrongSize(1024), but parsing succeeded"),
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(matches!(
            parts_from_encoded(&[0xDE, 0xAD, 0xBE, 0xEF]),
            Err(RsaKeyError::Parse(_))
        ));
    }

    /// A valid RSA-2048 key (e = 65537) whose primes are 900 and 1148 bits, so
    /// they are not each at most half the modulus width (an unbalanced key).
    /// `rsa` 0.9 accepted such keys; keyroost must keep accepting them. Made
    /// once with a seeded Miller-Rabin search, d = e^-1 mod lcm(p-1, q-1).
    const UNBALANCED_N: &str = concat!(
        "e7a4948232aacee9d8e421089c9f7724b5acd39de97959674840ca8e87f4887a",
        "ca32fc87b33da3ed99352632ddffd0a3fdbd9cd05bf061bfdfcd4a6f0c8c00a6",
        "afca86ed715671b9b819e07e55636a6389fac64b523c500bafb7e6af27e12592",
        "012f99561e1933fdd856acfa5e1d8ff22b75bdbbd248853136fbbbc0ee7594c9",
        "c24bf2490779b2e148d18bea72be8471dfe58c59bd70b9c9e8e5450f98f917e2",
        "7925b027240098778ff59ca3fbafe36c6d2b9ba62bea60c2a1de776dcba6a759",
        "188c93d9f621fbc63acb6aac36c84248964819aa01a60c0f7d16f166f984a332",
        "7e39f0183d00643c34eb52837f008019bf5a08e3013d90791e24769cd8987999",
    );
    const UNBALANCED_D: &str = concat!(
        "1ac56170f5265ab4b9bf6ec66a247f5e679d3655461803523d8e586295d997e2",
        "da06bfbaf6a70170aa9fd2fef6bb738b5a5e4d36e2e34286cc7893394791d01a",
        "f38ed45e7176703d0aa6f9f41bcdfa2c1014a2916eab0004c3bd7d1c81df424a",
        "7016e651a6b79ab3c40a8b620199c8caae53a4295daed1538f83209ad272c41d",
        "f0f1ceb4494fb016d0f71b813d9ba02c925d3b56b93b3107d398aa748c1d4546",
        "7d97a4656c3bf586a5eaec9a873094d6cfdc56cba74594bb0b26a6fd9771930e",
        "7242f68ce8110e01dc15c0189c54d6b90e2fc0fb433265a6dae49c27fbd82b79",
        "e540f0862cd59a910dfe884c5dd3e5d08fdf40f14f6fc9c529bdde41eeed1a01",
    );
    const UNBALANCED_P: &str = concat!(
        "0fccec5c688fbbeb520f2abc05f78f39624d6706994736e24216b5f822f406b3",
        "27a737a1bda0dda924de56aacb9a5a7a95152a6470432f62dc431d019c776b43",
        "185e12664b888d2c33730d6fb6771056f168cb72a6da5ae382dcd12d75456b0f",
        "90fbf8c825df6d88c1cb88f0ad78725e01",
    );
    const UNBALANCED_Q: &str = concat!(
        "0ea9163db7a2819f40f91e53a4d88044e8a798bb1c15dad4a444f14a0a9cf638",
        "8abd456c4d8068a5afbde35cfc53bd12a2d72be1ca451994520f63a0beaf3deb",
        "30a07dacd59eb01550dc1a4778148ff743681b3f60dbe3e1214e3ca315d3e8c9",
        "882e5c4c1c19fb75f6bf5403d9a3799d694f62a1c95610afcb360a5734bcbf60",
        "6bf28749d5897796d303a00042b44b99",
    );

    fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn unbalanced_key() -> rsa::PrivateKey {
        let int = |h: &str| rsa::BoxedUint::from_be_slice_vartime(&unhex(h));
        rsa::PrivateKey::from_components_with_wide_primes(
            int(UNBALANCED_N),
            int("010001"),
            int(UNBALANCED_D),
            vec![int(UNBALANCED_P), int(UNBALANCED_Q)],
        )
        .expect("the fixture is a valid key")
    }

    /// A key with unbalanced primes loads from PKCS#1 and PKCS#8, PEM and
    /// DER, with the same parts as any other key. `rsa`'s own decoders
    /// refuse it.
    #[test]
    fn unbalanced_primes_load_from_every_encoding() {
        use rsa::pkcs1::EncodeRsaPrivateKey;
        use rsa::pkcs8::{DecodePrivateKey, LineEnding};
        let key = unbalanced_key();
        let pkcs1_pem = key.to_pkcs1_pem(LineEnding::LF).expect("pkcs1 pem");
        let pkcs8_pem = key.to_pkcs8_pem(LineEnding::LF).expect("pkcs8 pem");
        let pkcs1_der = key.to_pkcs1_der().expect("pkcs1 der");
        let pkcs8_der = key.to_pkcs8_der().expect("pkcs8 der");
        assert!(rsa::PrivateKey::from_pkcs8_der(pkcs8_der.as_bytes()).is_err());

        let (p, q) = (unhex(UNBALANCED_P), unhex(UNBALANCED_Q));
        for (label, bytes) in [
            ("PKCS#1 PEM", pkcs1_pem.as_bytes()),
            ("PKCS#8 PEM", pkcs8_pem.as_bytes()),
            ("PKCS#1 DER", pkcs1_der.as_bytes()),
            ("PKCS#8 DER", pkcs8_der.as_bytes()),
        ] {
            let parts = match parts_from_encoded(bytes) {
                Ok(parts) => parts,
                Err(e) => panic!("{label}: {e}"),
            };
            assert_eq!(parts.n, unhex(UNBALANCED_N), "{label}");
            assert_eq!(parts.e, [0x01, 0x00, 0x01], "{label}");
            assert_eq!(parts.p, p, "{label}");
            assert_eq!(parts.q, q, "{label}");
            // u = q⁻¹ mod p, dp = d mod (p-1), dq = d mod (q-1).
            let int = rsa::BoxedUint::from_be_slice_vartime;
            let one = rsa::BoxedUint::one();
            let (pi, qi, d) = (int(&p), int(&q), int(&unhex(UNBALANCED_D)));
            let u = int(&parts.u);
            assert_eq!(u.mul_mod(&qi, &pi.to_nz().unwrap()), one, "{label}");
            let p1 = pi.wrapping_sub(&one).to_nz().unwrap();
            let q1 = qi.wrapping_sub(&one).to_nz().unwrap();
            assert_eq!(int(&parts.dp), d.rem(&p1), "{label}");
            assert_eq!(int(&parts.dq), d.rem(&q1), "{label}");
        }
    }

    /// For input that is not a valid key the decoder fails exactly as `rsa`'s
    /// own does, so the user-facing parse error is unchanged.
    #[test]
    fn bad_input_errors_match_the_rsa_decoders() {
        use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
        use rsa::pkcs8::{DecodePrivateKey, LineEnding};
        fn rsa_error(bytes: &[u8]) -> String {
            let r = if bytes.starts_with(b"-----BEGIN") {
                let text = std::str::from_utf8(bytes).unwrap();
                rsa::PrivateKey::from_pkcs8_pem(text)
                    .or_else(|_| rsa::PrivateKey::from_pkcs1_pem(text))
            } else {
                rsa::PrivateKey::from_pkcs8_der(bytes)
                    .or_else(|_| rsa::PrivateKey::from_pkcs1_der(bytes))
            };
            match r {
                Ok(_) => panic!("the rsa decoders accepted bad input"),
                Err(e) => format!("could not parse RSA private key: {e}"),
            }
        }
        let good = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("keygen");
        let der = good.to_pkcs1_der().expect("der").as_bytes().to_vec();
        let pem = good.to_pkcs1_pem(LineEnding::LF).expect("pem").to_string();
        // Corrupt the modulus's last byte: the structure parses, the key
        // doesn't add up.
        let mut wrong_math = der.clone();
        let n_end = 4 + 3 + 4 + 257; // SEQUENCE hdr, version, INTEGER hdr, n
        wrong_math[n_end - 1] ^= 0x02;
        let truncated = der[..der.len() - 10].to_vec();
        let wrong_label = pem.replace("RSA PRIVATE KEY", "EC PRIVATE KEY");
        for bad in [
            &[0xDE, 0xAD, 0xBE, 0xEF][..],
            &[0x30, 0x00],
            &wrong_math,
            &truncated,
            wrong_label.as_bytes(),
            b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ] {
            match parts_from_encoded(bad) {
                Ok(_) => panic!("bad input parsed"),
                Err(e) => assert_eq!(e.to_string(), rsa_error(bad)),
            }
        }
    }

    /// `x` plus φ(n) = (p−1)(q−1): the same key with a private exponent
    /// d ≥ n, which `rsa` 0.9 took and `rsa` 0.10 refuses.
    fn d_plus_phi(d: &[u8], p: &[u8], q: &[u8], n_bytes: usize) -> Vec<u8> {
        let width = u32::try_from(n_bytes * 8 + 64).unwrap();
        let int = |x: &[u8]| rsa::BoxedUint::from_be_slice(x, width).unwrap();
        let one = rsa::BoxedUint::one();
        let phi = int(p)
            .wrapping_sub(&one)
            .wrapping_mul(int(q).wrapping_sub(&one));
        int(d)
            .wrapping_add(&phi)
            .to_be_bytes_trimmed_vartime()
            .into_vec()
    }

    /// PKCS#1 DER of `key` with `d` replaced by `d + φ(n)`.
    fn pkcs1_with_big_d(key: &rsa::PrivateKey) -> Vec<u8> {
        use rsa::pkcs1::der::Encode;
        use rsa::pkcs1::UintRef;
        use rsa::traits::{PrivateKeyParts, PublicKeyParts};
        let t = |x: &rsa::BoxedUint| x.to_be_bytes_trimmed_vartime();
        let (n, e, p, q) = (
            t(key.n()),
            t(key.e()),
            t(&key.primes()[0]),
            t(&key.primes()[1]),
        );
        let d = d_plus_phi(&t(key.d()), &p, &q, n.len());
        assert!(
            rsa::BoxedUint::from_be_slice_vartime(&d) >= rsa::BoxedUint::from_be_slice_vartime(&n)
        );
        let (dp, dq) = (t(key.dp().unwrap()), t(key.dq().unwrap()));
        let u = t(&key.crt_coefficient().unwrap());
        rsa::pkcs1::RsaPrivateKeyRef {
            modulus: UintRef::new(&n).unwrap(),
            public_exponent: UintRef::new(&e).unwrap(),
            private_exponent: UintRef::new(&d).unwrap(),
            prime1: UintRef::new(&p).unwrap(),
            prime2: UintRef::new(&q).unwrap(),
            exponent1: UintRef::new(&dp).unwrap(),
            exponent2: UintRef::new(&dq).unwrap(),
            coefficient: UintRef::new(&u).unwrap(),
            other_prime_infos: None,
        }
        .to_der()
        .unwrap()
    }

    /// A key file whose private exponent is d ≥ n loads, as with `rsa` 0.9,
    /// as PKCS#1 and as PKCS#8, and gives the same parts as the same key with
    /// its usual d. Checked for a balanced key and for the unbalanced one.
    #[test]
    fn private_exponent_above_the_modulus_loads() {
        use rsa::pkcs1::der::{asn1::OctetStringRef, Encode};
        use rsa::pkcs1::{DecodeRsaPrivateKey, EncodeRsaPrivateKey};
        let balanced = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("keygen");
        for (label, key) in [("balanced", balanced), ("unbalanced", unbalanced_key())] {
            let usual = parts_from_encoded(key.to_pkcs1_der().unwrap().as_bytes()).unwrap();
            let pkcs1 = pkcs1_with_big_d(&key);
            assert!(rsa::PrivateKey::from_pkcs1_der(&pkcs1).is_err(), "{label}");
            let pkcs8 = rsa::pkcs8::PrivateKeyInfoRef::new(
                rsa::pkcs1::ALGORITHM_ID,
                OctetStringRef::new(&pkcs1).unwrap(),
            )
            .to_der()
            .unwrap();
            for (form, bytes) in [("PKCS#1", &pkcs1), ("PKCS#8", &pkcs8)] {
                let parts = match parts_from_encoded(bytes) {
                    Ok(parts) => parts,
                    Err(e) => panic!("{label} {form}: {e}"),
                };
                assert_eq!(parts.n, usual.n, "{label} {form}");
                assert_eq!(parts.e, usual.e, "{label} {form}");
                assert_eq!(parts.p, usual.p, "{label} {form}");
                assert_eq!(parts.q, usual.q, "{label} {form}");
                assert_eq!(parts.u, usual.u, "{label} {form}");
                assert_eq!(parts.dp, usual.dp, "{label} {form}");
                assert_eq!(parts.dq, usual.dq, "{label} {form}");
            }
        }
    }

    /// A throwaway RSA-2048 key made with `openssl genpkey -algorithm RSA-PSS`:
    /// PKCS#8 with the id-RSASSA-PSS algorithm and no parameters.
    const PSS_KEY_PKCS8: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIEugIBADALBgkqhkiG9w0BAQoEggSmMIIEogIBAAKCAQEAkrmM6RYq/eCkhS5R\n",
        "noz0MDllBDXu/hpbFWQiTasHUBHhmkBhWG7/z6knDEXMNM7URRWi8HeE9RLXOuXY\n",
        "um3jztrWdDMsX9bAsru1oSxEKzwGPHEZ4COAoAQ5Y7K1+xz6g4xYmrvobCuQhFw2\n",
        "6eve3u97GdIZLyrVJxrDjGH8nZc40enbEj97E1O8vLzhioKBR1Q3c2Q1Adm+rMip\n",
        "cp5wasbsfxTOZA130Hb2d4UOU52tQAHO3xZcDL4zniylPJk1bCHWSQBpcd1tSXIT\n",
        "dd6ADmpUXfKDBA3OrdEcua06O63kO8qci8TXJx9Pvx1wZ9gX6ISnYVw0h24ZbWQx\n",
        "ZfTKmwIDAQABAoIBAC4ndxd1NTXiXe5VCTC2RzQKQegGrTS6hq9ebdn/tE+wKEb0\n",
        "/IosdITWwWU/aYKtEyHeMgCxoB3VfOXWmoveeHw/45ju5gUJ0VkH6hUWjyUIfy+x\n",
        "JkIW+OWdHo5pj4w76+PImLCn7m9kbtPsDAweed+n9pHDQM/RCfcAmMXGpwfNKXgt\n",
        "y3x7bNAXx1DNvwVZpHl+TFmHyiJP+Vecaz9vzZM9mXJig8JXj5XzN0zFSrWl5XMS\n",
        "hYRNeZytTBlaSSxMzHVIpXNLnboDMagaeRQFKNewn3dccffPMK+vAwdcvTahDBNu\n",
        "n9ekrx2H0wT4uctH3cTglyc+b1ClL5LXyGWLkrECgYEAyZ8YRXTN3/4PccK/NVlu\n",
        "uONcV70fuKV+sWHyf9PO6cIZMFjj7wetqTkzA/A8IokbcPoSVg/QcX4j9eKAYBhu\n",
        "meRk8uodKvu9j5OzPxSpmqn13n2eq20aV4M8rDcC+fjufXXRN/ZI7Z+uhCG7LjWl\n",
        "1SveaLEg+co0i08r/0mRnxECgYEAukwhEajbW9H1/+DsuwxnxeSQZEl3hWS67ASG\n",
        "BQOshrOqkOqqnX+WV0Fa5Hclj76a29rxlPNfMzSq2+dKwjgKonVW6olWVQ9vpgl9\n",
        "X3dAZY13HBba+BC7GEIiT4lRU299+1JvpQRLV8QKWPnOiFtXQk/KRl1cHHUO++wl\n",
        "d3d3ZusCgYBJPCW3zOafDwyTGNcVTMfgFo3LPOIR0uNDET3hWpFU7XDy08bvYw2c\n",
        "Yy95pcBiFwVFs0AHzLS9FMGBJeXVgepischNR+aSX2CKj27TYfD9QfESAPUqdXXV\n",
        "BdF7CHxnShluruXw+t+gmJjuW8Y+0bPLy6R8yKIeuWj+lSJ5F0Ly0QKBgFZyeynh\n",
        "rCCYdkmNSuylHgZjQGl4+eBJVL+ufa4X/VfoSS7D5fX9vXqx1gaMDz77mIqKt22B\n",
        "3Vw6hUpTsoobTTwDrRhaMFh6ODnYz3ecM6KsGWhMZsGTqe3gymET/Ev2QYR8xVfS\n",
        "fU+1pYOSL7dwgzY/JkKukc6WtyRJeT1Nj3ePAoGABSABJyRuNvpnc3+5iPSLl6Su\n",
        "ScnL6rLb5nN2WWspMtlb7anWy4zDp8ZgzJjv6Et08zLho6CyZrXiT91EuzQaBwqW\n",
        "pAPXf7LpbCY+CBx6ebmvr0/CLXzWGCiE/56Tc82DNzLxnP/APc0RZT3CG/Lvj85J\n",
        "s0h8hCfgvc504CNA/Ac=\n",
        "-----END PRIVATE KEY-----\n",
    );

    /// RSASSA-PSS keys are refused as `rsa` 0.9 refused them (an unknown
    /// algorithm), PEM and DER, though `rsa` 0.10's own PKCS#8 decoder takes
    /// them. As before, the message shown is the PKCS#1 attempt's, the same
    /// `rsa` 0.9 gave up to the `der` crate's wording (0.9 added "at DER byte
    /// 5" to the DER one).
    #[test]
    fn rsassa_pss_keys_are_refused() {
        use rsa::pkcs1::DecodeRsaPrivateKey;
        use rsa::pkcs8::DecodePrivateKey;
        assert!(rsa::PrivateKey::from_pkcs8_pem(PSS_KEY_PKCS8).is_ok());
        let der = rsa::pkcs8::SecretDocument::from_pem(PSS_KEY_PKCS8)
            .unwrap()
            .1;
        let pkcs8 = |b: &[u8]| match WideKey::from_pkcs8_der(b) {
            Ok(_) => panic!("an RSASSA-PSS key decoded"),
            Err(e) => e.to_string(),
        };
        assert_eq!(
            pkcs8(der.as_bytes()),
            "public key error: unknown/unsupported algorithm OID: 1.2.840.113549.1.1.10"
        );
        let pem_err = rsa::PrivateKey::from_pkcs1_pem(PSS_KEY_PKCS8).unwrap_err();
        let der_err = rsa::PrivateKey::from_pkcs1_der(der.as_bytes()).unwrap_err();
        for (bytes, want) in [
            (PSS_KEY_PKCS8.as_bytes(), pem_err.to_string()),
            (der.as_bytes(), der_err.to_string()),
        ] {
            match parts_from_encoded(bytes) {
                Ok(_) => panic!("an RSASSA-PSS key loaded"),
                Err(e) => {
                    assert_eq!(
                        e.to_string(),
                        format!("could not parse RSA private key: {want}")
                    )
                }
            }
        }
        assert_eq!(
            pem_err.to_string(),
            "PKCS#1 ASN.1 error: PEM error: unexpected PEM type label: \
             expecting \"BEGIN RSA PRIVATE KEY\""
        );
    }
}
