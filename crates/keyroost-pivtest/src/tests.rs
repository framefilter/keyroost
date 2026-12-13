//! Round-trip tests: take a fixed "card" key of each type, play the card's
//! private-key op against [`prepare`]'s output, and check
//! [`Challenge::verify`] passes — then that a corrupted reply fails.
//!
//! No RNG here either. The elliptic-curve "card" keys are fixed scalars
//! derived from [`TEST_INPUT`] (read back-to-front, so they differ from the
//! challenge's own ephemeral key); the RSA "card" key is one throwaway
//! PKCS#8 constant, since an RSA key can't be built from a scalar.

use super::*;
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::{PrivateKeyParts, PublicKeyParts};

/// A fixed "card" private scalar for the round-trip tests, distinct from the
/// challenge's ephemeral key (which reads [`TEST_INPUT`] front-to-back) so a
/// key-agreement test exercises two genuinely different keys. Byte 0 is `0x01`
/// so the value is a valid, small scalar on every NIST curve; X25519 clamps
/// internally and Ed25519 accepts any 32 bytes.
fn card_scalar<const N: usize>() -> [u8; N] {
    let mut s = [0u8; N];
    for (i, b) in s.iter_mut().enumerate() {
        *b = TEST_INPUT[TEST_INPUT.len() - 1 - i];
    }
    s[0] = 0x01;
    s
}

// --- RSA -----------------------------------------------------------------

/// One throwaway RSA-1024 key (PKCS#8), generated once for these tests. Not
/// used anywhere near real key material — it exists only to play the card's
/// `x^d mod n` in the decrypt / sign round trips.
const CARD_RSA_1024_PKCS8: &str = "\
-----BEGIN PRIVATE KEY-----
MIICdgIBADANBgkqhkiG9w0BAQEFAASCAmAwggJcAgEAAoGBAK2p0JyMO9AViq/C
tx75dMJJbh/zP+BRzY24JN9hCZH5OB2TNCRm5F99o4LBNVfWFl7jzM0ujmfbLdVw
1j+8UAfVzRPcn0ZBUB9BkWUEQIJLKMhgb5vQ1EsNdVkZ22tzym5r9PE7dMPI39aH
4qxP9ya0d9ojW8wM7qjDHZukQqC3AgMBAAECgYB4G3BqNRrRCXUHpjWcOI8mKD7/
3e6ZqDnwACGQVL6XtLO40KxJWNgtqulBb3sDKtACBK8KYV6gOZhzfDzRi94UyYOn
qM0Vm+hJBuulbMdzZb8eu7i6r4dan2pYwfa5r1Y2ANbdr9gnkfSMAuggbGi4kzgJ
G6ZnyDzYeG6ESxv38QJBANLoaBauYqlsFQYXJCueGtebzJWtJHiRs61eGaOokt0x
gDfz3IG5ldaV267ct8RB4Rgd47dMhikwzGgHHG+Mq/UCQQDSyujb7hLznUyrE+Mz
UDPYQErtOgJFqrGiUyNVQzdCXTZphP31zcxqqGzq0ywnE81X2W97hsxxesgMvrNi
TLp7AkA5kci/0DAMMP14IR71bP3EtrlcbduTsanK+/Ghs6ULDbUDEOSy4FafMV66
13Kt9pGbxKTg5tmEKtbQ2ogPhuV1AkEAraSvTDUDcaGbvbZFTEj+XF8iGefWZVNm
v0Rjb+JODCJDJ4uBtVIR2a7jAlJxJcO/PWYF2ylBEx5E25LgrNJuLwJAVZzywiC+
BtVqYRn838qTnnlTryNJ4D4djKEftqgTCyQeZHjJ5293fy/zAkUrfrDqHm+ueeY9
O/jnL7juIyD8/g==
-----END PRIVATE KEY-----";

fn card_rsa() -> rsa::PrivateKey {
    rsa::PrivateKey::from_pkcs8_pem(CARD_RSA_1024_PKCS8).expect("fixed test RSA key parses")
}

fn rsa_pub(key: &rsa::PrivateKey) -> PublicKey {
    PublicKey::Rsa {
        modulus: key.n_bytes().into_vec(),
        exponent: key.e_bytes().into_vec(),
    }
}

/// Raw RSA primitive `x^d mod n` with the card key, left-padded to `k` — the
/// operation a PIV card performs for both decrypt and sign.
fn rsa_raw(x: &[u8], key: &rsa::PrivateKey, k: usize) -> Vec<u8> {
    let base = rsa::BoxedUint::from_be_slice_vartime(x).rem(key.n());
    let y = base.pow_mod(key.d(), key.n_params().modulus());
    let be = y.to_be_bytes_trimmed_vartime().into_vec();
    if be.len() >= k {
        be
    } else {
        let mut out = vec![0u8; k - be.len()];
        out.extend_from_slice(&be);
        out
    }
}

/// The RSA key-shape window: odd modulus up to 4096 bits, no lower bound
/// (the padding checks refuse a modulus too small for the test block).
#[test]
fn rsa_public_key_size_window() {
    let e = [0x01, 0x00, 0x01];
    let odd = |bits: usize| vec![0xFF; bits / 8];
    assert!(rsa_public_key(&odd(512), &e).is_ok());
    assert!(rsa_public_key(&odd(4096), &e).is_ok());
    assert!(matches!(
        rsa_public_key(&odd(4104), &e),
        Err(TestError::BadPublicKey("invalid RSA public key"))
    ));
    let mut even = odd(2048);
    *even.last_mut().unwrap() = 0xFE;
    assert!(rsa_public_key(&even, &e).is_err());
    assert!(rsa_public_key(&odd(2048), &[0x02]).is_err());
}

#[test]
fn decrypt_round_trips_rsa() {
    let key = card_rsa();
    let k = key.size();
    let ch = prepare(SelfTest::Decrypt, KeyAlg::Rsa1024, &rsa_pub(&key)).unwrap();
    let reply = rsa_raw(&ch.card_input, &key, k);
    ch.verify(&reply).unwrap();

    let mut bad = reply.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    assert!(matches!(
        ch.verify(&bad),
        Err(TestError::Mismatch(_) | TestError::CardReply(_))
    ));
}

#[test]
fn sign_round_trips_rsa() {
    let key = card_rsa();
    let k = key.size();
    let ch = prepare(SelfTest::Sign, KeyAlg::Rsa1024, &rsa_pub(&key)).unwrap();
    let sig = rsa_raw(&ch.card_input, &key, k);
    ch.verify(&sig).unwrap();

    let mut bad = sig.clone();
    bad[k / 2] ^= 0x01;
    assert!(matches!(ch.verify(&bad), Err(TestError::Mismatch(_))));
}

// --- Key agreement -----------------------------------------------------

#[test]
fn key_agree_round_trips_p256() {
    let card = p256::SecretKey::from_slice(&card_scalar::<32>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: card.public_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::KeyAgree, KeyAlg::EccP256, &pubkey).unwrap();
    let their = p256::PublicKey::from_sec1_bytes(&ch.card_input).unwrap();
    let reply = p256::ecdh::diffie_hellman(card.to_nonzero_scalar(), their.as_affine())
        .raw_secret_bytes()
        .to_vec();
    ch.verify(&reply).unwrap();
    assert!(ch.verify(&reply[..reply.len() - 1]).is_err());
}

#[test]
fn key_agree_round_trips_p384() {
    let card = p384::SecretKey::from_slice(&card_scalar::<48>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: card.public_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::KeyAgree, KeyAlg::EccP384, &pubkey).unwrap();
    let their = p384::PublicKey::from_sec1_bytes(&ch.card_input).unwrap();
    let reply = p384::ecdh::diffie_hellman(card.to_nonzero_scalar(), their.as_affine())
        .raw_secret_bytes()
        .to_vec();
    ch.verify(&reply).unwrap();
}

#[test]
fn key_agree_round_trips_p521() {
    let card = p521::SecretKey::from_slice(&card_scalar::<66>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: card.public_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::KeyAgree, KeyAlg::EccP521, &pubkey).unwrap();
    let their = p521::PublicKey::from_sec1_bytes(&ch.card_input).unwrap();
    let reply = p521::ecdh::diffie_hellman(card.to_nonzero_scalar(), their.as_affine())
        .raw_secret_bytes()
        .to_vec();
    ch.verify(&reply).unwrap();
    assert!(ch.verify(&reply[..reply.len() - 1]).is_err());
}

#[test]
fn key_agree_round_trips_x25519() {
    let card_scalar = card_scalar::<32>();
    let pubkey = PublicKey::Ecc {
        point: x25519_dalek::x25519(card_scalar, x25519_dalek::X25519_BASEPOINT_BYTES).to_vec(),
    };
    let ch = prepare(SelfTest::KeyAgree, KeyAlg::X25519, &pubkey).unwrap();
    let their: [u8; 32] = ch.card_input.clone().try_into().unwrap();
    let reply = x25519_dalek::x25519(card_scalar, their).to_vec();
    ch.verify(&reply).unwrap();

    let mut bad = reply.clone();
    bad[0] ^= 0x01;
    assert!(matches!(ch.verify(&bad), Err(TestError::Mismatch(_))));
}

// --- Sign ------------------------------------------------------------

#[test]
fn sign_round_trips_p256() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let sk = p256::ecdsa::SigningKey::from_slice(&card_scalar::<32>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::Sign, KeyAlg::EccP256, &pubkey).unwrap();
    let sig: p256::ecdsa::Signature = sk.sign_prehash(&ch.card_input).unwrap();
    ch.verify(sig.to_der().as_bytes()).unwrap();

    // A signature over a different digest is well-formed DER but must not verify.
    let other: p256::ecdsa::Signature = sk.sign_prehash(&[0x11; 32]).unwrap();
    assert!(matches!(
        ch.verify(other.to_der().as_bytes()),
        Err(TestError::Mismatch(_))
    ));
}

#[test]
fn sign_round_trips_p384() {
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    let sk = p384::ecdsa::SigningKey::from_slice(&card_scalar::<48>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::Sign, KeyAlg::EccP384, &pubkey).unwrap();
    let sig: p384::ecdsa::Signature = sk.sign_prehash(&ch.card_input).unwrap();
    ch.verify(sig.to_der().as_bytes()).unwrap();
}

#[test]
fn sign_round_trips_p521() {
    use p521::ecdsa::signature::hazmat::PrehashSigner;
    let sk = p521::ecdsa::SigningKey::from_slice(&card_scalar::<66>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::Sign, KeyAlg::EccP521, &pubkey).unwrap();
    let sig: p521::ecdsa::Signature = sk.sign_prehash(&ch.card_input).unwrap();
    ch.verify(sig.to_der().as_bytes()).unwrap();

    // A signature over a different digest is well-formed DER but must not verify.
    let other: p521::ecdsa::Signature = sk.sign_prehash(&[0x11; 64]).unwrap();
    assert!(matches!(
        ch.verify(other.to_der().as_bytes()),
        Err(TestError::Mismatch(_))
    ));
}

#[test]
fn sign_round_trips_ed25519() {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(&card_scalar::<32>());
    let pubkey = PublicKey::Ecc {
        point: sk.verifying_key().to_bytes().to_vec(),
    };
    let ch = prepare(SelfTest::Sign, KeyAlg::Ed25519, &pubkey).unwrap();
    // Ed25519 signs the whole message, which is exactly `card_input`.
    let sig = sk.sign(&ch.card_input);
    ch.verify(&sig.to_bytes()).unwrap();

    let mut bad = sig.to_bytes();
    bad[0] ^= 0x01;
    assert!(matches!(ch.verify(&bad), Err(TestError::Mismatch(_))));
}

// --- Gating --------------------------------------------------------

#[test]
fn supports_matrix() {
    assert!(supports(SelfTest::Decrypt, KeyAlg::Rsa2048));
    assert!(!supports(SelfTest::Decrypt, KeyAlg::EccP256));
    assert!(supports(SelfTest::KeyAgree, KeyAlg::EccP384));
    assert!(supports(SelfTest::KeyAgree, KeyAlg::EccP521));
    assert!(supports(SelfTest::KeyAgree, KeyAlg::X25519));
    assert!(!supports(SelfTest::KeyAgree, KeyAlg::Ed25519));
    assert!(supports(SelfTest::Sign, KeyAlg::EccP521));
    assert!(supports(SelfTest::Sign, KeyAlg::Ed25519));
    assert!(!supports(SelfTest::Sign, KeyAlg::X25519));
    assert!(!supports(SelfTest::Decrypt, KeyAlg::EccP521));
}

#[test]
fn prepare_rejects_unsupported_combo() {
    let pubkey = PublicKey::Ecc {
        point: vec![0x04; 65],
    };
    assert!(matches!(
        prepare(SelfTest::Decrypt, KeyAlg::EccP256, &pubkey),
        Err(TestError::Unsupported(SelfTest::Decrypt, KeyAlg::EccP256))
    ));
}

// --- full run: every applicable op, others skipped --------------------

#[test]
fn run_rsa_covers_decrypt_and_sign_skips_key_agree() {
    let key = card_rsa();
    let k = key.size();
    let results = run(
        KeyAlg::Rsa1024,
        &rsa_pub(&key),
        |_op, input| -> Result<Vec<u8>, String> { Ok(rsa_raw(input, &key, k)) },
    );
    assert_eq!(
        results,
        vec![
            (SelfTest::Decrypt, Outcome::Passed),
            (SelfTest::KeyAgree, Outcome::Skipped(KeyAlg::Rsa1024)),
            (SelfTest::Sign, Outcome::Passed),
        ]
    );
    let report = format_report(&results);
    assert!(report.contains("Decrypt: passed"));
    assert!(report.contains("Key Agree: skipped \u{2014} not supported for RSA-1024 keys"));
    assert!(!results.iter().any(|(_, r)| r.is_failure()));
}

#[test]
fn run_p256_covers_key_agree_and_sign_skips_decrypt() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let secret = p256::SecretKey::from_slice(&card_scalar::<32>()).unwrap();
    let sk = p256::ecdsa::SigningKey::from_slice(&card_scalar::<32>()).unwrap();
    let pubkey = PublicKey::Ecc {
        point: secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
    };
    let results = run(
        KeyAlg::EccP256,
        &pubkey,
        |op, input| -> Result<Vec<u8>, String> {
            if op.is_key_agreement() {
                let their = p256::PublicKey::from_sec1_bytes(input).unwrap();
                Ok(
                    p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), their.as_affine())
                        .raw_secret_bytes()
                        .to_vec(),
                )
            } else {
                let sig: p256::ecdsa::Signature = sk.sign_prehash(input).unwrap();
                Ok(sig.to_der().as_bytes().to_vec())
            }
        },
    );
    assert_eq!(
        results,
        vec![
            (SelfTest::Decrypt, Outcome::Skipped(KeyAlg::EccP256)),
            (SelfTest::KeyAgree, Outcome::Passed),
            (SelfTest::Sign, Outcome::Passed),
        ]
    );
}

#[test]
fn run_reports_a_card_failure_as_failed_not_a_panic() {
    let key = card_rsa();
    let results = run(
        KeyAlg::Rsa1024,
        &rsa_pub(&key),
        |_op, _input| -> Result<Vec<u8>, String> { Err("card said no".to_string()) },
    );
    assert!(matches!(
        results[0],
        (SelfTest::Decrypt, Outcome::Failed(_))
    ));
    assert_eq!(
        results[1],
        (SelfTest::KeyAgree, Outcome::Skipped(KeyAlg::Rsa1024))
    );
    assert!(results.iter().any(|(_, r)| r.is_failure()));
}

// --- verify_signature: a card's signature over a block the host prepared --

/// The block an RSA card is sent for a certificate or a request: PKCS#1 v1.5
/// over a SHA-256 digest. Any 32 bytes serve as the digest here.
fn rsa_block(fill: u8, k: usize) -> Vec<u8> {
    keyroost_piv::x509::pkcs1_v15_sha256(&[fill; 32], k)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn verify_signature_accepts_the_rsa_block_the_key_signed() {
    let key = card_rsa();
    let k = key.size();
    let block = rsa_block(0xA5, k);
    let sig = rsa_raw(&block, &key, k);
    verify_signature(KeyAlg::Rsa1024, &rsa_pub(&key), &block, &sig).unwrap();

    // The length that counts is the modulus's own, not the buffer's: a
    // modulus carried with a leading zero byte is the same key.
    let mut modulus = vec![0x00];
    modulus.extend_from_slice(&key.n_bytes());
    let padded = PublicKey::Rsa {
        modulus,
        exponent: key.e_bytes().into_vec(),
    };
    verify_signature(KeyAlg::Rsa1024, &padded, &block, &sig).unwrap();
}

#[test]
fn verify_signature_refuses_an_rsa_signature_of_another_block() {
    let key = card_rsa();
    let k = key.size();
    let pubkey = rsa_pub(&key);
    let block = rsa_block(0xA5, k);

    // A correct signature, but of a block with another digest in it.
    let other = rsa_raw(&rsa_block(0x5A, k), &key, k);
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &pubkey, &block, &other),
        Err(TestError::Mismatch(SelfTest::Sign))
    );

    let mut bad = rsa_raw(&block, &key, k);
    bad[k / 2] ^= 0x01;
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &pubkey, &block, &bad),
        Err(TestError::Mismatch(SelfTest::Sign))
    );

    // The same DigestInfo and digest in another frame (one padding byte that
    // is not FF; block type 02): the whole block must come back byte for
    // byte, its digest alone is not enough.
    for (at, byte) in [(2, 0xFE), (1, 0x02)] {
        let mut framed = block.clone();
        framed[at] = byte;
        assert_eq!(framed[k - 51..], block[k - 51..]);
        let reply = rsa_raw(&framed, &key, k);
        verify_signature(KeyAlg::Rsa1024, &pubkey, &framed, &reply).unwrap();
        assert_eq!(
            verify_signature(KeyAlg::Rsa1024, &pubkey, &block, &reply),
            Err(TestError::Mismatch(SelfTest::Sign))
        );
    }
}

/// The case reported in #194: the reply is a well-formed PKCS#1 v1.5
/// signature made with the slot's key, but over a digest the card computed
/// itself (SHA-1 there), not the private-key operation on the block it was
/// sent. Such a reply verifies as a signature of its own block and must not
/// pass as one of the block that was sent.
#[test]
fn verify_signature_refuses_a_block_the_card_made_itself() {
    const SHA1_DIGESTINFO_PREFIX: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0x05, 0x00, 0x04, 0x14,
    ];
    let key = card_rsa();
    let k = key.size();
    let pubkey = rsa_pub(&key);
    let sent = rsa_block(0xA5, k);

    let mut own = vec![0x00, 0x01];
    own.resize(k - SHA1_DIGESTINFO_PREFIX.len() - 20 - 1, 0xFF);
    own.push(0x00);
    own.extend_from_slice(&SHA1_DIGESTINFO_PREFIX);
    own.extend_from_slice(&TEST_INPUT[..20]);
    assert_eq!(own.len(), k);
    let reply = rsa_raw(&own, &key, k);

    verify_signature(KeyAlg::Rsa1024, &pubkey, &own, &reply).unwrap();
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &pubkey, &sent, &reply),
        Err(TestError::Mismatch(SelfTest::Sign))
    );
}

#[test]
fn verify_signature_refuses_an_rsa_signature_of_the_wrong_length() {
    let key = card_rsa();
    let k = key.size();
    let pubkey = rsa_pub(&key);
    let block = rsa_block(0xA5, k);
    let sig = rsa_raw(&block, &key, k);

    let mut long = vec![0x00];
    long.extend_from_slice(&sig);
    for wrong in [&sig[..k - 1], &long[..], &[][..]] {
        assert_eq!(
            verify_signature(KeyAlg::Rsa1024, &pubkey, &block, wrong),
            Err(TestError::CardReply(
                "RSA signature is not as long as the modulus"
            ))
        );
    }
}

/// `s + n` gives the same block back as `s` under the public-key operation,
/// but is not a signature a certificate's verifier accepts (RFC 8017 §8.2.2
/// step 2), so it is refused here as well.
#[test]
fn verify_signature_refuses_an_rsa_signature_not_below_the_modulus() {
    /// Big-endian `a + b` at the width of `a`, `None` when it does not fit.
    fn add_be(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
        let mut out = a.to_vec();
        let mut carry = 0u16;
        for (o, b) in out.iter_mut().rev().zip(b.iter().rev()) {
            let sum = u16::from(*o) + u16::from(*b) + carry;
            *o = sum as u8;
            carry = sum >> 8;
        }
        (carry == 0).then_some(out)
    }

    let key = card_rsa();
    let k = key.size();
    let pubkey = rsa_pub(&key);
    let n = key.n_bytes();
    assert_eq!(n.len(), k);

    // About half of all signatures leave room for `+ n` within `k` bytes;
    // take the first block whose signature does.
    let (block, shifted) = (0u8..=255)
        .find_map(|fill| {
            let block = rsa_block(fill, k);
            let sig = rsa_raw(&block, &key, k);
            add_be(&sig, &n).map(|shifted| (block, shifted))
        })
        .expect("some signature leaves room for + n");
    // The public-key operation alone does give the block back.
    assert_eq!(
        rsa_public_op_with(&rsa_public_key(&n, &key.e_bytes()).unwrap(), &shifted, k),
        block
    );
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &pubkey, &block, &shifted),
        Err(TestError::CardReply(
            "RSA signature is not below the modulus"
        ))
    );
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &pubkey, &block, &n),
        Err(TestError::CardReply(
            "RSA signature is not below the modulus"
        ))
    );
}

/// One NIST curve: a DER signature over the digest that was sent passes, in
/// its low-`s` form and as its `(r, n - s)` twin (a certificate's verifier
/// takes either, and a card may return either); one over another digest, a
/// changed one, and a signature that is not DER do not.
///
/// The digest is not the self-test's own input, so a verifier that looked at
/// that input instead of the digest it was given fails here.
macro_rules! check_ecdsa {
    ($curve:ident, $alg:expr, $scalar_len:literal, $digest_len:literal) => {{
        use $curve::ecdsa::signature::hazmat::PrehashSigner;
        let sk = $curve::ecdsa::SigningKey::from_slice(&card_scalar::<$scalar_len>()).unwrap();
        let pubkey = PublicKey::Ecc {
            point: sk.verifying_key().to_sec1_point(false).as_bytes().to_vec(),
        };
        let digest = &[0x3C; $digest_len][..];
        assert_ne!(digest, &TEST_INPUT[..$digest_len]);
        let sig: $curve::ecdsa::Signature = sk.sign_prehash(digest).unwrap();
        let der = sig.to_der();
        verify_signature($alg, &pubkey, digest, der.as_bytes()).unwrap();

        let low = sig.normalize_s();
        let high = $curve::ecdsa::Signature::from_scalars(low.r(), -low.s()).unwrap();
        assert_ne!(low, high);
        assert!(sig == low || sig == high);
        for twin in [low, high] {
            verify_signature($alg, &pubkey, digest, twin.to_der().as_bytes()).unwrap();
        }

        let other: $curve::ecdsa::Signature = sk.sign_prehash(&[0x11; $digest_len]).unwrap();
        assert_eq!(
            verify_signature($alg, &pubkey, digest, other.to_der().as_bytes()),
            Err(TestError::Mismatch(SelfTest::Sign))
        );

        // The last byte is the low byte of `s`: still DER, another value.
        let mut bad = der.as_bytes().to_vec();
        *bad.last_mut().unwrap() ^= 0x01;
        assert_eq!(
            verify_signature($alg, &pubkey, digest, &bad),
            Err(TestError::Mismatch(SelfTest::Sign))
        );

        // The fixed-width `r || s` form is a signature, but not the DER one
        // that goes into a certificate.
        assert_eq!(
            verify_signature($alg, &pubkey, digest, &sig.to_bytes()),
            Err(TestError::CardReply("ECDSA signature is not valid DER"))
        );
    }};
}

#[test]
fn verify_signature_checks_ecdsa_over_the_digest_sent_p256() {
    check_ecdsa!(p256, KeyAlg::EccP256, 32, 32);
}

#[test]
fn verify_signature_checks_ecdsa_over_the_digest_sent_p384() {
    check_ecdsa!(p384, KeyAlg::EccP384, 48, 48);
}

#[test]
fn verify_signature_checks_ecdsa_over_the_digest_sent_p521() {
    check_ecdsa!(p521, KeyAlg::EccP521, 66, 64);
}

#[test]
fn verify_signature_checks_ed25519_over_the_message_sent() {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(&card_scalar::<32>());
    let pubkey = PublicKey::Ecc {
        point: sk.verifying_key().to_bytes().to_vec(),
    };
    // Ed25519 signs the message itself, of any length.
    let message = b"to be signed, as it is";
    let sig = sk.sign(message).to_bytes();
    verify_signature(KeyAlg::Ed25519, &pubkey, message, &sig).unwrap();

    assert_eq!(
        verify_signature(KeyAlg::Ed25519, &pubkey, b"another message", &sig),
        Err(TestError::Mismatch(SelfTest::Sign))
    );
    let mut bad = sig;
    bad[0] ^= 0x01;
    assert_eq!(
        verify_signature(KeyAlg::Ed25519, &pubkey, message, &bad),
        Err(TestError::Mismatch(SelfTest::Sign))
    );
    assert_eq!(
        verify_signature(KeyAlg::Ed25519, &pubkey, message, &sig[..63]),
        Err(TestError::CardReply("Ed25519 signature must be 64 bytes"))
    );
}

/// RFC 8032 section 7.1, test 1: the empty message.
#[test]
fn verify_signature_accepts_the_rfc_8032_test_1_vector() {
    use ed25519_dalek::Signer;
    let secret = unhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let public = unhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    let signature = unhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
         5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    );
    // The vector is the RFC's: the key signs the empty message to it.
    let sk = ed25519_dalek::SigningKey::from_bytes(&secret.try_into().unwrap());
    assert_eq!(sk.verifying_key().to_bytes().as_slice(), public);
    assert_eq!(sk.sign(b"").to_bytes().as_slice(), signature);

    let pubkey = PublicKey::Ecc { point: public };
    verify_signature(KeyAlg::Ed25519, &pubkey, b"", &signature).unwrap();
    assert_eq!(
        verify_signature(KeyAlg::Ed25519, &pubkey, b"\x72", &signature),
        Err(TestError::Mismatch(SelfTest::Sign))
    );
}

/// RFC 6979 appendix A.2.5: P-256 with SHA-256, the message "sample". Its `s`
/// is in the upper half of the curve's order, so it also shows that such a
/// signature passes. `keyroost-transport`'s tests use the same vector.
#[test]
fn verify_signature_accepts_the_rfc_6979_p256_vector() {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    let private = unhex("C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721");
    let point = unhex(
        "04\
         60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6\
         7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299",
    );
    // SHA-256("sample"), the digest a card is sent.
    let digest = unhex("AF2BDBE1AA9B6EC1E2ADE1D694F41FC71A831D0268E9891562113D8A62ADD1BF");
    let r_s = unhex(
        "EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716\
         F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8",
    );
    // The vector is the RFC's: the key is the public point's, and signs the
    // digest to it.
    let sk = p256::ecdsa::SigningKey::from_slice(&private).unwrap();
    assert_eq!(
        sk.verifying_key().to_sec1_point(false).as_bytes(),
        point.as_slice()
    );
    let sig: p256::ecdsa::Signature = sk.sign_prehash(&digest).unwrap();
    assert_eq!(sig.to_bytes().as_slice(), r_s.as_slice());
    assert_ne!(sig.normalize_s(), sig, "s is in the upper half");

    let pubkey = PublicKey::Ecc { point };
    verify_signature(KeyAlg::EccP256, &pubkey, &digest, sig.to_der().as_bytes()).unwrap();
}

/// The cases where the check cannot be run at all: they are reported as such,
/// not as a signature that failed.
#[test]
fn verify_signature_reports_a_key_it_cannot_check_with() {
    let key = card_rsa();
    let k = key.size();
    let rsa = rsa_pub(&key);
    let block = rsa_block(0xA5, k);
    let sig = rsa_raw(&block, &key, k);
    let ec = PublicKey::Ecc {
        point: p256::SecretKey::from_slice(&card_scalar::<32>())
            .unwrap()
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
    };

    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &ec, &block, &sig),
        Err(TestError::BadPublicKey("expected an RSA public key"))
    );
    for alg in [
        KeyAlg::EccP256,
        KeyAlg::EccP384,
        KeyAlg::EccP521,
        KeyAlg::Ed25519,
    ] {
        assert_eq!(
            verify_signature(alg, &rsa, &TEST_INPUT[..32], &sig),
            Err(TestError::BadPublicKey("expected an EC public key"))
        );
    }

    // An even modulus is no RSA key; a P-256 point is none on P-384.
    let mut even = key.n_bytes().into_vec();
    *even.last_mut().unwrap() &= 0xFE;
    let even = PublicKey::Rsa {
        modulus: even,
        exponent: key.e_bytes().into_vec(),
    };
    assert_eq!(
        verify_signature(KeyAlg::Rsa1024, &even, &block, &sig),
        Err(TestError::BadPublicKey("invalid RSA public key"))
    );
    assert_eq!(
        verify_signature(KeyAlg::EccP384, &ec, &TEST_INPUT[..48], &sig),
        Err(TestError::BadPublicKey("malformed P-384 public point"))
    );
    let short = PublicKey::Ecc {
        point: vec![0x01; 31],
    };
    assert_eq!(
        verify_signature(KeyAlg::Ed25519, &short, b"", &[0u8; 64]),
        Err(TestError::BadPublicKey(
            "Ed25519 public key must be 32 bytes"
        ))
    );

    // X25519 agrees keys; it has no signature to check.
    assert_eq!(
        verify_signature(KeyAlg::X25519, &ec, b"", &[0u8; 64]),
        Err(TestError::Unsupported(SelfTest::Sign, KeyAlg::X25519))
    );
}
