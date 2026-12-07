//! Key types, key generation and OpenPGP v4 public-key bodies.
//!
//! A key set is three keys — sign (the primary), decrypt, authenticate — of
//! one [`KeyType`]. Each [`KeyPart`] knows how to write its public-key packet
//! body (byte-identical to what `keyroost-openpgp` hashes for the card's
//! fingerprint), its secret MPIs in GnuPG's layout, and the neutral
//! form the card import takes.

use keyroost_openpgp::{ecdh_kdf_params, AlgorithmInformation, Curve, EccKind, KeyAlg, KeyCrt};
use rsa::traits::{PrivateKeyParts, PublicKeyParts};
use rsa::{BoxedUint, PrivateKey};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::packet::{push_mpi, Reader};
use crate::Error;

type Result<T> = std::result::Result<T, Error>;

/// OpenPGP public-key algorithm ids (RFC 4880 §9.1, RFC 6637, RFC 8032 draft).
const ALGO_RSA: u8 = 1;
const ALGO_ECDH: u8 = 18;
const ALGO_ECDSA: u8 = 19;
const ALGO_EDDSA: u8 = 22;

/// The key types keyroost can create and back up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyType {
    Rsa2048,
    Rsa3072,
    Rsa4096,
    NistP256,
    NistP384,
    NistP521,
    Secp256k1,
    /// Ed25519 for signing and authentication, X25519 for decryption.
    Cv25519,
}

/// Said after a key goes onto a card without a public key to go with it
/// (one slot generated, or a bare RSA key file imported): the card records
/// the key's fingerprint and creation time, and GnuPG builds the matching
/// public key from them (its "Existing key from card" uses the card's
/// creation time). Checked with GnuPG 2.4 on a YubiKey: the public key it
/// made had the fingerprint keyroost recorded, and signed. GnuPG signs that
/// public key with the card's signature key, so it asks for the user PIN;
/// the Windows round's tester typed the admin PIN there and got "Bad PIN".
pub const GPG_PUBLIC_KEY_HINT: &str = "To use it with GnuPG, run \"gpg --card-status\", then \
     \"gpg --full-gen-key --expert\" and choose \"Existing key from card\". GnuPG asks for \
     the card's user PIN, not the admin PIN.";

impl KeyType {
    /// What to say about how long making these keys on the computer takes,
    /// when it is long enough to mention ("this can take a minute": an
    /// RSA-4096 prime search). The CLI's progress line and the app's form
    /// and status bar use the same words.
    pub fn slow_hint(self) -> Option<&'static str> {
        matches!(self, KeyType::Rsa4096).then_some("this can take a minute")
    }

    /// Every key type, in menu order.
    pub const ALL: [KeyType; 8] = [
        KeyType::Rsa2048,
        KeyType::Rsa3072,
        KeyType::Rsa4096,
        KeyType::NistP256,
        KeyType::NistP384,
        KeyType::NistP521,
        KeyType::Secp256k1,
        KeyType::Cv25519,
    ];

    /// Human label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            KeyType::Rsa2048 => "RSA-2048",
            KeyType::Rsa3072 => "RSA-3072",
            KeyType::Rsa4096 => "RSA-4096",
            KeyType::NistP256 => "NIST P-256",
            KeyType::NistP384 => "NIST P-384",
            KeyType::NistP521 => "NIST P-521",
            KeyType::Secp256k1 => "secp256k1",
            KeyType::Cv25519 => "Curve 25519",
        }
    }

    /// The word the CLI accepts for this type.
    #[must_use]
    pub const fn cli_name(self) -> &'static str {
        match self {
            KeyType::Rsa2048 => "rsa2048",
            KeyType::Rsa3072 => "rsa3072",
            KeyType::Rsa4096 => "rsa4096",
            KeyType::NistP256 => "nistp256",
            KeyType::NistP384 => "nistp384",
            KeyType::NistP521 => "nistp521",
            KeyType::Secp256k1 => "secp256k1",
            KeyType::Cv25519 => "ed25519",
        }
    }

    /// The card algorithm for this type in `crt`'s slot.
    #[must_use]
    pub const fn card_alg(self, crt: KeyCrt) -> KeyAlg {
        match self {
            KeyType::Rsa2048 => KeyAlg::Rsa2048,
            KeyType::Rsa3072 => KeyAlg::Rsa3072,
            KeyType::Rsa4096 => KeyAlg::Rsa4096,
            KeyType::NistP256 => KeyAlg::NistP256,
            KeyType::NistP384 => KeyAlg::NistP384,
            KeyType::NistP521 => KeyAlg::NistP521,
            KeyType::Secp256k1 => KeyAlg::Secp256k1,
            KeyType::Cv25519 => match crt {
                KeyCrt::Decrypt => KeyAlg::X25519,
                KeyCrt::Sign | KeyCrt::Auth => KeyAlg::Ed25519,
            },
        }
    }

    /// The first slot whose Algorithm Information (`FA`) lists algorithms
    /// but not this type's for it — the card would refuse the set there. A
    /// slot that lists nothing counts as unknown, not as a refusal.
    #[must_use]
    pub fn refused_slot(self, fa: &AlgorithmInformation) -> Option<KeyCrt> {
        [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth]
            .into_iter()
            .find(|&crt| {
                let algs = fa.key_algs(crt);
                !algs.is_empty() && !algs.contains(&self.card_alg(crt))
            })
    }

    /// The types a card takes in all three slots: every type when it
    /// publishes no Algorithm Information (`None`), otherwise those
    /// [`refused_slot`](Self::refused_slot) finds no slot against, in
    /// [`ALL`](Self::ALL) order.
    #[must_use]
    pub fn offered(fa: Option<&AlgorithmInformation>) -> Vec<KeyType> {
        match fa {
            None => KeyType::ALL.to_vec(),
            Some(fa) => KeyType::ALL
                .into_iter()
                .filter(|t| t.refused_slot(fa).is_none())
                .collect(),
        }
    }

    /// The type to use when none was chosen: Curve 25519 (GnuPG's default)
    /// when `offered` has it, else RSA-3072, else the first offered;
    /// `None` when nothing is offered.
    #[must_use]
    pub fn preferred(offered: &[KeyType]) -> Option<KeyType> {
        [KeyType::Cv25519, KeyType::Rsa3072]
            .into_iter()
            .find(|t| offered.contains(t))
            .or_else(|| offered.first().copied())
    }

    /// The key type a card algorithm belongs to; `None` for the card-only
    /// Brainpool curves.
    #[must_use]
    pub const fn from_key_alg(alg: KeyAlg) -> Option<KeyType> {
        match alg {
            KeyAlg::Rsa2048 => Some(KeyType::Rsa2048),
            KeyAlg::Rsa3072 => Some(KeyType::Rsa3072),
            KeyAlg::Rsa4096 => Some(KeyType::Rsa4096),
            KeyAlg::NistP256 => Some(KeyType::NistP256),
            KeyAlg::NistP384 => Some(KeyType::NistP384),
            KeyAlg::NistP521 => Some(KeyType::NistP521),
            KeyAlg::Secp256k1 => Some(KeyType::Secp256k1),
            KeyAlg::Ed25519 | KeyAlg::X25519 => Some(KeyType::Cv25519),
            KeyAlg::BrainpoolP256r1 | KeyAlg::BrainpoolP384r1 | KeyAlg::BrainpoolP512r1 => None,
        }
    }
}

/// The key material of one key. All integers are big-endian unless noted.
#[derive(Zeroize, ZeroizeOnDrop)]
#[non_exhaustive]
pub enum Material {
    /// RSA with `p < q` (OpenPGP's order). `u_pgp = p⁻¹ mod q` goes in the
    /// OpenPGP file; `u_card = q⁻¹ mod p` (PKCS#1 `qinv`) goes to the card.
    /// `dp = d mod (p-1)`, `dq = d mod (q-1)`.
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
        d: Vec<u8>,
        p: Vec<u8>,
        q: Vec<u8>,
        u_pgp: Vec<u8>,
        u_card: Vec<u8>,
        dp: Vec<u8>,
        dq: Vec<u8>,
    },
    /// ECDSA on a Weierstrass curve; `d` padded to the field length, `point`
    /// SEC1 uncompressed `04||X||Y`.
    Ecdsa {
        #[zeroize(skip)]
        curve: Curve,
        d: Vec<u8>,
        point: Vec<u8>,
    },
    /// ECDH. Weierstrass curves as for [`Material::Ecdsa`]; for X25519 `d` is
    /// the 32-byte RFC 7748 (little-endian) scalar and `point` the 32-byte
    /// u-coordinate (no `0x40` prefix). `kdf` is the public body's KDF
    /// field as stored (`03 01 <hash> <cipher>`): keyroost writes
    /// [`ecdh_kdf_params`], but a key read from a file keeps its own
    /// (GnuPG picks AES-256 for P-384, for one), because the fingerprint
    /// hashes it.
    Ecdh {
        #[zeroize(skip)]
        curve: Curve,
        d: Vec<u8>,
        point: Vec<u8>,
        #[zeroize(skip)]
        kdf: [u8; 4],
    },
    /// Ed25519: the 32-byte seed and the 32-byte public key.
    EdDsa { seed: [u8; 32], point: [u8; 32] },
}

/// One key of a set: its material and creation time.
pub struct KeyPart {
    pub material: Material,
    pub created: u32,
}

/// Key material in the form the card import takes, without transport types.
// Only the `card` feature's import uses it (and the tests).
#[cfg_attr(not(feature = "card"), allow(dead_code))]
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) enum CardKey {
    /// PKCS#1 CRT components; `u = q⁻¹ mod p`.
    Rsa {
        e: Vec<u8>,
        p: Vec<u8>,
        q: Vec<u8>,
        u: Vec<u8>,
        dp: Vec<u8>,
        dq: Vec<u8>,
        n: Vec<u8>,
    },
    /// ECC private scalar (big-endian, zero-padded to the field length) and
    /// public point. X25519's scalar is the RFC 7748 bytes reversed here,
    /// the same as the file MPI. A YubiKey 5 (firmware 5.7.4) takes this
    /// order: after importing it, the card's READ PUBLIC KEY returned the
    /// same X25519 point as `point`, and the registered fingerprints
    /// matched (both the extended-length and the command-chaining paths).
    Ecc { scalar: Vec<u8>, point: Vec<u8> },
    /// Ed25519 seed.
    Ed25519 { seed: [u8; 32] },
}

fn mismatch() -> Error {
    Error::Malformed("key does not match its public part")
}

/// Bytes of a field element (and private scalar) on `curve`.
const fn field_len(curve: Curve) -> usize {
    match curve {
        Curve::NistP384 | Curve::BrainpoolP384r1 => 48,
        Curve::NistP521 => 66,
        Curve::BrainpoolP512r1 => 64,
        _ => 32,
    }
}

/// Left-pad a big-endian value to `len` bytes (MPI encoding strips leading
/// zeros).
fn left_pad(v: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>> {
    let pad = len
        .checked_sub(v.len())
        .ok_or(Error::Malformed("secret value too long for its curve"))?;
    let mut out = Zeroizing::new(Vec::with_capacity(len));
    out.resize(pad, 0);
    out.extend_from_slice(v);
    Ok(out)
}

fn reversed32(v: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for (o, b) in out.iter_mut().zip(v.iter().rev()) {
        *o = *b;
    }
    out
}

/// SEC1 uncompressed public point for the Weierstrass scalar `d`.
fn ec_point(curve: Curve, d: &[u8]) -> Result<Vec<u8>> {
    // p256, p384, k256 and p521 share one `elliptic-curve`, so this import
    // covers all four curves.
    use p256::elliptic_curve::sec1::ToSec1Point;
    Ok(match curve {
        Curve::NistP256 => p256::SecretKey::from_slice(d)
            .map_err(|_| mismatch())?
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        Curve::NistP384 => p384::SecretKey::from_slice(d)
            .map_err(|_| mismatch())?
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        Curve::Secp256k1 => k256::SecretKey::from_slice(d)
            .map_err(|_| mismatch())?
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        Curve::NistP521 => p521::SecretKey::from_slice(d)
            .map_err(|_| mismatch())?
            .public_key()
            .to_sec1_point(false)
            .as_bytes()
            .to_vec(),
        _ => return Err(Error::Unsupported("curve")),
    })
}

/// A fresh random private scalar on a Weierstrass curve, field-length bytes.
fn ec_random(curve: Curve) -> Result<Zeroizing<Vec<u8>>> {
    use p256::elliptic_curve::Generate;
    fn take(mut b: impl AsMut<[u8]>) -> Zeroizing<Vec<u8>> {
        let v = Zeroizing::new(b.as_mut().to_vec());
        b.as_mut().zeroize();
        v
    }
    // The curve crates draw from the OS RNG themselves (their `getrandom`
    // feature); a failure is an error, as in [`fill_random`].
    let rng = |e: getrandom::Error| Error::Crypto(format!("no OS randomness: {e}"));
    Ok(match curve {
        Curve::NistP256 => take(
            p256::SecretKey::from(p256::NonZeroScalar::try_generate().map_err(rng)?).to_bytes(),
        ),
        Curve::NistP384 => take(
            p384::SecretKey::from(p384::NonZeroScalar::try_generate().map_err(rng)?).to_bytes(),
        ),
        Curve::Secp256k1 => take(
            k256::SecretKey::from(k256::NonZeroScalar::try_generate().map_err(rng)?).to_bytes(),
        ),
        Curve::NistP521 => take(
            p521::SecretKey::from(p521::NonZeroScalar::try_generate().map_err(rng)?).to_bytes(),
        ),
        _ => return Err(Error::Unsupported("curve")),
    })
}

/// RSA material from `n, e, d` and the two primes in any order: orders them
/// `p < q`, checks they make a valid key, and derives both CRT coefficients.
/// `d` is kept as given (see [`rsa_private_key`] for `d ≥ n`).
fn rsa_material(n: &[u8], e: &[u8], d: &[u8], a: &[u8], b: &[u8]) -> Result<Material> {
    let secret = |x: &[u8]| rsa_secret(x, n).ok_or_else(mismatch);
    let (a, b, d) = (secret(a)?, secret(b)?, secret(d)?);
    let (p, q) = if *a < *b { (a, b) } else { (b, a) };
    // Checks n = p*q and that d inverts e modulo each prime minus one, and
    // precomputes dp, dq and the CRT coefficient.
    let key = rsa_private_key(n, e, &d, &p, &q).map_err(|_| mismatch())?;
    key.validate().map_err(|_| mismatch())?;
    // The key keeps the primes in the order given: `[p, q]`.
    let primes = key.primes();
    let u_pgp =
        Zeroizing::new(Option::from(primes[0].invert_odd_mod(&primes[1])).ok_or_else(mismatch)?);
    let u_card = Zeroizing::new(key.crt_coefficient().ok_or_else(mismatch)?);
    Ok(Material::Rsa {
        n: minimal_be(key.n()),
        e: minimal_be(key.e()),
        d: minimal_be(&d),
        p: minimal_be(&p),
        q: minimal_be(&q),
        u_pgp: minimal_be(&u_pgp),
        u_card: minimal_be(&u_card),
        dp: minimal_be(key.dp().ok_or_else(mismatch)?),
        dq: minimal_be(key.dq().ok_or_else(mismatch)?),
    })
}

/// A secret RSA integer (`d`, `p`, `q`) decoded at the width of the modulus
/// `n`, the width the key keeps it at, so building the key does not copy it
/// into a buffer of another size and leave the first one unwiped. Leading
/// zero bytes of both are ignored: an MPI may overstate its bit count (a
/// hand-made backup), and the constructor sizes everything by `n`'s real
/// width. A value longer than `n` keeps its own width. `None` only for an
/// absurd length.
pub(crate) fn rsa_secret(x: &[u8], n: &[u8]) -> Option<Zeroizing<BoxedUint>> {
    let (x, n) = (trim_zeros(x), trim_zeros(n));
    let bits = |v: &[u8]| u32::try_from(v.len()).ok()?.checked_mul(8);
    // At least one byte's width, so an empty MPI still makes an integer.
    let width = bits(n)?.max(bits(x)?).max(8);
    BoxedUint::from_be_slice(x, width).ok().map(Zeroizing::new)
}

/// `x` without its leading zero bytes; zero keeps one byte, as in
/// [`minimal_be`].
fn trim_zeros(x: &[u8]) -> &[u8] {
    let start = x
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(x.len().saturating_sub(1));
    &x[start..]
}

/// The RSA private key from `n, e, d` and the primes in the order given,
/// built so that it takes every key `rsa` 0.9 took: with the wide-primes
/// constructor, for every key, so primes that are not each at most half the
/// modulus width are fine, and from [`usable_d`], so a `d ≥ n` is fine.
pub(crate) fn rsa_private_key(
    n: &[u8],
    e: &[u8],
    d: &BoxedUint,
    p: &BoxedUint,
    q: &BoxedUint,
) -> core::result::Result<PrivateKey, rsa::Error> {
    let n = BoxedUint::from_be_slice_vartime(trim_zeros(n));
    let d = usable_d(d, &n, p, q);
    PrivateKey::from_components_with_wide_primes(
        n,
        BoxedUint::from_be_slice_vartime(e),
        d,
        vec![p.clone(), q.clone()],
    )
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
fn usable_d(d: &BoxedUint, n: &BoxedUint, p: &BoxedUint, q: &BoxedUint) -> BoxedUint {
    if *d < *n {
        return d.clone();
    }
    let one = BoxedUint::one();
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

/// `x` as minimal big-endian bytes (a single `0x00` for zero), the form
/// OpenPGP MPIs and the card take. The `rsa` integers are fixed-width; the
/// full-width serialization is wiped once the leading zeros are cut off.
fn minimal_be(x: &BoxedUint) -> Vec<u8> {
    let full = Zeroizing::new(x.to_be_bytes());
    let start = full
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(full.len().saturating_sub(1));
    full[start..].to_vec()
}

/// Fill `buf` from the operating system's random source.
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf)
        .map_err(|e| Error::Crypto(format!("the system's random number source failed: {e}")))
}

/// Generate an RSA key of `bits`. A failing random source is an error.
fn rsa_generate(bits: usize) -> Result<Material> {
    // Probe the source first so a source that is already down reports the
    // same error as everywhere else in this crate; one that fails partway
    // through the prime search comes back as an `rsa` error.
    fill_random(&mut [0u8; 1])?;
    let key =
        PrivateKey::new(&mut getrandom::SysRng, bits).map_err(|e| Error::Crypto(e.to_string()))?;
    let primes = key.primes();
    let (a, b) = (
        Zeroizing::new(minimal_be(&primes[0])),
        Zeroizing::new(minimal_be(&primes[1])),
    );
    let d = Zeroizing::new(minimal_be(key.d()));
    rsa_material(&minimal_be(key.n()), &minimal_be(key.e()), &d, &a, &b)
}

fn weierstrass(curve: Curve, ecdh: bool) -> Result<Material> {
    let d = ec_random(curve)?;
    let point = ec_point(curve, &d)?;
    let d = d.to_vec();
    Ok(if ecdh {
        Material::Ecdh {
            curve,
            d,
            point,
            kdf: ecdh_kdf_params(curve),
        }
    } else {
        Material::Ecdsa { curve, d, point }
    })
}

fn ed25519_from_seed(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

fn ed25519_generate() -> Result<Material> {
    let mut seed = [0u8; 32];
    fill_random(&mut seed)?;
    let point = ed25519_from_seed(&seed);
    Ok(Material::EdDsa { seed, point })
}

fn x25519_point(d_le: &[u8; 32]) -> [u8; 32] {
    let secret = x25519_dalek::StaticSecret::from(*d_le);
    x25519_dalek::PublicKey::from(&secret).to_bytes()
}

fn x25519_generate() -> Result<Material> {
    // A uniformly random 32-byte string, as `StaticSecret`'s own generator
    // makes.
    let mut d = Zeroizing::new([0u8; 32]);
    fill_random(&mut d[..])?;
    // Store the clamped scalar, as GnuPG does; X25519 clamps anyway, so the
    // public key is unchanged.
    d[0] &= 0xF8;
    d[31] &= 0x7F;
    d[31] |= 0x40;
    let point = x25519_point(&d).to_vec();
    Ok(Material::Ecdh {
        curve: Curve::X25519,
        d: d.to_vec(),
        point,
        kdf: ecdh_kdf_params(Curve::X25519),
    })
}

/// Generate a key set of type `t`: index 0 signs (the primary key), 1
/// decrypts, 2 authenticates.
pub(crate) fn generate(t: KeyType, created: u32) -> Result<[KeyPart; 3]> {
    let part = |material| KeyPart { material, created };
    let [s, d, a] = match t {
        KeyType::Rsa2048 | KeyType::Rsa3072 | KeyType::Rsa4096 => {
            let bits = usize::from(t.card_alg(KeyCrt::Sign).rsa_bits().unwrap_or(2048));
            [
                rsa_generate(bits)?,
                rsa_generate(bits)?,
                rsa_generate(bits)?,
            ]
        }
        KeyType::Cv25519 => [ed25519_generate()?, x25519_generate()?, ed25519_generate()?],
        _ => {
            let curve = t
                .card_alg(KeyCrt::Sign)
                .curve()
                .ok_or(Error::Unsupported("curve"))?;
            [
                weierstrass(curve, false)?,
                weierstrass(curve, true)?,
                weierstrass(curve, false)?,
            ]
        }
    };
    Ok([part(s), part(d), part(a)])
}

impl KeyPart {
    /// OpenPGP public-key algorithm id: 1 RSA, 18 ECDH, 19 ECDSA, 22 EdDSA.
    #[must_use]
    pub fn algo_id(&self) -> u8 {
        match self.material {
            Material::Rsa { .. } => ALGO_RSA,
            Material::Ecdh { .. } => ALGO_ECDH,
            Material::Ecdsa { .. } => ALGO_ECDSA,
            Material::EdDsa { .. } => ALGO_EDDSA,
        }
    }

    /// The v4 public-key packet body. Byte-identical to what
    /// `keyroost_openpgp::{rsa,ecc}_v4_fingerprint` hash, so the file and the
    /// card agree on the fingerprint.
    #[must_use]
    pub fn public_body(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(16 + 1024);
        v.push(0x04);
        v.extend_from_slice(&self.created.to_be_bytes());
        v.push(self.algo_id());
        let ecc = |v: &mut Vec<u8>, curve: Curve, point: &[u8]| {
            let oid = curve.oid();
            v.push(oid.len() as u8);
            v.extend_from_slice(oid);
            if curve.is_25519() {
                let mut p = Vec::with_capacity(33);
                p.push(0x40);
                p.extend_from_slice(point);
                push_mpi(v, &p);
            } else {
                push_mpi(v, point);
            }
        };
        match &self.material {
            Material::Rsa { n, e, .. } => {
                push_mpi(&mut v, n);
                push_mpi(&mut v, e);
            }
            Material::Ecdsa { curve, point, .. } => ecc(&mut v, *curve, point),
            Material::Ecdh {
                curve, point, kdf, ..
            } => {
                ecc(&mut v, *curve, point);
                v.extend_from_slice(kdf);
            }
            Material::EdDsa { point, .. } => ecc(&mut v, Curve::Ed25519, point),
        }
        v
    }

    /// v4 fingerprint: `SHA1(0x99 || len16 || body)`.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 20] {
        let body = self.public_body();
        let mut h = Vec::with_capacity(3 + body.len());
        h.push(0x99);
        h.extend_from_slice(&(body.len() as u16).to_be_bytes());
        h.extend_from_slice(&body);
        keyroost_proto::sha1::sha1(&h)
    }

    /// The key id: the last 8 bytes of the fingerprint.
    #[must_use]
    pub fn key_id(&self) -> [u8; 8] {
        let f = self.fingerprint();
        let mut id = [0u8; 8];
        id.copy_from_slice(&f[12..]);
        id
    }

    /// The secret MPIs in GnuPG's layout: RSA `d, p, q, u` (`u = p⁻¹ mod q`);
    /// ECDSA/ECDH `d`, with X25519's RFC 7748 scalar byte-reversed
    /// (big-endian), GnuPG's convention; EdDSA the seed.
    #[must_use]
    pub(crate) fn secret_mpis(&self) -> Zeroizing<Vec<u8>> {
        match &self.material {
            Material::Rsa { d, p, q, u_pgp, .. } => {
                let parts = [d, p, q, u_pgp];
                let len = parts.iter().map(|x| 2 + x.len()).sum();
                let mut out = Zeroizing::new(Vec::with_capacity(len));
                for x in parts {
                    push_mpi(&mut out, x);
                }
                out
            }
            Material::Ecdh {
                curve: Curve::X25519,
                d,
                ..
            } => {
                let be = reversed32(d);
                let mut out = Zeroizing::new(Vec::with_capacity(2 + 32));
                push_mpi(&mut out, &be[..]);
                out
            }
            Material::Ecdsa { d, .. } | Material::Ecdh { d, .. } => {
                let mut out = Zeroizing::new(Vec::with_capacity(2 + d.len()));
                push_mpi(&mut out, d);
                out
            }
            Material::EdDsa { seed, .. } => {
                let mut out = Zeroizing::new(Vec::with_capacity(2 + 32));
                push_mpi(&mut out, seed);
                out
            }
        }
    }

    /// Rebuild a key from its public-key packet body and its (decrypted)
    /// secret MPIs — the inverse of [`KeyPart::public_body`] and
    /// [`KeyPart::secret_mpis`]. The public part is recomputed from the
    /// secret and must match the body.
    pub(crate) fn from_secret(algo: u8, public_body: &[u8], secret_mpis: &[u8]) -> Result<KeyPart> {
        let mut r = Reader::new(public_body);
        if r.u8()? != 4 {
            return Err(Error::Unsupported("key version other than 4"));
        }
        let created = r.u32()?;
        if r.u8()? != algo {
            return Err(Error::Malformed("algorithm does not match the public key"));
        }
        let mut s = Reader::new(secret_mpis);
        let material = match algo {
            ALGO_RSA => {
                let (n, e) = (r.mpi()?, r.mpi()?);
                let (d, p, q) = (s.mpi()?, s.mpi()?, s.mpi()?);
                let _u = s.mpi()?; // recomputed from p and q
                rsa_material(n, e, d, p, q)?
            }
            ALGO_ECDH | ALGO_ECDSA | ALGO_EDDSA => {
                let oid_len = usize::from(r.u8()?);
                let curve = Curve::from_oid(r.take(oid_len)?).ok_or(Error::Unsupported("curve"))?;
                let point = r.mpi()?;
                let kind = EccKind::from_id(algo).ok_or(Error::Unsupported("algorithm"))?;
                let kdf = if kind == EccKind::Ecdh {
                    read_kdf(&mut r)?
                } else {
                    [0; 4]
                };
                ecc_material(kind, curve, point, s.mpi()?, kdf)?
            }
            _ => return Err(Error::Unsupported("public-key algorithm")),
        };
        if !r.is_empty() || !s.is_empty() {
            return Err(Error::Malformed("extra data after the key"));
        }
        Ok(KeyPart { material, created })
    }

    /// The key in the card-import form.
    #[must_use]
    #[cfg_attr(not(feature = "card"), allow(dead_code))]
    pub(crate) fn card_key(&self) -> CardKey {
        match &self.material {
            Material::Rsa {
                n,
                e,
                p,
                q,
                u_card,
                dp,
                dq,
                ..
            } => CardKey::Rsa {
                e: e.clone(),
                p: p.clone(),
                q: q.clone(),
                u: u_card.clone(),
                dp: dp.clone(),
                dq: dq.clone(),
                n: n.clone(),
            },
            Material::Ecdh {
                curve: Curve::X25519,
                d,
                point,
                ..
            } => CardKey::Ecc {
                scalar: reversed32(d).to_vec(),
                point: point.clone(),
            },
            Material::Ecdsa { d, point, .. } | Material::Ecdh { d, point, .. } => CardKey::Ecc {
                scalar: d.clone(),
                point: point.clone(),
            },
            Material::EdDsa { seed, .. } => CardKey::Ed25519 { seed: *seed },
        }
    }
}

/// Read the ECDH KDF field (RFC 6637 §9): length 3, reserved 0x01, hash
/// id, cipher id. Any hash and cipher ids are kept as given.
fn read_kdf(r: &mut Reader) -> Result<[u8; 4]> {
    if r.u8()? != 3 {
        return Err(Error::Unsupported("ECDH KDF field of unexpected length"));
    }
    if r.u8()? != 0x01 {
        return Err(Error::Unsupported("ECDH KDF field version"));
    }
    let (hash, cipher) = (r.u8()?, r.u8()?);
    Ok([0x03, 0x01, hash, cipher])
}

/// ECC material from a public point (as the packet carries it) and the
/// secret MPI value, checking that the two belong together.
/// `kdf` is the ECDH KDF field from the body (unused for ECDSA/EdDSA).
fn ecc_material(
    kind: EccKind,
    curve: Curve,
    point: &[u8],
    secret: &[u8],
    kdf: [u8; 4],
) -> Result<Material> {
    let bare25519 = || match point {
        [0x40, rest @ ..] if rest.len() == 32 => Ok(rest),
        _ => Err(Error::Malformed("bad Curve 25519 point")),
    };
    match (kind, curve) {
        (EccKind::EdDsa, Curve::Ed25519) => {
            let want = bare25519()?;
            let padded = left_pad(secret, 32)?;
            let mut seed = [0u8; 32];
            seed.copy_from_slice(&padded);
            let mat = Material::EdDsa {
                seed,
                point: ed25519_from_seed(&seed),
            };
            seed.zeroize();
            match &mat {
                Material::EdDsa { point, .. } if point[..] == *want => Ok(mat),
                _ => Err(mismatch()),
            }
        }
        (EccKind::Ecdh, Curve::X25519) => {
            let want = bare25519()?;
            let be = left_pad(secret, 32)?;
            let d = reversed32(&be);
            let got = x25519_point(&d);
            if got[..] != *want {
                return Err(mismatch());
            }
            Ok(Material::Ecdh {
                curve,
                d: d.to_vec(),
                point: got.to_vec(),
                kdf,
            })
        }
        (
            EccKind::Ecdh | EccKind::Ecdsa,
            Curve::NistP256 | Curve::NistP384 | Curve::NistP521 | Curve::Secp256k1,
        ) => {
            let d = left_pad(secret, field_len(curve))?;
            let got = ec_point(curve, &d)?;
            if got != point {
                return Err(mismatch());
            }
            let d = d.to_vec();
            Ok(if kind == EccKind::Ecdh {
                Material::Ecdh {
                    curve,
                    d,
                    point: got,
                    kdf,
                }
            } else {
                Material::Ecdsa {
                    curve,
                    d,
                    point: got,
                }
            })
        }
        (_, Curve::BrainpoolP256r1 | Curve::BrainpoolP384r1 | Curve::BrainpoolP512r1) => {
            Err(Error::Unsupported("Brainpool curves"))
        }
        _ => Err(Error::Malformed("curve does not fit the key's algorithm")),
    }
}

/// Test fixture for this crate's tests: an RSA key `rsa`'s plain
/// constructor refuses but every valid-key path here must take.
#[cfg(test)]
pub(crate) mod unbalanced {
    /// A valid RSA-2048 key (e = 65537) whose primes are 900 and 1148 bits, so
    /// they are not each at most half the modulus width (an unbalanced key).
    /// `rsa` 0.9 accepted such keys; keyroost must keep accepting them. Made
    /// once with a seeded Miller-Rabin search, d = e^-1 mod lcm(p-1, q-1).
    pub(crate) const N: &str = concat!(
        "e7a4948232aacee9d8e421089c9f7724b5acd39de97959674840ca8e87f4887a",
        "ca32fc87b33da3ed99352632ddffd0a3fdbd9cd05bf061bfdfcd4a6f0c8c00a6",
        "afca86ed715671b9b819e07e55636a6389fac64b523c500bafb7e6af27e12592",
        "012f99561e1933fdd856acfa5e1d8ff22b75bdbbd248853136fbbbc0ee7594c9",
        "c24bf2490779b2e148d18bea72be8471dfe58c59bd70b9c9e8e5450f98f917e2",
        "7925b027240098778ff59ca3fbafe36c6d2b9ba62bea60c2a1de776dcba6a759",
        "188c93d9f621fbc63acb6aac36c84248964819aa01a60c0f7d16f166f984a332",
        "7e39f0183d00643c34eb52837f008019bf5a08e3013d90791e24769cd8987999",
    );
    pub(crate) const D: &str = concat!(
        "1ac56170f5265ab4b9bf6ec66a247f5e679d3655461803523d8e586295d997e2",
        "da06bfbaf6a70170aa9fd2fef6bb738b5a5e4d36e2e34286cc7893394791d01a",
        "f38ed45e7176703d0aa6f9f41bcdfa2c1014a2916eab0004c3bd7d1c81df424a",
        "7016e651a6b79ab3c40a8b620199c8caae53a4295daed1538f83209ad272c41d",
        "f0f1ceb4494fb016d0f71b813d9ba02c925d3b56b93b3107d398aa748c1d4546",
        "7d97a4656c3bf586a5eaec9a873094d6cfdc56cba74594bb0b26a6fd9771930e",
        "7242f68ce8110e01dc15c0189c54d6b90e2fc0fb433265a6dae49c27fbd82b79",
        "e540f0862cd59a910dfe884c5dd3e5d08fdf40f14f6fc9c529bdde41eeed1a01",
    );
    pub(crate) const P: &str = concat!(
        "0fccec5c688fbbeb520f2abc05f78f39624d6706994736e24216b5f822f406b3",
        "27a737a1bda0dda924de56aacb9a5a7a95152a6470432f62dc431d019c776b43",
        "185e12664b888d2c33730d6fb6771056f168cb72a6da5ae382dcd12d75456b0f",
        "90fbf8c825df6d88c1cb88f0ad78725e01",
    );
    pub(crate) const Q: &str = concat!(
        "0ea9163db7a2819f40f91e53a4d88044e8a798bb1c15dad4a444f14a0a9cf638",
        "8abd456c4d8068a5afbde35cfc53bd12a2d72be1ca451994520f63a0beaf3deb",
        "30a07dacd59eb01550dc1a4778148ff743681b3f60dbe3e1214e3ca315d3e8c9",
        "882e5c4c1c19fb75f6bf5403d9a3799d694f62a1c95610afcb360a5734bcbf60",
        "6bf28749d5897796d303a00042b44b99",
    );

    pub(crate) fn unhex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// The fixture as key material. The primes go in larger first, so the
    /// `p < q` ordering is exercised too.
    pub(crate) fn material() -> super::Material {
        super::rsa_material(
            &unhex(N),
            &[0x01, 0x00, 0x01],
            &unhex(D),
            &unhex(Q),
            &unhex(P),
        )
        .expect("an unbalanced RSA key is accepted")
    }

    /// `d + (p−1)(q−1)`: the same key with a private exponent d ≥ n, which
    /// `rsa` 0.9 took and `rsa` 0.10 refuses. It works as `d` does.
    pub(crate) fn d_plus_phi(n: &[u8], d: &[u8], p: &[u8], q: &[u8]) -> Vec<u8> {
        use rsa::BoxedUint;
        let width = u32::try_from(n.len() * 8 + 64).unwrap();
        let int = |x: &[u8]| BoxedUint::from_be_slice(x, width).unwrap();
        let one = BoxedUint::one();
        let phi = int(p)
            .wrapping_sub(&one)
            .wrapping_mul(int(q).wrapping_sub(&one));
        let big = int(d).wrapping_add(&phi);
        assert!(big >= int(n), "d + φ(n) is at least n");
        big.to_be_bytes_trimmed_vartime().into_vec()
    }

    /// The fixture with d ≥ n (see [`d_plus_phi`]).
    pub(crate) fn big_d_material() -> super::Material {
        let (n, p, q) = (unhex(N), unhex(P), unhex(Q));
        super::rsa_material(
            &n,
            &[0x01, 0x00, 0x01],
            &d_plus_phi(&n, &unhex(D), &p, &q),
            &q,
            &p,
        )
        .expect("an RSA key with d ≥ n is accepted")
    }
}

#[cfg(test)]
mod tests {

    /// Only RSA-4096 takes long enough on the computer to say so.
    #[test]
    fn only_rsa_4096_is_slow_to_make() {
        for t in KeyType::ALL {
            assert_eq!(t.slow_hint().is_some(), t == KeyType::Rsa4096, "{t:?}");
        }
    }

    use super::*;
    use keyroost_openpgp::{Curve, EccKind, KeyCrt};

    /// RSA-3072/4096 keygen is slow; the `#[ignore]` test covers them.
    fn slow_rsa(t: KeyType) -> bool {
        matches!(t, KeyType::Rsa3072 | KeyType::Rsa4096)
    }

    #[test]
    fn gnupg_p384_ecdh_kdf_params_are_kept() {
        // GnuPG writes SHA-384 / AES-256 (03 01 09 09) for P-384 ECDH, where
        // ecdh_kdf_params gives AES-192. The file's bytes must survive.
        let parts = generate(KeyType::NistP384, 1_700_000_000).unwrap();
        let ours = &parts[1];
        let mut body = ours.public_body();
        let n = body.len();
        assert_eq!(body[n - 4..], [0x03, 0x01, 0x09, 0x08]);
        body[n - 1] = 0x09;
        let back = KeyPart::from_secret(ours.algo_id(), &body, &ours.secret_mpis()).unwrap();
        assert!(matches!(
            back.material,
            Material::Ecdh {
                kdf: [0x03, 0x01, 0x09, 0x09],
                ..
            }
        ));
        assert_eq!(back.public_body(), body);
        let mut h = vec![0x99];
        h.extend_from_slice(&(body.len() as u16).to_be_bytes());
        h.extend_from_slice(&body);
        assert_eq!(back.fingerprint(), keyroost_proto::sha1::sha1(&h));
        assert_ne!(back.fingerprint(), ours.fingerprint());
    }

    #[test]
    fn ecdh_kdf_field_with_trailing_or_bad_length_is_refused() {
        let parts = generate(KeyType::NistP256, 1).unwrap();
        let p = &parts[1];
        let mut extra = p.public_body();
        extra.push(0);
        assert!(matches!(
            KeyPart::from_secret(p.algo_id(), &extra, &p.secret_mpis()),
            Err(Error::Malformed("extra data after the key"))
        ));
        let mut bad = p.public_body();
        let n = bad.len();
        bad[n - 4] = 4;
        assert!(KeyPart::from_secret(p.algo_id(), &bad, &p.secret_mpis()).is_err());
    }

    #[test]
    fn fingerprints_agree_with_keyroost_openpgp_for_every_type() {
        for t in KeyType::ALL.into_iter().filter(|t| !slow_rsa(*t)) {
            let parts = generate(t, 1_700_000_000).unwrap();
            for (i, crt) in [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth]
                .into_iter()
                .enumerate()
            {
                let p = &parts[i];
                let card_side = match &p.material {
                    Material::Rsa { n, e, .. } => {
                        keyroost_openpgp::rsa_v4_fingerprint(n, e, p.created)
                    }
                    Material::Ecdsa { curve, point, .. } => keyroost_openpgp::ecc_v4_fingerprint(
                        EccKind::Ecdsa,
                        *curve,
                        point,
                        p.created,
                    ),
                    Material::Ecdh { curve, point, .. } => keyroost_openpgp::ecc_v4_fingerprint(
                        EccKind::Ecdh,
                        *curve,
                        point,
                        p.created,
                    ),
                    Material::EdDsa { point, .. } => keyroost_openpgp::ecc_v4_fingerprint(
                        EccKind::EdDsa,
                        Curve::Ed25519,
                        point,
                        p.created,
                    ),
                };
                assert_eq!(p.fingerprint(), card_side, "{t:?} {crt:?}");
                assert!(
                    t.card_alg(crt).ecc_kind(crt).is_ok() || t.card_alg(crt).rsa_bits().is_some()
                );
            }
        }
    }

    #[test]
    fn secret_mpis_round_trip_for_every_type() {
        for t in KeyType::ALL.into_iter().filter(|t| !slow_rsa(*t)) {
            for p in generate(t, 1).unwrap() {
                let body = p.public_body();
                let back = KeyPart::from_secret(p.algo_id(), &body, &p.secret_mpis()).unwrap();
                assert_eq!(back.fingerprint(), p.fingerprint());
            }
        }
    }

    #[test]
    fn rsa_parts_satisfy_both_crt_conventions() {
        let one = BoxedUint::one();
        let int = BoxedUint::from_be_slice_vartime;
        for part in generate(KeyType::Rsa2048, 1).unwrap() {
            let Material::Rsa {
                p,
                q,
                u_pgp,
                u_card,
                dp,
                dq,
                d,
                ..
            } = &part.material
            else {
                panic!("RSA key type gave non-RSA material");
            };
            let (p, q) = (int(p), int(q));
            let (u_pgp, u_card) = (int(u_pgp), int(u_card));
            let d = int(d);
            assert!(p < q, "OpenPGP wants p < q");
            let (p_nz, q_nz) = (p.to_nz().unwrap(), q.to_nz().unwrap());
            assert_eq!(u_pgp.mul_mod(&p, &q_nz), one, "u_pgp = p^-1 mod q");
            assert_eq!(u_card.mul_mod(&q, &p_nz), one, "u_card = q^-1 mod p");
            let p1 = p.wrapping_sub(&one).to_nz().unwrap();
            let q1 = q.wrapping_sub(&one).to_nz().unwrap();
            assert_eq!(int(dp), d.rem(&p1));
            assert_eq!(int(dq), d.rem(&q1));
        }
    }

    /// Slow (RSA-3072/4096 keygen); run explicitly with `--ignored`.
    #[test]
    #[ignore]
    fn large_rsa_types_round_trip_and_match_the_card() {
        for t in [KeyType::Rsa3072, KeyType::Rsa4096] {
            for p in generate(t, 1_700_000_000).unwrap() {
                let Material::Rsa { n, e, .. } = &p.material else {
                    panic!("RSA key type gave non-RSA material");
                };
                let bits = t.card_alg(KeyCrt::Sign).rsa_bits().unwrap();
                assert_eq!(n.len() * 8, usize::from(bits), "{t:?}");
                assert_eq!(
                    p.fingerprint(),
                    keyroost_openpgp::rsa_v4_fingerprint(n, e, p.created)
                );
                let back =
                    KeyPart::from_secret(p.algo_id(), &p.public_body(), &p.secret_mpis()).unwrap();
                assert_eq!(back.fingerprint(), p.fingerprint());
            }
        }
    }

    /// An RSA key whose primes are not each at most half the modulus width
    /// (900 and 1148 bits here) makes key material and round-trips through
    /// the secret-key packet, as with `rsa` 0.9.
    #[test]
    fn unbalanced_rsa_key_is_accepted() {
        use super::unbalanced::{unhex, P, Q};
        let material = unbalanced::material();
        let Material::Rsa { p, q, .. } = &material else {
            panic!("not RSA");
        };
        assert_eq!(*p, unhex(P), "p is the smaller prime");
        assert_eq!(*q, unhex(Q));
        let part = KeyPart {
            material,
            created: 1,
        };
        let back = KeyPart::from_secret(part.algo_id(), &part.public_body(), &part.secret_mpis())
            .expect("restores");
        assert_eq!(back.fingerprint(), part.fingerprint());
        assert_eq!(*back.secret_mpis(), *part.secret_mpis());
    }

    /// MPIs that overstate their bit count (leading zero bytes, as a
    /// hand-made backup might have) restore to the same key. The secrets are
    /// decoded at exactly the width the key keeps them at, so the `rsa`
    /// constructor makes no resized copy of them. The padding covers one
    /// extra byte (one more limb) and nine (two more limbs).
    #[test]
    fn zero_padded_rsa_mpis_restore_to_the_same_key() {
        use super::unbalanced::{unhex, D, N, P, Q};
        // An MPI of `v` with `pad` leading zero bytes, its bit count
        // counting them.
        let padded = |v: &[u8], pad: usize| {
            let v = trim_zeros(v);
            let bits = u16::try_from((v.len() + pad) * 8).unwrap();
            let mut out = bits.to_be_bytes().to_vec();
            out.resize(2 + pad, 0);
            out.extend_from_slice(v);
            out
        };
        let generated = match &generate(KeyType::Rsa2048, 1).unwrap()[0].material {
            Material::Rsa { n, d, p, q, .. } => [n.clone(), d.clone(), p.clone(), q.clone()],
            _ => panic!("not RSA"),
        };
        for [n, d, p, q] in [[unhex(N), unhex(D), unhex(P), unhex(Q)], generated] {
            let part = KeyPart {
                material: rsa_material(&n, &[1, 0, 1], &d, &p, &q).unwrap(),
                created: 1,
            };
            let Material::Rsa { u_pgp, .. } = &part.material else {
                panic!("not RSA");
            };
            let mut body = part.public_body()[..6].to_vec();
            body.extend(padded(&n, 3));
            body.extend(padded(&[1, 0, 1], 0));
            for pad in [1, 9] {
                let mut secret = padded(&d, pad);
                for v in [&p, &q, u_pgp] {
                    secret.extend(padded(v, pad));
                }
                let back = KeyPart::from_secret(part.algo_id(), &body, &secret)
                    .expect("padded MPIs restore");
                assert_eq!(back.fingerprint(), part.fingerprint(), "pad {pad}");
                assert_eq!(*back.secret_mpis(), *part.secret_mpis(), "pad {pad}");

                let padded_n = [vec![0; 3], n.clone()].concat();
                let width = |v: &[u8]| {
                    let v = [vec![0; pad], v.to_vec()].concat();
                    rsa_secret(&v, &padded_n).unwrap().bits_precision()
                };
                let key = rsa_private_key(
                    &padded_n,
                    &[1, 0, 1],
                    &rsa_secret(&d, &n).unwrap(),
                    &rsa_secret(&p, &n).unwrap(),
                    &rsa_secret(&q, &n).unwrap(),
                )
                .unwrap();
                assert_eq!(width(&d), key.d().bits_precision(), "pad {pad}");
                assert_eq!(width(&p), key.primes()[0].bits_precision(), "pad {pad}");
                assert_eq!(width(&q), key.primes()[1].bits_precision(), "pad {pad}");
            }
        }
    }

    /// A private exponent d ≥ n loads (as with `rsa` 0.9) and is kept as
    /// given; everything the card and the signer use is the same as for the
    /// usual d. Checked for the unbalanced fixture and a generated key, and
    /// through a restore of the secret MPIs.
    #[test]
    fn private_exponent_above_the_modulus_is_accepted() {
        use super::unbalanced::{d_plus_phi, unhex, D, N, P, Q};
        let generated = match &generate(KeyType::Rsa2048, 1).unwrap()[0].material {
            Material::Rsa { n, d, p, q, .. } => [n.clone(), d.clone(), p.clone(), q.clone()],
            _ => panic!("not RSA"),
        };
        for [n, d, p, q] in [[unhex(N), unhex(D), unhex(P), unhex(Q)], generated] {
            let usual = rsa_material(&n, &[1, 0, 1], &d, &p, &q).unwrap();
            let big_d = d_plus_phi(&n, &d, &p, &q);
            let material = rsa_material(&n, &[1, 0, 1], &big_d, &q, &p).expect("d ≥ n loads");
            // Every part but d, in order.
            let rest = |m: &Material| match m {
                Material::Rsa {
                    n,
                    e,
                    p,
                    q,
                    u_pgp,
                    u_card,
                    dp,
                    dq,
                    ..
                } => [n, e, p, q, u_pgp, u_card, dp, dq].map(|v| v.clone()),
                _ => panic!("not RSA"),
            };
            let d_of = |m: &Material| match m {
                Material::Rsa { d, .. } => d.clone(),
                _ => panic!("not RSA"),
            };
            assert_eq!(rest(&material), rest(&usual));
            assert_eq!(d_of(&material), big_d, "d is kept as given");
            assert_eq!(d_of(&usual), d, "a d < n is kept as given");
            let part = KeyPart {
                material,
                created: 1,
            };
            let back =
                KeyPart::from_secret(part.algo_id(), &part.public_body(), &part.secret_mpis())
                    .expect("restores");
            assert_eq!(*back.secret_mpis(), *part.secret_mpis());
        }
    }

    #[test]
    fn from_secret_refuses_a_secret_from_another_key() {
        for t in [
            KeyType::Rsa2048,
            KeyType::NistP256,
            KeyType::NistP521,
            KeyType::Cv25519,
        ] {
            let a = generate(t, 1).unwrap();
            let b = generate(t, 1).unwrap();
            for (x, y) in a.iter().zip(b.iter()) {
                let err = KeyPart::from_secret(x.algo_id(), &x.public_body(), &y.secret_mpis());
                assert!(
                    matches!(
                        err,
                        Err(Error::Malformed("key does not match its public part"))
                    ),
                    "{t:?}"
                );
            }
        }
    }

    #[test]
    fn x25519_secret_mpi_is_the_reversed_rfc7748_scalar() {
        let parts = generate(KeyType::Cv25519, 1).unwrap();
        let Material::Ecdh { d, .. } = &parts[1].material else {
            panic!("decrypt key of Curve 25519 is not ECDH");
        };
        let mpis = parts[1].secret_mpis();
        let mut be = d.clone();
        be.reverse();
        assert_eq!(&mpis[2..], &be[..]);
        // Clamped like GnuPG's: the top byte of the big-endian form is 0x40..0x7F.
        assert_eq!(mpis[2] & 0xC0, 0x40);
        let card = parts[1].card_key();
        let CardKey::Ecc { scalar, point } = &card else {
            panic!("X25519 card key is not ECC");
        };
        assert_eq!(*scalar, be);
        assert_eq!(point.len(), 32);
    }

    #[test]
    fn short_secret_mpis_are_padded_back_to_field_length() {
        // A P-521 or Ed25519 secret whose top byte is zero loses it in the
        // MPI; reading must pad it back. Generate until one shows up for
        // P-521 (top byte is 0 or 1, so about half of all keys).
        loop {
            let parts = generate(KeyType::NistP521, 1).unwrap();
            let p = &parts[0];
            let Material::Ecdsa { d, .. } = &p.material else {
                unreachable!()
            };
            if d[0] != 0 {
                continue;
            }
            let back =
                KeyPart::from_secret(p.algo_id(), &p.public_body(), &p.secret_mpis()).unwrap();
            let Material::Ecdsa { d: d2, .. } = &back.material else {
                unreachable!()
            };
            assert_eq!(d2.len(), 66);
            break;
        }
    }

    #[test]
    fn key_type_names_and_card_algorithms() {
        assert_eq!(KeyType::ALL.map(KeyType::label)[7], "Curve 25519");
        assert_eq!(KeyType::Cv25519.cli_name(), "ed25519");
        assert_eq!(KeyType::Cv25519.card_alg(KeyCrt::Decrypt), KeyAlg::X25519);
        assert_eq!(KeyType::Cv25519.card_alg(KeyCrt::Auth), KeyAlg::Ed25519);
        assert_eq!(
            KeyType::from_key_alg(KeyAlg::X25519),
            Some(KeyType::Cv25519)
        );
        assert_eq!(KeyType::from_key_alg(KeyAlg::BrainpoolP384r1), None);
        for t in KeyType::ALL {
            for crt in [KeyCrt::Sign, KeyCrt::Decrypt, KeyCrt::Auth] {
                assert_eq!(KeyType::from_key_alg(t.card_alg(crt)), Some(t));
            }
        }
    }
}
