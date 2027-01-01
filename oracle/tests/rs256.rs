//! RS256 against ring: the same decision on every key, message and signature.
//!
//! Run this with --release: making keys and signing is slow without it, so a
//! debug build ignores most of these tests.

use rattle_crypto::rsa_test_signing::RsaKeyPair as OurKeyPair;
use rattle_crypto::signature as ours;
use num_bigint_dig::{BigUint, ModInverse, RandPrime};
use oracle_crypto::{Prng, compared};
use ring::signature as real;
use rsa::pkcs8::EncodePrivateKey;

#[path = "../../src/test_keys.rs"]
mod test_keys;

/// The rand 0.8 view of a Prng, to generate primes with.
struct Random<'a>(&'a mut Prng);

impl rand_core::RngCore for Random<'_> {
    fn next_u32(&mut self) -> u32 {
        self.0.next() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.0.next()
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.bytes(out.len()));
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl rand_core::CryptoRng for Random<'_> {}

/// A key of our own making. `n` is a product of `primes`.
struct Key {
    n: BigUint,
    e: BigUint,
    d: BigUint,
    primes: Vec<BigUint>,
}

impl Key {
    /// A key of exactly `bits` bits, from `count` primes.
    fn generate(rng: &mut Prng, bits: usize, count: usize, e: u64) -> Key {
        let e = BigUint::from(e);
        let one = BigUint::from(1u32);
        loop {
            let mut primes: Vec<BigUint> = (0..count)
                .map(|i| Random(rng).gen_prime(bits * (i + 1) / count - bits * i / count))
                .collect();
            // The largest first, as ring wants them.
            primes.sort();
            primes.reverse();
            let n: BigUint = primes.iter().product();
            let phi: BigUint = primes.iter().map(|p| p - &one).product();
            let Some(d) = e.clone().mod_inverse(&phi).and_then(|d| d.to_biguint()) else {
                continue;
            };
            if n.bits() == bits {
                return Key { n, e, d, primes };
            }
        }
    }

    fn len(&self) -> usize {
        self.n.bits().div_ceil(8)
    }

    fn pkcs8(&self) -> Vec<u8> {
        rsa::RsaPrivateKey::from_components(
            self.n.clone(),
            self.e.clone(),
            self.d.clone(),
            self.primes.clone(),
        )
        .unwrap()
        .to_pkcs8_der()
        .unwrap()
        .as_bytes()
        .to_vec()
    }

    /// The number that opens to `encoded`, or None if that isn't below the
    /// modulus.
    fn sign_encoded(&self, encoded: &[u8]) -> Option<Vec<u8>> {
        let number = BigUint::from_bytes_be(encoded);
        (number < self.n).then(|| padded(&number.modpow(&self.d, &self.n), self.len()))
    }

    fn both(&self, message: &[u8], signature: &[u8]) -> bool {
        both(
            &self.n.to_bytes_be(),
            &self.e.to_bytes_be(),
            message,
            signature,
        )
    }
}

/// A number as at least `len` big-endian bytes.
fn padded(number: &BigUint, len: usize) -> Vec<u8> {
    let bytes = number.to_bytes_be();
    [vec![0; len.saturating_sub(bytes.len())], bytes].concat()
}

/// Verifies with both. True if both accept.
fn both(n: &[u8], e: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let real = real::RsaPublicKeyComponents { n, e }
        .verify(&real::RSA_PKCS1_2048_8192_SHA256, message, signature)
        .map_err(|e| e.to_string());
    let ours = ours::RsaPublicKeyComponents { n, e }
        .verify(&ours::RSA_PKCS1_2048_8192_SHA256, message, signature)
        .map_err(|e| e.to_string());
    assert_eq!(
        ours,
        real,
        "n {}\ne {}\nmessage {}\nsignature {}",
        hex(n),
        hex(e),
        hex(message),
        hex(signature)
    );
    ours.is_ok()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

const SHA256_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// 0, 1, padding up to `len`, 0 and `info`.
fn frame(len: usize, info: &[u8]) -> Vec<u8> {
    let mut out = vec![0xff; len];
    out[0] = 0;
    out[1] = 1;
    let start = len - info.len();
    out[start - 1] = 0;
    out[start..].copy_from_slice(info);
    out
}

/// Encodings of `message` that a lenient verifier might take, by name. Only the
/// first is right.
fn encodings(rng: &mut Prng, message: &[u8], len: usize) -> Vec<(&'static str, Vec<u8>)> {
    use ring::digest;
    let hash = digest::digest(&digest::SHA256, message);
    let hash = hash.as_ref();
    let info = [&SHA256_INFO, hash].concat();
    let right = frame(len, &info);
    let changed = |at: usize, to: u8| {
        let mut em = right.clone();
        em[at] = to;
        em
    };
    // DigestInfos of other shapes: an algorithm's content, then the hash's.
    let sequence = |algorithm: &[u8], hash: &[u8]| {
        let algorithm = [&[0x30, algorithm.len() as u8], algorithm].concat();
        let inner = [&algorithm[..], &[0x04, hash.len() as u8], hash].concat();
        frame(len, &[&[0x30, inner.len() as u8], &inner[..]].concat())
    };
    let sha256: &[u8] = &SHA256_INFO[4..15];
    // The padding cut to `padding` bytes, and `junk` in the room that leaves:
    // after the hash, or in place of the NULL parameters.
    let trailing = |padding: usize, junk: u8| {
        let mut em = vec![junk; len];
        let short = frame(3 + padding + info.len(), &info);
        em[..short.len()].copy_from_slice(&short);
        em
    };
    let parameters = |padding: usize, rng: &mut Prng| {
        // SEQUENCE { SEQUENCE { OID, OCTET STRING junk }, hash }, all with
        // two-byte lengths.
        let room = len - 3 - padding - 4 - 4 - sha256.len() - 4 - 34;
        let long = |tag: u8, n: usize| [tag, 0x82, (n >> 8) as u8, n as u8];
        let em = [
            &[0, 1][..],
            &vec![0xff; padding],
            &[0],
            &long(0x30, 4 + sha256.len() + 4 + room + 34),
            &long(0x30, sha256.len() + 4 + room),
            sha256,
            &long(0x04, room),
            &rng.bytes(room),
            &[0x04, 0x20],
            hash,
        ]
        .concat();
        assert_eq!(em.len(), len);
        em
    };
    let sha512 = digest::digest(&digest::SHA512, message);
    let sha1 = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, message);
    let null: &[u8] = &[0x05, 0x00];
    vec![
        ("right", right.clone()),
        ("no NULL parameters", sequence(sha256, hash)),
        (
            "NULL with a byte",
            sequence(&[sha256, &[0x05, 0x01, 0x00]].concat(), hash),
        ),
        (
            "empty parameters",
            sequence(&[sha256, &[0x30, 0x00]].concat(), hash),
        ),
        ("NULL twice", sequence(&[sha256, null, null].concat(), hash)),
        (
            "SHA-512's name",
            sequence(&[&sha256[..10], &[3], null].concat(), hash),
        ),
        (
            "SHA-224's name",
            sequence(&[&sha256[..10], &[4], null].concat(), hash),
        ),
        (
            "a short hash",
            sequence(&[sha256, null].concat(), &hash[..31]),
        ),
        (
            "a long hash",
            sequence(&[sha256, null].concat(), &[hash, &[0]].concat()),
        ),
        ("no hash", sequence(&[sha256, null].concat(), &[])),
        (
            "a SHA-512 signature",
            sequence(&[&sha256[..10], &[3], null].concat(), sha512.as_ref()),
        ),
        (
            "a SHA-1 signature",
            sequence(
                &[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00],
                sha1.as_ref(),
            ),
        ),
        ("the hash alone", frame(len, hash)),
        (
            "the message alone",
            frame(len, &message[..message.len().min(len - 11)]),
        ),
        (
            "a long-form length",
            frame(len, &[&[0x30, 0x81, 0x31], &info[2..]].concat()),
        ),
        (
            "an indefinite length",
            frame(len, &[&[0x30, 0x80], &info[2..], &[0, 0]].concat()),
        ),
        (
            "more after the hash",
            frame(len, &[&info[..], &[0]].concat()),
        ),
        ("trailing zeros", trailing(8, 0)),
        ("trailing junk", trailing(8, 0xa5)),
        ("trailing junk, no padding", trailing(0, 0xa5)),
        ("one byte of junk", trailing(len - info.len() - 4, 0x5a)),
        ("junk as parameters", parameters(8, rng)),
        ("junk as parameters, no padding", parameters(0, rng)),
        ("block type 0", changed(1, 0)),
        ("block type 2", changed(1, 2)),
        ("a first byte of 1", changed(0, 1)),
        (
            "a padding byte of 0xfe",
            changed(2 + rng.below(len - 60), 0xfe),
        ),
        ("a padding byte of 0", changed(2 + rng.below(len - 60), 0)),
        ("a last padding byte of 0", changed(len - info.len() - 2, 0)),
        ("no separator", changed(len - info.len() - 1, 0xff)),
        ("a separator of 1", changed(len - info.len() - 1, 1)),
        ("the bytes reversed", {
            let mut em = right.clone();
            em[2..].reverse();
            em
        }),
        ("shifted up", [&right[1..], &[0]].concat()),
        ("only padding", {
            let mut em = vec![0xff; len];
            em[0] = 0;
            em[1] = 1;
            em
        }),
    ]
}

/// The malformed encodings of a few messages, signed by hand.
fn malformed(name: &str, key: &Key, messages: usize, rng: &mut Prng) -> usize {
    let mut cases = 0;
    for _ in 0..messages {
        let message = rng.some_bytes(300);
        for (shape, encoded) in encodings(rng, &message, key.len()) {
            assert_eq!(encoded.len(), key.len(), "{shape}");
            if let Some(signature) = key.sign_encoded(&encoded) {
                let accepted = key.both(&message, &signature);
                assert_eq!(accepted, shape == "right", "{name}: {shape}");
                cases += 1;
            }
        }
    }
    cases
}

/// Damages good signatures in every way, and compares the decisions.
fn damaged(name: &str, key: &Key, good: &[(Vec<u8>, Vec<u8>)], cases: usize, seed: u64) {
    let mut rng = Prng::new(seed);
    let (n, e) = (key.n.to_bytes_be(), key.e.to_bytes_be());
    let other = Key::generate(&mut rng, 2048, 2, 65_537);
    let mut accepted = 0;
    for case in 0..cases {
        let (message, signature) = &good[case % good.len()];
        let (mut n, mut e) = (n.clone(), e.clone());
        let (mut message, mut signature) = (message.clone(), signature.clone());
        let number = BigUint::from_bytes_be(&signature);
        let len = signature.len();
        let flip = |rng: &mut Prng, bytes: &mut Vec<u8>| {
            let at = rng.below(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
        };
        // Only a case that happens to be left as it was may pass.
        let mut may_pass = false;
        match case % 24 {
            0..=3 => flip(&mut rng, &mut signature),
            4 | 5 => {
                message.push(0);
                flip(&mut rng, &mut message);
            }
            6 | 7 => flip(&mut rng, &mut n),
            8 => flip(&mut rng, &mut e),
            9 => {
                e = rng.some_bytes(8);
                may_pass = e == key.e.to_bytes_be();
            }
            10 => signature.truncate(rng.below(len)),
            11 => {
                signature.drain(..1 + rng.below(len));
            }
            12 => signature.extend(rng.bytes(1 + case % 9)),
            13 => signature = [vec![0; 1 + case % 9], signature].concat(),
            // The same residue, but not below the modulus.
            14 => signature = padded(&(&number + &key.n), len),
            15 => {
                let more = BigUint::from(rng.below(3));
                signature = padded(&(&key.n + more), len);
            }
            16 => signature = vec![0xff; len],
            17 => signature = padded(&(&key.n - &number), len),
            18 => signature = padded(&BigUint::from(rng.below(3)), len),
            19 => signature = rng.bytes(len),
            20 => {
                n = [vec![0; 1 + case % 9], n].concat();
                if rng.below(2) == 1 {
                    signature = [vec![0; n.len() - len], signature].concat();
                }
            }
            21 => e = [vec![0; 1 + case % 3], e].concat(),
            22 => match rng.below(5) {
                0 => n.clear(),
                1 => e.clear(),
                2 => n.truncate(rng.below(len)),
                3 => n = other.n.to_bytes_be(),
                _ => n.push(1),
            },
            // Another message's signature, or an untouched case.
            _ => {
                let at = rng.below(good.len());
                signature = good[at].1.clone();
                may_pass = good[at].0 == message;
            }
        }
        let ok = both(&n, &e, &message, &signature);
        assert_eq!(ok, may_pass, "{name}: damage {}", case % 24);
        accepted += usize::from(ok);
    }
    println!(
        "  {name}: {accepted} accepted by both, {} refused by both",
        cases - accepted
    );
    compared(&format!("RS256 {name}, damaged"), cases, seed);
}

/// Everything about one key that ring can sign with.
fn whole_key(name: &str, bits: usize, seed: u64) {
    let mut rng = Prng::new(seed);
    let key = Key::generate(&mut rng, bits, 2, 65_537);
    let pkcs8 = key.pkcs8();
    let real = real::RsaKeyPair::from_pkcs8(&pkcs8).unwrap();
    let ours = OurKeyPair::from_pkcs8(&pkcs8).unwrap();
    let public: real::RsaPublicKeyComponents<Vec<u8>> = real.public().into();
    assert_eq!((&ours.public().n, &ours.public().e), (&public.n, &public.e));

    let mut good = Vec::new();
    for _ in 0..2000 {
        let message = rng.some_bytes(400);
        let mut signature = vec![0; real.public().modulus_len()];
        real.sign(
            &real::RSA_PKCS1_SHA256,
            &ring::rand::SystemRandom::new(),
            &message,
            &mut signature,
        )
        .unwrap();
        // ring's by both, then ours by both. PKCS #1 v1.5 isn't random, so the
        // two are also the same bytes.
        assert!(key.both(&message, &signature));
        let signed = ours.sign(&message).unwrap();
        assert!(key.both(&message, &signed));
        assert_eq!(signed, signature);
        good.push((message, signature));
    }
    compared(
        &format!("RS256 {name}, signed by ring and by us"),
        4000,
        seed,
    );
    damaged(name, &key, &good, 24_000, seed + 1);
    let cases = malformed(name, &key, 20, &mut rng);
    compared(&format!("RS256 {name}, malformed padding"), cases, seed);
}

macro_rules! whole_keys {
    ($($name:ident, $bits:expr, $seed:expr;)*) => {$(
        #[test]
        #[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
        fn $name() {
            whole_key(stringify!($name), $bits, $seed);
        }
    )*};
}

whole_keys! {
    key_2048_a, 2048, 0x256_1000;
    key_2048_b, 2048, 0x256_2000;
    key_3072_a, 3072, 0x256_3000;
    key_3072_b, 3072, 0x256_4000;
    key_4096_a, 4096, 0x256_5000;
    key_4096_b, 4096, 0x256_6000;
}

/// The number whose cube is just below `number`.
fn cube_root(number: &BigUint) -> BigUint {
    let mut root = BigUint::from(0u32);
    for bit in (0..=number.bits() / 3).rev() {
        let next = &root + (BigUint::from(1u32) << bit);
        if &next * &next * &next <= *number {
            root = next;
        }
    }
    root
}

/// Exponents that ring verifies with but doesn't sign with, signed by hand, and
/// for 3 the forgeries that need no private key.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn small_and_large_exponents() {
    let seed = 0x256_7000;
    let mut rng = Prng::new(seed);
    let (mut forged, mut hand) = (0, 0);
    for (name, bits, e) in [
        ("2048 bits, e = 3", 2048, 3),
        ("3072 bits, e = 3", 3072, 3),
        ("2048 bits, e = 17", 2048, 17),
        ("2048 bits, e = 2^32 + 1", 2048, (1 << 32) + 1),
        ("2048 bits, e = 2^33 - 1", 2048, (1 << 33) - 1),
    ] {
        let key = Key::generate(&mut rng, bits, 2, e);
        hand += malformed(name, &key, 20, &mut rng);
        let good: Vec<(Vec<u8>, Vec<u8>)> = (0..100)
            .map(|_| {
                let message = rng.some_bytes(200);
                let right = encodings(&mut rng, &message, key.len()).remove(0).1;
                let signature = key.sign_encoded(&right).unwrap();
                assert!(key.both(&message, &signature));
                (message, signature)
            })
            .collect();
        damaged(name, &key, &good, 24_000, seed + e);
        if e != 3 {
            continue;
        }

        // Bleichenbacher, 2006: a cube that starts like an encoding whose
        // padding is too short, with junk after the hash.
        for _ in 0..200 {
            let message = rng.some_bytes(200);
            for (shape, encoded) in encodings(&mut rng, &message, key.len()) {
                let junk = match shape {
                    "trailing zeros" => 8,
                    "trailing junk, no padding" => 0,
                    _ => continue,
                };
                let fixed = 3 + junk + 51;
                // Round up by filling the junk with ones.
                let mut most = encoded.clone();
                most[fixed..].fill(0xff);
                let root = cube_root(&BigUint::from_bytes_be(&most));
                let cube = padded(&(&root * &root * &root), key.len());
                assert_eq!(cube[..fixed], encoded[..fixed], "{shape}: not a forgery");
                assert!(!key.both(&message, &padded(&root, key.len())), "{shape}");
                forged += 1;
            }
        }
        // A cube that ends in the right DigestInfo, with junk before it. Cubes
        // of odd numbers hit every odd residue, so the message needs an odd
        // hash.
        for _ in 0..200 {
            let message = loop {
                let message = rng.some_bytes(200);
                let hash = ring::digest::digest(&ring::digest::SHA256, &message);
                if hash.as_ref()[31] & 1 == 1 {
                    break message;
                }
            };
            let right = encodings(&mut rng, &message, key.len()).remove(0).1;
            let end = &right[key.len() - 52..];
            let want = BigUint::from_bytes_be(end);
            let mut root = BigUint::from(1u32);
            for bit in 1..end.len() * 8 {
                let mask = (BigUint::from(1u32) << (bit + 1)) - 1u32;
                if (&root * &root * &root) & &mask != &want & &mask {
                    root += BigUint::from(1u32) << bit;
                }
            }
            let cube = padded(&(&root * &root * &root), key.len());
            assert_eq!(&cube[key.len() - 52..], end, "not a forgery");
            assert!(!key.both(&message, &padded(&root, key.len())));
            forged += 1;
        }
    }
    compared("RS256 other exponents, malformed padding", hand, seed);
    compared(
        "RS256 forgeries for e = 3 (all refused by both)",
        forged,
        seed,
    );
}

/// Moduli on both sides of each limit, with good signatures.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn lengths_of_moduli() {
    let seed = 0x256_8000;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    for (bits, count, allowed) in [
        (1024, 2, false),
        (2032, 2, false),
        (2040, 2, false),
        // ring rounds up to whole bytes.
        (2041, 2, true),
        (2047, 2, true),
        (2049, 2, true),
        (2050, 2, true),
        (2112, 2, true),
        (3001, 2, true),
        (4097, 4, true),
        (6144, 6, true),
        (8185, 8, true),
        (8191, 8, true),
        (8192, 8, true),
        (8193, 8, false),
        (8200, 8, false),
        (8256, 8, false),
    ] {
        let key = Key::generate(&mut rng, bits, count, 65_537);
        for _ in 0..20 {
            let message = rng.some_bytes(200);
            let right = encodings(&mut rng, &message, key.len()).remove(0).1;
            let mut signature = key.sign_encoded(&right).unwrap();
            assert_eq!(key.both(&message, &signature), allowed, "{bits} bits");
            let at = rng.below(signature.len());
            signature[at] ^= 1 << rng.below(8);
            assert!(!key.both(&message, &signature));
            cases += 2;
        }
    }
    compared("RS256 lengths of moduli, 1024 to 8256 bits", cases, seed);
}

/// Exponents around each limit, each with a key and a signature of its own, and
/// that signature under exponents next to it.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn values_of_exponents() {
    let seed = 0x256_9000;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    // A signature of 1 opens to 1 under any exponent, so decisions on the
    // exponent alone need keys whose signatures are good.
    for e in [
        3u64,
        5,
        7,
        257,
        65_535,
        65_537,
        65_539,
        (1 << 32) - 1,
        (1 << 33) - 1,
        (1 << 33) + 1,
        (1 << 33) + 3,
        (1 << 40) - 1,
        (1 << 40) + 1,
    ] {
        // An exponent that shares a factor with the usual primes needs others.
        let key = Key::generate(&mut rng, 2048, 2, e);
        let message = rng.some_bytes(200);
        let right = encodings(&mut rng, &message, key.len()).remove(0).1;
        let signature = key.sign_encoded(&right).unwrap();
        assert_eq!(key.both(&message, &signature), e < 1 << 33, "{e}");
        for wrong in [0, 1, 2, e - 1, e + 1, e + 2, e << 1] {
            let wrong = BigUint::from(wrong).to_bytes_be();
            assert!(!both(&key.n.to_bytes_be(), &wrong, &message, &signature));
            cases += 1;
        }
        cases += 1;
    }
    compared("RS256 values of exponents", cases, seed);
}

/// Keys that ring refuses although the signature opens to the right encoding, so
/// that only the rule about the key can refuse it: an exponent of 1, even
/// exponents and even moduli.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn refused_keys_with_good_signatures() {
    let seed = 0x256_b000;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    let one = BigUint::from(1u32);
    let mut check = |key: &Key, message: &[u8], encoded: &[u8], allowed: bool| {
        let signature = key.sign_encoded(encoded).unwrap();
        let opened = BigUint::from_bytes_be(&signature).modpow(&key.e, &key.n);
        assert_eq!(padded(&opened, key.len()), encoded, "not a good signature");
        assert_eq!(key.both(message, &signature), allowed, "e = {}", key.e);
        cases += 1;
    };

    // Primes of 3 modulo 4 leave the squares a group of odd order, in which an
    // even exponent has an inverse.
    let mut prime = || loop {
        let p = Random(&mut rng).gen_prime(1024);
        if &p % 4u32 == BigUint::from(3u32) {
            return p;
        }
    };
    let (p, q) = (prime(), prime());
    let n = &p * &q;
    let half = |p: &BigUint| (p - &one) >> 1;
    let order = half(&p) * half(&q);
    let is_square = |number: &BigUint, p: &BigUint| number.modpow(&half(p), p) == one;
    for e in [1u64, 2, 4, 65_536, 2 * 65_537, 1 << 32, 65_537] {
        let e = BigUint::from(e);
        let d = e.clone().mod_inverse(&order).unwrap().to_biguint().unwrap();
        let key = Key {
            n: n.clone(),
            e,
            d,
            primes: vec![p.clone(), q.clone()],
        };
        let mut left = 20;
        while left > 0 {
            let message = rng.some_bytes(200);
            let right = encodings(&mut rng, &message, key.len()).remove(0).1;
            let number = BigUint::from_bytes_be(&right);
            if is_square(&number, &p) && is_square(&number, &q) {
                // 65537 shows that these signatures are otherwise fine.
                check(&key, &message, &right, key.e == BigUint::from(65_537u32));
                left -= 1;
            }
        }
    }

    // Two more primes and the factor 2.
    let mut even = Key::generate(&mut rng, 2048, 2, 65_537);
    even.n <<= 1;
    for _ in 0..20 {
        let message = rng.some_bytes(200);
        let right = encodings(&mut rng, &message, even.len()).remove(0).1;
        check(&even, &message, &right, false);
    }
    compared("RS256 refused keys, good signatures", cases, seed);
}

/// Google's Wycheproof vectors, all RSASSA-PKCS1-v1_5 sets.
#[test]
fn wycheproof_vectors() {
    use wycheproof::TestResult;
    use wycheproof::rsa_pkcs1_verify::{TestName, TestSet};
    let (mut sha256, mut accepted, mut others) = (0, 0, 0);
    for name in TestName::all() {
        let set = TestSet::load(name).unwrap();
        for group in set.test_groups {
            let ours = group.hash == wycheproof::HashFunction::Sha2_256;
            // The files write numbers with a sign bit.
            let strip = |bytes: &[u8]| {
                let zeros = bytes.iter().take_while(|&&b| b == 0).count();
                bytes[zeros..].to_vec()
            };
            let (n, e) = (strip(&group.key.n), strip(&group.key.e));
            for test in &group.tests {
                let ok = both(&n, &e, &test.msg, &test.sig);
                if !ours {
                    // Some of these are signed with SHA-256 on purpose.
                    if ok {
                        println!("  {name:?} {} signs SHA-256: {}", test.tc_id, test.comment);
                        assert_eq!(test.result, TestResult::Invalid);
                    }
                    others += 1;
                    continue;
                }
                match test.result {
                    TestResult::Valid => assert!(ok, "{name:?} {}", test.tc_id),
                    TestResult::Invalid => assert!(!ok, "{name:?} {}", test.tc_id),
                    TestResult::Acceptable => {
                        println!(
                            "  {name:?} {} is acceptable; both say {ok}: {}",
                            test.tc_id, test.comment
                        );
                    }
                }
                sha256 += 1;
                accepted += usize::from(ok);
            }
        }
    }
    println!("  {accepted} of {sha256} SHA-256 vectors accepted by both");
    compared("RS256 Wycheproof vectors for SHA-256", sha256, 0);
    compared("RS256 Wycheproof vectors for other hashes", others, 0);
}

/// Changed PKCS #8 documents. What ring takes we take; what we take besides has
/// damage that only shows in the numbers we don't read, or fails to sign.
#[test]
#[cfg_attr(debug_assertions, ignore = "slow: run with --release")]
fn changed_pkcs8() {
    let seed = 0x256_a000;
    let mut rng = Prng::new(seed);
    let whole = &test_keys::TEST_KEY_A;
    let right = OurKeyPair::from_pkcs8(whole)
        .unwrap()
        .sign(b"message")
        .unwrap();
    let (mut both_take, mut both_refuse, mut only_ours, mut unsigned) = (0, 0, 0, 0);
    // ring doesn't read the private exponent to sign, and we read only that.
    let (mut only_ring_signs, mut neither_signs) = (0, 0);
    for case in 0..6000 {
        let mut document = whole.to_vec();
        if case % 3 == 0 {
            rng.mutate(
                &mut document,
                &[0, 1, 2, 4, 0x30, 0x80, 0x81, 0x82, 0xa0, 0xff],
            );
        } else {
            // Mostly in the headers, where structure is.
            let at = if case % 3 == 1 {
                rng.below(40)
            } else {
                rng.below(document.len())
            };
            document[at] ^= 1 << rng.below(8);
        }
        let real = real::RsaKeyPair::from_pkcs8(&document);
        let ours = OurKeyPair::from_pkcs8(&document);
        match (real.is_ok(), ours) {
            (true, Ok(ours)) => {
                both_take += 1;
                let mut signature = vec![0; 256];
                let signed = real
                    .unwrap()
                    .sign(
                        &real::RSA_PKCS1_SHA256,
                        &ring::rand::SystemRandom::new(),
                        b"message",
                        &mut signature,
                    )
                    .is_ok();
                match (signed, ours.sign(b"message")) {
                    (true, Ok(ours)) => assert_eq!((&ours, &signature), (&right, &right)),
                    (true, Err(_)) => only_ring_signs += 1,
                    (false, Err(_)) => neither_signs += 1,
                    (false, Ok(ours)) => assert_eq!(ours, right),
                }
            }
            (true, Err(e)) => panic!("only ring takes case {case}: {e}"),
            (false, Err(_)) => both_refuse += 1,
            (false, Ok(ours)) => {
                only_ours += 1;
                match ours.sign(b"message") {
                    Ok(signature) => assert_eq!(signature, right),
                    Err(_) => unsigned += 1,
                }
            }
        }
    }
    println!("  {both_take} taken by both, {both_refuse} refused by both");
    println!(
        "  of those, only ring signs with {only_ring_signs}, and neither with {neither_signs}"
    );
    println!("  {only_ours} taken only by us, of which {unsigned} then fail to sign");
    compared("PKCS #8 documents, changed", 6000, seed);
}

/// Signed tokens (JWT) as a service makes and checks them.
mod tokens {
    use super::test_keys::{TEST_KEY_B, TEST_KEY_A};
    use rattle_crypto::base64::Engine;
    use rattle_crypto::base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use rattle_crypto::hmac::{Hmac, Mac};
    use rattle_crypto::rsa_test_signing::RsaKeyPair;
    use rattle_crypto::sha2::Sha256;
    use rattle_crypto::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
    use serde_json::{Value, json};

    fn test_key() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(&TEST_KEY_A).unwrap()
    }

    fn other_key() -> RsaKeyPair {
        RsaKeyPair::from_pkcs8(&TEST_KEY_B).unwrap()
    }

    fn b64(bytes: &[u8]) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    fn jwk(key: &RsaKeyPair, kid: &str) -> Value {
        let c = key.public();
        json!({ "kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid, "n": b64(&c.n), "e": b64(&c.e) })
    }

    fn signing_input(header: &Value, claims: &Value) -> String {
        format!(
            "{}.{}",
            b64(header.to_string().as_bytes()),
            b64(claims.to_string().as_bytes())
        )
    }

    fn sign(key: &RsaKeyPair, header: &Value, claims: &Value) -> String {
        let input = signing_input(header, claims);
        let sig = key.sign(input.as_bytes()).unwrap();
        format!("{input}.{}", b64(&sig))
    }

    fn sign_hs256(secret: &[u8], header: &Value, claims: &Value) -> String {
        let input = signing_input(header, claims);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(secret).expect("any key length");
        mac.update(input.as_bytes());
        let tag = mac.finalize().into_bytes();
        format!("{input}.{}", b64(tag.as_slice()))
    }

    struct Key {
        n: Vec<u8>,
        e: Vec<u8>,
    }

    fn verify(key: &Key, token: &str) -> Result<(), &'static str> {
        let (signed, signature) = token.rsplit_once('.').unwrap();
        let signature = URL_SAFE_NO_PAD.decode(signature).map_err(|_| "malformed")?;
        RsaPublicKeyComponents {
            n: &key.n,
            e: &key.e,
        }
        .verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &signature)
        .map_err(|_| "invalid signature")
    }

    #[test]
    fn tokens_are_rings() {
        let (header, claims) = (json!({ "alg": "RS256", "kid": "k" }), json!({ "sub": "1" }));
        let public = jwk(&test_key(), "k");
        let field = |f: &str| URL_SAFE_NO_PAD.decode(public[f].as_str().unwrap()).unwrap();
        let key = Key {
            n: field("n"),
            e: field("e"),
        };
        let token = sign(&test_key(), &header, &claims);
        assert_eq!(verify(&key, &token), Ok(()));
        assert_eq!(
            verify(&key, &sign(&other_key(), &header, &claims)),
            Err("invalid signature")
        );
        let confused = sign_hs256(&key.n, &header, &claims);
        assert_eq!(verify(&key, &confused), Err("invalid signature"));

        // ring gives the same three tokens.
        let ring_sign = |file: &[u8]| {
            let key = ring::signature::RsaKeyPair::from_pkcs8(file).unwrap();
            let input = signing_input(&header, &claims);
            let mut sig = vec![0; key.public().modulus_len()];
            key.sign(
                &ring::signature::RSA_PKCS1_SHA256,
                &ring::rand::SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .unwrap();
            format!("{input}.{}", b64(&sig))
        };
        assert_eq!(token, ring_sign(&TEST_KEY_A));
        assert_eq!(sign(&other_key(), &header, &claims), ring_sign(&TEST_KEY_B));
        let input = signing_input(&header, &claims);
        let tag = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key.n),
            input.as_bytes(),
        );
        assert_eq!(confused, format!("{input}.{}", b64(tag.as_ref())));
    }
}
