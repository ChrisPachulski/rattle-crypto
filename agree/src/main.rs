//! Runs every primitive on random inputs of many lengths and prints a checksum of all results.
//! Rattle builds it over proved/, cargo over twin/, and the output has to be the same.

use rattle_crypto::aes_gcm::Aes256Gcm;
use rattle_crypto::aes_gcm::aead::{KeyInit, Nonce};
use rattle_crypto::base64::Engine;
use rattle_crypto::base64::engine::general_purpose::{
    STANDARD, STANDARD_NO_PAD, STANDARD_PAD_INDIFFERENT, URL_SAFE, URL_SAFE_NO_PAD,
};
use rattle_crypto::blake2::Blake2sVar;
use rattle_crypto::blake2::digest::{Update, VariableOutput};
use rattle_crypto::hkdf::Hkdf;
use rattle_crypto::hmac::{Hmac, Mac};
use rattle_crypto::sha2::{Digest, Sha256};
use rattle_crypto::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use rattle_crypto::subtle::ConstantTimeEq;
use rattle_crypto::ulid::Ulid;
use rattle_crypto::uuid::Uuid;

/// SplitMix64.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }

    fn some(&mut self, bound: usize) -> Vec<u8> {
        let len = self.below(bound);
        self.bytes(len)
    }
}

/// FNV-1a over the length and the bytes.
struct Sum(u64);

impl Sum {
    fn add(&mut self, bytes: &[u8]) {
        for b in (bytes.len() as u64).to_le_bytes() {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
}

fn run<F: FnMut(&mut Prng, &mut Sum)>(name: &str, cases: u64, mut case: F) {
    let mut rng = Prng(0xa62e_e000);
    let mut sum = Sum(0xcbf2_9ce4_8422_2325);
    for _ in 0..cases {
        case(&mut rng, &mut sum);
    }
    println!("{name} {cases} {:016x}", sum.0);
}

fn main() {
    run("sha256", 20_000, |rng, sum| {
        let (a, b) = (rng.some(300), rng.some(300));
        let hash = Sha256::new().chain_update(a.as_slice()).chain_update(b.as_slice());
        sum.add(hash.finalize().as_slice());
    });
    run("hmac", 10_000, |rng, sum| {
        let (key, data) = (rng.some(200), rng.some(300));
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_slice()).expect("any key");
        mac.update(data.as_slice());
        sum.add(mac.finalize().into_bytes().as_slice());
    });
    run("hkdf", 5_000, |rng, sum| {
        let (salt, ikm, info) = (rng.some(100), rng.some(100), rng.some(100));
        let mut okm = vec![0u8; rng.below(500)];
        let hkdf = Hkdf::<Sha256>::new(Some(salt.as_slice()), ikm.as_slice());
        hkdf.expand(info.as_slice(), okm.as_mut_slice()).expect("short");
        sum.add(okm.as_slice());
    });
    run("blake2s", 20_000, |rng, sum| {
        let size = rng.below(33);
        let (a, b) = (rng.some(200), rng.some(200));
        let mut hash = Blake2sVar::new(size).expect("up to 32");
        hash.update(a.as_slice());
        hash.update(b.as_slice());
        let mut out = vec![0u8; size];
        hash.finalize_variable(out.as_mut_slice()).expect("its size");
        sum.add(out.as_slice());
    });
    run("aes256gcm", 5_000, |rng, sum| {
        let cipher = Aes256Gcm::new_from_slice(rng.bytes(32).as_slice()).expect("32 bytes");
        let nonce = Nonce::<Aes256Gcm>::try_from(rng.bytes(12).as_slice()).expect("12 bytes");
        let (aad, plain) = (rng.some(100), rng.some(700));
        let mut text = plain.clone();
        let tag = cipher
            .encrypt_in_place_detached(&nonce, aad.as_slice(), text.as_mut_slice())
            .expect("short");
        sum.add(text.as_slice());
        sum.add(&tag);
        let mut bad = tag;
        bad[rng.below(16)] ^= 1;
        let sealed = text.clone();
        assert!(cipher.decrypt_in_place_detached(&nonce, aad.as_slice(), text.as_mut_slice(), &bad).is_err());
        assert!(text == sealed);
        assert!(cipher.decrypt_in_place_detached(&nonce, aad.as_slice(), text.as_mut_slice(), &tag).is_ok());
        assert!(text == plain);
    });
    run("base64", 50_000, |rng, sum| {
        let engine = [STANDARD, STANDARD_NO_PAD, STANDARD_PAD_INDIFFERENT, URL_SAFE, URL_SAFE_NO_PAD][rng.below(5)];
        let data = rng.some(120);
        let mut text = engine.encode(data.as_slice()).into_bytes();
        sum.add(text.as_slice());
        // Half of the texts are damaged in one place, mostly with something near the alphabet.
        if !text.is_empty() && rng.below(2) == 0 {
            let at = rng.below(text.len());
            text[at] = b"=+/-_A\n\xff"[rng.below(8)];
        }
        match engine.decode(text.as_slice()) {
            Ok(bytes) => sum.add(bytes.as_slice()),
            Err(error) => sum.add(error.to_string().as_bytes()),
        }
    });
    run("ids", 20_000, |rng, sum| {
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(rng.bytes(16).as_slice());
        let (uuid, ulid) = (Uuid::from_bytes(bytes), Ulid::from_bytes(bytes));
        let (long, short) = (uuid.to_string(), ulid.to_string());
        sum.add(long.as_bytes());
        sum.add(short.as_bytes());
        assert!(Uuid::parse_str(long.as_str()) == Ok(uuid));
        assert!(Ulid::from_string(short.as_str()) == Ok(ulid));
    });
    run("ct_eq", 20_000, |rng, sum| {
        let a = rng.some(40);
        let mut b = a.clone();
        if !b.is_empty() && rng.below(2) == 0 {
            let at = rng.below(b.len());
            b[at] ^= 1u8 << rng.below(8);
        }
        sum.add(&[a.as_slice().ct_eq(b.as_slice()).unwrap_u8()]);
    });
    run("rs256", 300, |rng, sum| {
        // No key pair: an odd modulus and a number below it, so that all arithmetic runs.
        let mut n = rng.bytes(256 + rng.0 as usize % 64);
        let last = n.len() - 1;
        n[0] |= 0x80;
        n[last] |= 1;
        let mut signature = rng.bytes(n.len());
        signature[0] &= 0x7f;
        let key = RsaPublicKeyComponents { n: n.as_slice(), e: &[1u8, 0, 1][..] };
        let good = key.verify(&RSA_PKCS1_2048_8192_SHA256, b"message", signature.as_slice()).is_ok();
        sum.add(&[u8::from(good)]);
    });
}
