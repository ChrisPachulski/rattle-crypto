//! The workloads of rattle-crypto's bench over public Rattle rivals, with the same data and checksums.
//! Argument: rattlebell, safdafang, mikekelly or papaonlegs.

mod rs256_keys;

use std::time::Instant;

use rattlebell__aead::{Aead, Aes256Gcm};
use rattlebell__hkdf::Hkdf;
use rattlebell__hmac::Hmac;
use rattlebell__rsa::{PublicKey, SizeLimits};
use rattlebell__sha2::{Digest, Sha256};

const MIB: usize = 1 << 20;

/// SplitMix64.
struct Prng(u64);

impl Prng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out: Vec<u8> = Vec::with_capacity(len + 8);
        while out.len() < len {
            out.extend_from_slice(&self.next().to_le_bytes());
        }
        out.truncate(len);
        out
    }
}

/// Mixes all of `bytes` into `sum`, eight at a time.
fn fold(sum: u64, bytes: &[u8]) -> u64 {
    let mut sum = sum;
    for chunk in bytes.chunks(8) {
        let mut word = [0u8; 8];
        word[..chunk.len()].copy_from_slice(chunk);
        sum = (sum ^ u64::from_le_bytes(word))
            .wrapping_mul(0x0000_0100_0000_01b3)
            .rotate_left(23);
    }
    sum
}

/// Times long operations one by one, without the checksum of their results.
fn each<F: FnMut(u64) -> Vec<u8>>(name: &str, iterations: u64, mut run: F) {
    let mut sum: u64 = 0;
    let mut nanos: u128 = 0;
    for i in 0..iterations {
        let start = Instant::now();
        let result = run(i);
        nanos += start.elapsed().as_nanos();
        sum = fold(sum, result.as_slice());
    }
    println!("{name} {iterations} {nanos} {sum:016x}");
}

/// Times a loop of short operations. Each takes the checksum so far and gives
/// the next.
fn all<F: FnMut(u64, u64) -> u64>(name: &str, iterations: u64, mut run: F) {
    let start = Instant::now();
    let mut sum: u64 = 0;
    for i in 0..iterations {
        sum = run(i, sum);
    }
    let nanos = start.elapsed().as_nanos();
    println!("{name} {iterations} {nanos} {sum:016x}");
}


fn nonce(i: u64) -> [u8; 12] {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&i.to_le_bytes());
    bytes
}

fn main() {
    let who: String = std::env::args().nth(1).expect("a rival");
    let who: &str = who.as_str();
    let mut rng = Prng(0xeec0_0001);
    let mut data = rng.bytes(MIB);

    each("sha256_1mib", 100, |i| {
        data[0] = i as u8;
        match who {
            "rattlebell" => Sha256::digest(data.as_slice()).as_ref().to_vec(),
            "safdafang" => {
                let mut hash = crypto_sha256::Sha256::new();
                hash.update(data.as_slice());
                hash.finalize().to_vec()
            }
            "mikekelly" => {
                let mut out = [0u8; 32];
                sha2::sha256(data.as_slice(), &mut out);
                out.to_vec()
            }
            _ => papaonlegs::sha256(data.as_slice()).to_vec(),
        }
    });
    if who == "mikekelly" {
        return;
    }

    let keys = rng.bytes(4096);
    let texts = rng.bytes(4096);
    let mac_key = &keys[..32];
    all("hmac_sha256_short", 400_000, |i, sum| {
        let from = (i % 3000) as usize;
        let len = 16 + (i % 128) as usize;
        let text = &texts[from..from + len];
        match who {
            "rattlebell" => fold(sum, Hmac::<Sha256>::mac(mac_key, text).as_ref()),
            "safdafang" => fold(sum, crypto_hmac::mac(mac_key, text).as_slice()),
            _ => fold(sum, papaonlegs::hmac_sha256(mac_key, text).as_slice()),
        }
    });
    if who != "papaonlegs" {
        all("hkdf_sha256_derive", 200_000, |i, sum| {
            let from = (i % 4000) as usize;
            let ikm = &keys[from..from + 48];
            if who == "rattlebell" {
                let okm = Hkdf::<Sha256>::extract(&[], ikm).expand(b"app/session/v1", 32).expect("32 bytes");
                fold(sum, okm.as_slice())
            } else {
                let mut okm = [0u8; 32];
                crypto_hkdf::derive(&[], ikm, b"app/session/v1", &mut okm);
                fold(sum, &okm)
            }
        });
    }
    if who == "safdafang" {
        return;
    }
    if who == "papaonlegs" {
        each("base64_encode_1mib", 200, |_| papaonlegs::base64(data.as_slice()));
        return;
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&keys[..32]);
    let cipher = <Aes256Gcm as Aead>::new(&key);
    let aad = &texts[..64];
    let long = &data[..65_536];
    each("aes256gcm_seal_64kib", 500, |i| cipher.seal(&nonce(i), aad, long).expect("seals"));
    let sealed = cipher.seal(&nonce(7), aad, long).expect("seals");
    each("aes256gcm_open_64kib", 500, |_| cipher.open(&nonce(7), aad, sealed.as_slice()).expect("opens"));
    let short: Vec<&[u8]> = data.chunks_exact(256).take(1000).collect();
    all("aes256gcm_seal_256b", 100_000, |i, sum| {
        fold(sum, cipher.seal(&nonce(i), aad, short[(i % 1000) as usize]).expect("seals").as_slice())
    });
    let sealed: Vec<Vec<u8>> =
        (0..1000u64).map(|i| cipher.seal(&nonce(i), aad, short[i as usize]).expect("seals")).collect();
    all("aes256gcm_open_256b", 100_000, |i, sum| {
        let at = i % 1000;
        fold(sum, cipher.open(&nonce(at), aad, sealed[at as usize].as_slice()).expect("opens").as_slice())
    });

    each("base64_encode_1mib", 200, |_| rattlebell__base64::encode(data.as_slice()).into_bytes());
    let text = rattlebell__base64::encode(data.as_slice());
    each("base64_decode_1mib", 200, |_| rattlebell__base64::decode(text.as_str()).expect("decodes"));
    all("base64url_round_trip_32b", 1_000_000, |i, sum| {
        let from = (i % 4000) as usize;
        let text = rattlebell__base64::URL_SAFE_NO_PAD.encode(&keys[from..from + 32]);
        let back = rattlebell__base64::URL_SAFE_NO_PAD.decode(text.as_str()).expect("decodes");
        fold(fold(sum, text.as_bytes()), back.as_slice())
    });

    let (n, signatures) = (&rs256_keys::MODULUS_2048, &rs256_keys::SIGNATURES_2048);
    all("rs256_verify_2048", 10_000, |i, sum| verify(n, &signatures[(i % 4) as usize], i, sum));
    let (n, signatures) = (&rs256_keys::MODULUS_4096, &rs256_keys::SIGNATURES_4096);
    all("rs256_verify_4096", 3000, |i, sum| verify(n, &signatures[(i % 4) as usize], i, sum));
}

fn verify(n: &[u8], signature: &[u8], i: u64, sum: u64) -> u64 {
    let message = [b'm', b'e', b's', b's', b'a', b'g', b'e', b' ', b'0' + (i % 4) as u8];
    let length = if i % 5 == 4 { 8usize } else { 9 };
    let key = PublicKey::new(n, &[1u8, 0, 1], SizeLimits::default()).expect("a key");
    let good = key.verify_pkcs1_v15::<Sha256>(&message[..length], signature).is_ok();
    assert_eq!(good, length == 9);
    fold(sum, &[u8::from(good), i as u8])
}
