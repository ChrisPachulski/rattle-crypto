//! Fixed workloads over rattle_crypto. Each prints a line of its name, iterations,
//! total nanoseconds and a checksum of all its results, which has to be the
//! same whichever compiler built the program.

mod rs256_keys;

use std::time::Instant;

use rattle_crypto::aes_gcm::Aes256Gcm;
use rattle_crypto::aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use rattle_crypto::base64::Engine;
use rattle_crypto::base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rattle_crypto::blake2::Blake2sVar;
use rattle_crypto::blake2::digest::{Update, VariableOutput};
use rattle_crypto::hkdf::Hkdf;
use rattle_crypto::hmac::{Hmac, Mac};
use rattle_crypto::sha2::{Digest, Sha256};
use rattle_crypto::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};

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

fn nonce(i: u64) -> Nonce<Aes256Gcm> {
    let mut bytes = [0u8; 12];
    bytes[..8].copy_from_slice(&i.to_le_bytes());
    Nonce::from(bytes)
}

fn main() {
    let mut rng = Prng(0xeec0_0001);
    let mut data = rng.bytes(MIB);

    each("sha256_1mib", 100, |i| {
        data[0] = i as u8;
        Sha256::digest(data.as_slice()).to_vec()
    });

    let keys = rng.bytes(4096);
    let texts = rng.bytes(4096);
    let mac_key = &keys[..32];
    all("hmac_sha256_short", 400_000, |i, sum| {
        // 16 to 143 bytes, about a token's length.
        let from = (i % 3000) as usize;
        let len = 16 + (i % 128) as usize;
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(mac_key).expect("any key");
        mac.update(&texts[from..from + len]);
        fold(sum, mac.finalize().into_bytes().as_slice())
    });

    all("hkdf_sha256_derive", 200_000, |i, sum| {
        let from = (i % 4000) as usize;
        let hkdf = Hkdf::<Sha256>::new(None, &keys[from..from + 48]);
        let mut okm = [0u8; 32];
        hkdf.expand(b"app/session/v1", &mut okm).expect("32 bytes");
        fold(sum, &okm)
    });

    all("blake2s_4_short", 1_000_000, |i, sum| {
        let from = (i % 4000) as usize;
        let mut hash = Blake2sVar::new(4).expect("4 bytes");
        hash.update(&texts[from..from + 10]);
        let mut out = [0u8; 4];
        hash.finalize_variable(&mut out).expect("4 bytes");
        fold(sum, &out)
    });

    let mut key = [0u8; 32];
    key.copy_from_slice(&keys[..32]);
    let cipher = Aes256Gcm::new(&key);
    let aad = &texts[..64];

    let long = &data[..65_536];
    each("aes256gcm_seal_64kib", 500, |i| {
        cipher
            .encrypt(&nonce(i), Payload { msg: long, aad })
            .expect("seals")
    });
    let sealed = cipher
        .encrypt(&nonce(7), Payload { msg: long, aad })
        .expect("seals");
    each("aes256gcm_open_64kib", 500, |_| {
        cipher
            .decrypt(
                &nonce(7),
                Payload {
                    msg: sealed.as_slice(),
                    aad,
                },
            )
            .expect("opens")
    });

    let short: Vec<&[u8]> = data.chunks_exact(256).take(1000).collect();
    all("aes256gcm_seal_256b", 100_000, |i, sum| {
        let msg = short[(i % 1000) as usize];
        let out = cipher
            .encrypt(&nonce(i), Payload { msg, aad })
            .expect("seals");
        fold(sum, out.as_slice())
    });
    let sealed: Vec<Vec<u8>> = (0..1000u64)
        .map(|i| {
            cipher
                .encrypt(
                    &nonce(i),
                    Payload {
                        msg: short[i as usize],
                        aad,
                    },
                )
                .expect("seals")
        })
        .collect();
    all("aes256gcm_open_256b", 100_000, |i, sum| {
        let at = i % 1000;
        let msg = sealed[at as usize].as_slice();
        let out = cipher
            .decrypt(&nonce(at), Payload { msg, aad })
            .expect("opens");
        fold(sum, out.as_slice())
    });

    // The same cipher as on a processor without instructions for AES.
    let portable = Aes256Gcm::portable(&key);
    each("aes256gcm_portable_seal_64kib", 100, |i| {
        portable
            .encrypt(&nonce(i), Payload { msg: long, aad })
            .expect("seals")
    });
    each("aes256gcm_portable_open_256b", 20_000, |i| {
        let at = i % 1000;
        let msg = sealed[at as usize].as_slice();
        portable
            .decrypt(&nonce(at), Payload { msg, aad })
            .expect("opens")
    });

    each("base64_encode_1mib", 200, |_| {
        STANDARD.encode(data.as_slice()).into_bytes()
    });
    let text = STANDARD.encode(data.as_slice());
    each("base64_decode_1mib", 200, |_| {
        STANDARD.decode(text.as_str()).expect("decodes")
    });
    all("base64url_round_trip_32b", 1_000_000, |i, sum| {
        let from = (i % 4000) as usize;
        let text = URL_SAFE_NO_PAD.encode(&keys[from..from + 32]);
        let back = URL_SAFE_NO_PAD.decode(text.as_str()).expect("decodes");
        fold(fold(sum, text.as_bytes()), back.as_slice())
    });

    let (n, signatures) = (&rs256_keys::MODULUS_2048, &rs256_keys::SIGNATURES_2048);
    all("rs256_verify_2048", 10_000, |i, sum| {
        verify(n, &signatures[(i % 4) as usize], i, sum)
    });
    let (n, signatures) = (&rs256_keys::MODULUS_4096, &rs256_keys::SIGNATURES_4096);
    all("rs256_verify_4096", 3000, |i, sum| {
        verify(n, &signatures[(i % 4) as usize], i, sum)
    });
}

/// Verifies message `i % 4`'s signature, but every fifth time against another
/// message, which costs as much and is refused.
fn verify(n: &[u8], signature: &[u8], i: u64, sum: u64) -> u64 {
    let message = [
        b'm',
        b'e',
        b's',
        b's',
        b'a',
        b'g',
        b'e',
        b' ',
        b'0' + (i % 4) as u8,
    ];
    let length = if i % 5 == 4 { 8usize } else { 9 };
    let key = RsaPublicKeyComponents {
        n,
        e: &[1u8, 0, 1][..],
    };
    let good = key
        .verify(&RSA_PKCS1_2048_8192_SHA256, &message[..length], signature)
        .is_ok();
    assert_eq!(good, length == 9);
    fold(sum, &[u8::from(good), i as u8])
}
