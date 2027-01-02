//! AES-256-GCM in both directions.

use rattle_crypto::aes_gcm as ours;
use oracle_crypto::{Prng, compared};

use aes_gcm::aead::{Aead as _, KeyInit as _};
use ours::aead::{Aead as _, KeyInit as _};

type RealNonce = aes_gcm::aead::Nonce<aes_gcm::Aes256Gcm>;
type OurNonce = ours::aead::Nonce<ours::Aes256Gcm>;

struct Both {
    real: aes_gcm::Aes256Gcm,
    ours: ours::Aes256Gcm,
    /// Ours for processors without instructions for AES. `ours` is the same
    /// where there are none.
    portable: ours::Aes256Gcm,
}

impl Both {
    fn new(key: [u8; 32]) -> Both {
        // Both conversions that code writes: `key.into()` on a
        // reference, and `&key.into()` on a value.
        let by_reference = &key;
        Both {
            real: aes_gcm::Aes256Gcm::new(by_reference.into()),
            ours: ours::Aes256Gcm::new(&key.into()),
            portable: ours::Aes256Gcm::portable(&key),
        }
    }

    fn seal(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> Vec<u8> {
        let real = self
            .real
            .encrypt(
                &RealNonce::try_from(nonce).unwrap(),
                aes_gcm::aead::Payload { msg, aad },
            )
            .unwrap();
        let ours = self
            .ours
            .encrypt(
                &OurNonce::try_from(nonce).unwrap(),
                ours::aead::Payload { msg, aad },
            )
            .unwrap();
        let portable = self
            .portable
            .encrypt(
                &OurNonce::try_from(nonce).unwrap(),
                ours::aead::Payload { msg, aad },
            )
            .unwrap();
        assert_eq!(portable, real, "sealing {} bytes in Rust", msg.len());
        assert_eq!(
            ours,
            real,
            "sealing {} bytes with {} of data",
            msg.len(),
            aad.len()
        );
        ours
    }

    /// What both give for the same input, if it opens.
    fn open(&self, nonce: &[u8], msg: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let real = self
            .real
            .decrypt(
                &RealNonce::try_from(nonce).unwrap(),
                aes_gcm::aead::Payload { msg, aad },
            )
            .map_err(|e| e.to_string());
        let ours = self
            .ours
            .decrypt(
                &OurNonce::try_from(nonce).unwrap(),
                ours::aead::Payload { msg, aad },
            )
            .map_err(|e| e.to_string());
        let portable = self
            .portable
            .decrypt(
                &OurNonce::try_from(nonce).unwrap(),
                ours::aead::Payload { msg, aad },
            )
            .map_err(|e| e.to_string());
        assert_eq!(portable, real, "opening {} bytes in Rust", msg.len());
        assert_eq!(
            ours,
            real,
            "opening {} bytes with {} of data",
            msg.len(),
            aad.len()
        );
        ours.ok()
    }
}

#[test]
fn seal_and_open() {
    let seed = 0x6c3_0001;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    // Every length around the batch sizes, and then random ones.
    for case in 0..6000 {
        let both = Both::new(rng.array());
        let nonce: [u8; 12] = rng.array();
        let len = if case < 1200 { case } else { rng.below(4096) };
        let (msg, aad) = (rng.bytes(len), rng.some_bytes(100));
        let sealed = both.seal(&nonce, &msg, &aad);
        assert_eq!(both.open(&nonce, &sealed, &aad), Some(msg));
        cases += 2;
    }
    compared("AES-256-GCM, sealed and opened", cases, seed);
}

#[test]
fn associated_data_lengths() {
    let seed = 0x6c3_0002;
    let mut rng = Prng::new(seed);
    let both = Both::new(rng.array());
    for len in 0..1000 {
        let nonce: [u8; 12] = rng.array();
        let (msg, aad) = (rng.some_bytes(40), rng.bytes(len));
        let sealed = both.seal(&nonce, &msg, &aad);
        assert_eq!(both.open(&nonce, &sealed, &aad), Some(msg));
    }
    compared("AES-256-GCM, associated data of 0..1000 bytes", 2000, seed);
}

#[test]
fn tampered() {
    let seed = 0x6c3_0003;
    let mut rng = Prng::new(seed);
    let (mut cases, mut refused) = (0, 0);
    for _ in 0..4000 {
        let both = Both::new(rng.array());
        let nonce: [u8; 12] = rng.array();
        let (msg, aad) = (rng.some_bytes(200), rng.some_bytes(60));
        let sealed = both.seal(&nonce, &msg, &aad);
        let flip = |rng: &mut Prng, bytes: &mut [u8]| {
            let at = rng.below(bytes.len());
            bytes[at] ^= 1 << rng.below(8);
        };

        let mut bad = sealed.clone();
        flip(&mut rng, &mut bad[msg.len()..]);
        let mut attempts = vec![(nonce, bad, aad.clone())];
        if !msg.is_empty() {
            let mut bad = sealed.clone();
            flip(&mut rng, &mut bad[..msg.len()]);
            attempts.push((nonce, bad, aad.clone()));
        }
        if !aad.is_empty() {
            let mut bad = aad.clone();
            flip(&mut rng, &mut bad);
            attempts.push((nonce, sealed.clone(), bad));
        }
        let mut bad = nonce;
        flip(&mut rng, &mut bad);
        attempts.push((bad, sealed.clone(), aad.clone()));
        let cut = rng.below(sealed.len());
        attempts.push((nonce, sealed[..cut].to_vec(), aad.clone()));
        let mut longer = sealed.clone();
        longer.push(0);
        attempts.push((nonce, longer, aad.clone()));
        for (nonce, sealed, aad) in attempts {
            cases += 1;
            refused += usize::from(both.open(&nonce, &sealed, &aad).is_none());
        }
        let other = Both::new(rng.array());
        cases += 1;
        refused += usize::from(other.open(&nonce, &sealed, &aad).is_none());
    }
    assert_eq!(refused, cases);
    compared(
        "AES-256-GCM, tampered tag, text, data, nonce, length and key (all refused by both)",
        cases,
        seed,
    );
}

#[test]
fn lengths_of_keys_and_nonces() {
    for len in 0..70 {
        let bytes = vec![7u8; len];
        assert_eq!(
            OurNonce::try_from(&bytes[..]).is_ok(),
            RealNonce::try_from(&bytes[..]).is_ok(),
            "nonce of {len}"
        );
        assert_eq!(
            ours::Aes256Gcm::new_from_slice(&bytes)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            aes_gcm::Aes256Gcm::new_from_slice(&bytes)
                .map(|_| ())
                .map_err(|e| e.to_string()),
            "key of {len}"
        );
    }
    compared("AES-256-GCM, key and nonce lengths", 140, 0);
}

/// 64 KiB and more in one call, and the detached form.
#[test]
fn long_texts_and_in_place() {
    let seed = 0x6c3_0004;
    let mut rng = Prng::new(seed);
    for len in [65_535, 65_536, 65_537, 1 << 20] {
        let both = Both::new(rng.array());
        let nonce: [u8; 12] = rng.array();
        let (msg, aad) = (rng.bytes(len), rng.bytes(33));
        let sealed = both.seal(&nonce, &msg, &aad);

        for ours in [&both.ours, &both.portable] {
            let our_nonce = OurNonce::try_from(&nonce[..]).unwrap();
            let mut text = msg.clone();
            let mut tag = ours
                .encrypt_in_place_detached(&our_nonce, &aad, &mut text)
                .unwrap();
            assert_eq!([&text[..], &tag[..]].concat(), sealed);
            tag[3] ^= 1;
            assert!(
                ours.decrypt_in_place_detached(&our_nonce, &aad, &mut text, &tag)
                    .is_err()
            );
            assert_eq!(text, sealed[..len], "a refused text is left alone");
            tag[3] ^= 1;
            ours.decrypt_in_place_detached(&our_nonce, &aad, &mut text, &tag)
                .unwrap();
            assert_eq!(text, msg);
        }
    }
    compared("AES-256-GCM, long texts, and in place", 12, seed);
}

/// Texts and data of every length up to 300 that start at every offset from a multiple of 16, in
/// the middle of a buffer whose other bytes have to stay.
#[test]
fn unaligned_in_place() {
    let seed = 0x6c3_0005;
    let mut rng = Prng::new(seed);
    let both = Both::new(rng.array());
    let mut cases = 0;
    for len in 0..=300 {
        let nonce: [u8; 12] = rng.array();
        let our_nonce = OurNonce::try_from(&nonce[..]).unwrap();
        for offset in 0..16 {
            let (msg, aad_buffer) = (rng.bytes(len), rng.bytes(offset + len));
            let aad = &aad_buffer[offset..];
            let sealed = both.seal(&nonce, &msg, aad);
            for ours in [&both.ours, &both.portable] {
                let mut buffer = vec![0xa5u8; 16 + len + 48];
                let start = buffer.as_ptr().align_offset(16) + offset;
                let (text, rest) = (start..start + len, start + len);
                buffer[text.clone()].copy_from_slice(&msg);
                let tag = ours
                    .encrypt_in_place_detached(&our_nonce, aad, &mut buffer[text.clone()])
                    .unwrap();
                assert_eq!([&buffer[text.clone()], &tag[..]].concat(), sealed);
                assert!(buffer[..start].iter().chain(&buffer[rest..]).all(|&byte| byte == 0xa5));
                ours.decrypt_in_place_detached(&our_nonce, aad, &mut buffer[text.clone()], &tag)
                    .unwrap();
                assert_eq!(buffer[text], msg[..]);
                assert!(buffer[..start].iter().chain(&buffer[rest..]).all(|&byte| byte == 0xa5));
                cases += 2;
            }
        }
    }
    compared("AES-256-GCM, in place at every offset, 0..=300 bytes", cases, seed);
}
