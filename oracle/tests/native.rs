//! The C kernel of //native/gcm by itself, whose contract Rattle assumes: each clause of it, against the
//! aes-gcm crate and the copy of the proved code.

use std::collections::HashMap;

use aes_gcm::aead::{Aead as _, KeyInit as _};
use oracle_crypto::{Prng, compared};
use rattle_crypto::aes_gcm::Aes256Gcm;
use rattle_crypto::aes_gcm::aead::Nonce;
use wycheproof::TestResult;

unsafe extern "C" {
    safe fn rattle_gcm_available() -> bool;
    fn rattle_gcm_seal(
        key: &[u8; 32], iv: &[u8; 12], aad: *const u8, aad_length: usize, text: *mut u8, length: usize, tag: &mut [u8; 16],
    ) -> bool;
    fn rattle_gcm_open(
        key: &[u8; 32], iv: &[u8; 12], aad: *const u8, aad_length: usize, text: *mut u8, length: usize, tag: &[u8; 16],
    ) -> u32;
}

fn seal(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], text: &mut [u8]) -> [u8; 16] {
    let mut tag = [0u8; 16];
    // SAFETY: each slice goes with its length.
    let done = unsafe { rattle_gcm_seal(key, iv, aad.as_ptr(), aad.len(), text.as_mut_ptr(), text.len(), &mut tag) };
    assert!(done);
    tag
}

/// Whether the tag was right.
fn open(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], text: &mut [u8], tag: &[u8; 16]) -> bool {
    // SAFETY: each slice goes with its length.
    match unsafe { rattle_gcm_open(key, iv, aad.as_ptr(), aad.len(), text.as_mut_ptr(), text.len(), tag) } {
        0 => false,
        1 => true,
        other => panic!("{other}"),
    }
}

/// The crate's and the proved copy's answer, which have to be the same.
fn wanted(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let real = aes_gcm::Aes256Gcm::new(key.into())
        .encrypt(&aes_gcm::aead::Nonce::<aes_gcm::Aes256Gcm>::from(*iv), aes_gcm::aead::Payload { msg, aad })
        .unwrap();
    let mut text = msg.to_vec();
    let tag = Aes256Gcm::portable(key).encrypt_in_place_detached(&Nonce::from(*iv), aad, &mut text).unwrap();
    assert_eq!([&text[..], &tag].concat(), real);
    real
}

/// Seals and opens `msg` at `offset` from a multiple of 16, in a buffer whose other bytes have to stay, and then
/// tries tags, texts and data with one bit changed.
fn check(rng: &mut Prng, key: &[u8; 32], iv: &[u8; 12], aad: &[u8], msg: &[u8], offset: usize) {
    let want = wanted(key, iv, aad, msg);
    let (text_want, tag_want) = want.split_at(msg.len());
    let mut buffer = vec![0xa5u8; msg.len() + 80];
    let start = buffer.as_ptr().align_offset(16) + offset;
    let at = start..start + msg.len();
    buffer[at.clone()].copy_from_slice(msg);
    let tag = seal(key, iv, aad, &mut buffer[at.clone()]);
    assert_eq!((&buffer[at.clone()], &tag[..]), (text_want, tag_want), "{} bytes, {} of data", msg.len(), aad.len());
    assert!(buffer[..start].iter().chain(&buffer[start + msg.len()..]).all(|&byte| byte == 0xa5));
    let sealed = buffer.clone();

    let bit = 1u8 << rng.below(8);
    let mut bad_tag = tag;
    bad_tag[rng.below(16)] ^= bit;
    assert!(!open(key, iv, aad, &mut buffer[at.clone()], &bad_tag));
    assert_eq!(buffer, sealed, "a refused text is left alone");
    if !aad.is_empty() {
        let mut bad = aad.to_vec();
        bad[rng.below(aad.len())] ^= bit;
        assert!(!open(key, iv, &bad, &mut buffer[at.clone()], &tag));
        assert_eq!(buffer, sealed);
    }
    if !msg.is_empty() {
        let place = start + rng.below(msg.len());
        buffer[place] ^= bit;
        let before = buffer.clone();
        assert!(!open(key, iv, aad, &mut buffer[at.clone()], &tag));
        assert_eq!(buffer, before);
        buffer[place] ^= bit;
    }
    assert!(open(key, iv, aad, &mut buffer[at.clone()], &tag));
    assert_eq!(&buffer[at], msg);
    assert!(buffer[..start].iter().chain(&buffer[start + msg.len()..]).all(|&byte| byte == 0xa5));
}

#[test]
fn has_the_instructions() {
    assert!(rattle_gcm_available(), "the other tests need a processor with AES, PCLMULQDQ and AVX");
}

/// Every length up to 400 at every offset, and every length of data up to 400.
#[test]
fn every_length_and_offset() {
    let seed = 0x6c3_0101;
    let mut rng = Prng::new(seed);
    for len in 0..=400 {
        for offset in 0..16 {
            let (key, iv) = (rng.array(), rng.array());
            let (msg, aad) = (rng.bytes(len), rng.some_bytes(200));
            check(&mut rng, &key, &iv, &aad, &msg, offset);
            check(&mut rng, &key, &iv, &msg, &aad, offset);
        }
    }
    compared("C AES-256-GCM, lengths 0..=400 at 16 offsets", 2 * 401 * 16, seed);
}

/// Around the pieces of 4096 bytes, and longer.
#[test]
fn long_texts() {
    let seed = 0x6c3_0102;
    let mut rng = Prng::new(seed);
    let around = [4096, 8192, 65_536, 1 << 20];
    for len in around.into_iter().flat_map(|n: usize| [n - 129, n - 16, n - 1, n, n + 1, n + 16, n + 129]) {
        let (key, iv) = (rng.array(), rng.array());
        let (msg, aad) = (rng.bytes(len), rng.some_bytes(40));
        check(&mut rng, &key, &iv, &aad, &msg, len % 16);
    }
    compared("C AES-256-GCM, long texts", 28, seed);
}

/// Lengths past the standard's limits are declined, before anything is read.
#[test]
fn too_long_is_declined() {
    let (key, iv, mut tag, mut byte) = ([1u8; 32], [2u8; 12], [3u8; 16], [4u8; 1]);
    for (aad, text) in [(0usize, 68_719_476_705usize), (2_305_843_009_213_693_952, 0), (usize::MAX, usize::MAX)] {
        // SAFETY: the lengths are wrong, which is the point: the C has to look at them first.
        unsafe {
            assert!(!rattle_gcm_seal(&key, &iv, byte.as_ptr(), aad, byte.as_mut_ptr(), text, &mut tag));
            assert_eq!(rattle_gcm_open(&key, &iv, byte.as_ptr(), aad, byte.as_mut_ptr(), text, &tag), 2);
        }
    }
    assert_eq!((tag, byte), ([3u8; 16], [4u8; 1]));
}

#[test]
fn wycheproof() {
    let set = wycheproof::aead::TestSet::load(wycheproof::aead::TestName::AesGcm).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in &set.test_groups {
        if (group.key_size, group.nonce_size, group.tag_size) != (256, 96, 128) {
            continue;
        }
        for test in &group.tests {
            let (key, iv) = (test.key[..].try_into().unwrap(), test.nonce[..].try_into().unwrap());
            let mut text = test.ct.to_vec();
            let right = open(&key, &iv, &test.aad, &mut text, &test.tag[..].try_into().unwrap());
            assert_eq!(right, test.result != TestResult::Invalid, "test {}", test.tc_id);
            if right {
                assert_eq!(text, test.pt[..]);
                assert_eq!(seal(&key, &iv, &test.aad, &mut text), test.tag[..]);
                assert_eq!(text, test.ct[..]);
                valid += 1;
            } else {
                assert_eq!(text, test.ct[..]);
                invalid += 1;
            }
        }
    }
    println!("COMPARED C, Wycheproof AES-256-GCM: {valid} valid, {invalid} invalid");
    assert!(valid > 30 && invalid > 20);
}

fn bytes(hex: &str) -> Vec<u8> {
    (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// NIST's CAVP files: see tests/vectors.rs.
#[test]
#[ignore = "needs NIST_VECTORS"]
fn nist() {
    let folder = std::env::var("NIST_VECTORS").unwrap();
    let (mut good, mut refused) = (0, 0);
    for name in ["gcmDecrypt256.rsp", "gcmEncryptExtIV256.rsp"] {
        let text = std::fs::read_to_string(format!("{folder}/{name}")).unwrap();
        let mut sizes = HashMap::new();
        let mut case: HashMap<String, String> = HashMap::new();
        for line in text.lines().map(str::trim).chain([""]) {
            if let Some((name, value)) = line.trim_matches(['[', ']']).split_once('=') {
                let (name, value) = (name.trim().to_string(), value.trim().to_string());
                if line.starts_with('[') { sizes.insert(name, value) } else { case.insert(name, value) };
            } else if line == "FAIL" {
                case.insert("FAIL".into(), String::new());
            } else if line.is_empty() && case.contains_key("Key") {
                let case = std::mem::take(&mut case);
                let size = |name: &str| sizes[name].as_str();
                if (size("Keylen"), size("IVlen"), size("Taglen")) != ("256", "96", "128") {
                    continue;
                }
                let field = |name: &str| bytes(&case[name]);
                let (key, iv) = (field("Key").try_into().unwrap(), field("IV").try_into().unwrap());
                let mut text = field("CT");
                let right = open(&key, &iv, &field("AAD"), &mut text, &field("Tag").try_into().unwrap());
                assert_eq!(right, !case.contains_key("FAIL"));
                if right {
                    assert_eq!(text, field("PT"));
                    assert_eq!(seal(&key, &iv, &field("AAD"), &mut text).to_vec(), field("Tag"));
                    assert_eq!(text, field("CT"));
                    good += 1;
                } else {
                    refused += 1;
                }
            }
        }
    }
    println!("COMPARED C, NIST AES-256-GCM: {good} good, {refused} refused");
    assert!(good > 300 && refused > 100);
}
