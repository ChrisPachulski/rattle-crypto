//! Published vectors, through the public API: Wycheproof, and NIST's CAVP files.
//!
//! The NIST files are not kept here. Put gcmDecrypt256.rsp and gcmEncryptExtIV256.rsp
//! (gcmtestvectors.zip), HMAC.rsp (hmactestvectors.zip), and SHA256ShortMsg.rsp, SHA256LongMsg.rsp and
//! SHA256Monte.rsp (shabytetestvectors.zip) from csrc.nist.gov into a folder, and run
//! `NIST_VECTORS=folder cargo test --release --test vectors -- --ignored`.

use std::collections::HashMap;

use rattle_crypto::aes_gcm::Aes256Gcm;
use rattle_crypto::aes_gcm::aead::{Aead, KeyInit, Nonce, Payload};
use rattle_crypto::hkdf::Hkdf;
use rattle_crypto::hmac::{Hmac, Mac};
use rattle_crypto::sha2::{Digest, Sha256};
use wycheproof::TestResult;

/// With the processor's instructions for AES, if it has them, and without.
fn ciphers(key: &[u8]) -> [Aes256Gcm; 2] {
    [Aes256Gcm::new_from_slice(key).unwrap(), Aes256Gcm::portable(key.try_into().unwrap())]
}

fn seal(key: &[u8], iv: &[u8], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let nonce = Nonce::try_from(iv).unwrap();
    let [new, portable] = ciphers(key).map(|cipher| cipher.encrypt(&nonce, Payload { msg, aad }).unwrap());
    assert_eq!(new, portable);
    new
}

fn open(key: &[u8], iv: &[u8], aad: &[u8], text: &[u8], tag: &[u8]) -> Option<Vec<u8>> {
    let sealed = [text, tag].concat();
    let nonce = Nonce::try_from(iv).unwrap();
    let [new, portable] = ciphers(key).map(|cipher| cipher.decrypt(&nonce, Payload { msg: &sealed, aad }).ok());
    assert_eq!(new, portable);
    new
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

#[test]
fn wycheproof_aes_256_gcm() {
    let set = wycheproof::aead::TestSet::load(wycheproof::aead::TestName::AesGcm).unwrap();
    let (mut valid, mut invalid, mut skipped) = (0, 0, 0);
    for group in &set.test_groups {
        for test in &group.tests {
            if (group.key_size, group.nonce_size, group.tag_size) != (256, 96, 128) {
                skipped += 1;
                continue;
            }
            let got = open(&test.key, &test.nonce, &test.aad, &test.ct, &test.tag);
            if test.result == TestResult::Invalid {
                assert_eq!(got, None, "test {}", test.tc_id);
                invalid += 1;
            } else {
                assert_eq!(got.as_deref(), Some(&test.pt[..]), "test {}", test.tc_id);
                let want = [&test.ct[..], &test.tag[..]].concat();
                assert_eq!(seal(&test.key, &test.nonce, &test.aad, &test.pt), want);
                valid += 1;
            }
        }
    }
    println!("COMPARED Wycheproof AES-256-GCM: {valid} valid, {invalid} invalid, {skipped} of other sizes");
    assert!(valid > 30 && invalid > 20);
}

#[test]
fn wycheproof_hmac_sha256() {
    let set = wycheproof::mac::TestSet::load(wycheproof::mac::TestName::HmacSha256).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for group in &set.test_groups {
        for test in &group.tests {
            let got = hmac(&test.key, &test.msg);
            let same = got[..group.tag_size / 8] == test.tag[..];
            assert_eq!(same, test.result != TestResult::Invalid, "test {}", test.tc_id);
            if same { valid += 1 } else { invalid += 1 }
        }
    }
    println!("COMPARED Wycheproof HMAC-SHA-256: {valid} valid, {invalid} invalid");
    assert!(valid > 50 && invalid > 50);
}

#[test]
fn wycheproof_hkdf_sha256() {
    let set = wycheproof::hkdf::TestSet::load(wycheproof::hkdf::TestName::HkdfSha256).unwrap();
    let (mut valid, mut invalid) = (0, 0);
    for test in set.test_groups.iter().flat_map(|group| &group.tests) {
        let mut okm = vec![0u8; test.size];
        let done = Hkdf::<Sha256>::new(Some(&test.salt[..]), &test.ikm).expand(&test.info, &mut okm);
        if test.result == TestResult::Invalid {
            assert!(done.is_err(), "test {}", test.tc_id);
            invalid += 1;
        } else {
            assert_eq!(okm, test.okm[..], "test {}", test.tc_id);
            valid += 1;
        }
    }
    println!("COMPARED Wycheproof HKDF-SHA-256: {valid} valid, {invalid} invalid");
    assert!(valid > 50 && invalid > 0);
}

fn nist(name: &str) -> String {
    let folder = std::env::var("NIST_VECTORS").expect("NIST_VECTORS names the folder of NIST's files");
    std::fs::read_to_string(std::path::Path::new(&folder).join(name)).expect(name)
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |b: u8| (b as char).to_digit(16).unwrap() as u8;
    hex.as_bytes().chunks(2).map(|d| digit(d[0]) << 4 | digit(d[1])).collect()
}

/// Each record of a .rsp file, with the bracketed settings that it stands under. A line with
/// no value, such as FAIL, is a field with an empty one.
fn records(text: &str) -> Vec<HashMap<String, String>> {
    let mut settings = HashMap::new();
    let mut out = Vec::new();
    for paragraph in text.replace('\r', "").split("\n\n") {
        let mut record: HashMap<String, String> = HashMap::new();
        for line in paragraph.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let inner = line.trim_matches(|c| c == '[' || c == ']');
            let (name, value) = inner.split_once('=').unwrap_or((inner, ""));
            let into = if line.starts_with('[') { &mut settings } else { &mut record };
            into.insert(name.trim().to_string(), value.trim().to_string());
        }
        if !record.is_empty() {
            record.extend(settings.iter().map(|(k, v): (&String, &String)| (format!("[{k}]"), v.clone())));
            out.push(record);
        }
    }
    out
}

#[test]
#[ignore = "needs NIST_VECTORS"]
fn nist_gcm() {
    for name in ["gcmDecrypt256.rsp", "gcmEncryptExtIV256.rsp"] {
        let (mut good, mut refused, mut skipped) = (0, 0, 0);
        for r in records(&nist(name)) {
            if (r["[IVlen]"].as_str(), r["[Taglen]"].as_str()) != ("96", "128") {
                skipped += 1;
                continue;
            }
            let [key, iv, aad, ct, tag] = ["Key", "IV", "AAD", "CT", "Tag"].map(|k| bytes(&r[k]));
            let got = open(&key, &iv, &aad, &ct, &tag);
            if r.contains_key("FAIL") {
                assert_eq!(got, None);
                refused += 1;
            } else {
                let plain = bytes(&r["PT"]);
                assert_eq!(seal(&key, &iv, &aad, &plain), [ct, tag].concat());
                assert_eq!(got, Some(plain));
                good += 1;
            }
        }
        println!("COMPARED {name}: {good} good, {refused} refused, {skipped} of other sizes");
        assert!(good > 100);
    }
}

#[test]
#[ignore = "needs NIST_VECTORS"]
fn nist_hmac() {
    let mut cases = 0;
    for r in records(&nist("HMAC.rsp")).iter().filter(|r| r["[L]"] == "32") {
        let tag = bytes(&r["Mac"]);
        assert_eq!(hmac(&bytes(&r["Key"]), &bytes(&r["Msg"]))[..tag.len()], tag[..]);
        cases += 1;
    }
    println!("COMPARED HMAC.rsp: {cases} cases");
    assert!(cases > 100);
}

#[test]
#[ignore = "needs NIST_VECTORS"]
fn nist_sha256() {
    for name in ["SHA256ShortMsg.rsp", "SHA256LongMsg.rsp"] {
        let all = records(&nist(name));
        for r in &all {
            let bits: usize = r["Len"].parse().unwrap();
            let message = bytes(&r["Msg"]);
            assert_eq!(Sha256::digest(&message[..bits / 8])[..], bytes(&r["MD"])[..]);
        }
        println!("COMPARED {name}: {} cases", all.len());
        assert!(all.len() > 50);
    }
    let all = records(&nist("SHA256Monte.rsp"));
    let mut seed = bytes(&all[0]["Seed"]);
    for r in &all[1..] {
        let mut last = [seed.clone(), seed.clone(), seed.clone()];
        for _ in 0..1000 {
            let digest = Sha256::digest(last.concat()).to_vec();
            last.rotate_left(1);
            last[2] = digest;
        }
        seed = last[2].clone();
        assert_eq!(seed, bytes(&r["MD"]));
    }
    println!("COMPARED SHA256Monte.rsp: {} checkpoints", all.len() - 1);
    assert_eq!(all.len(), 101);
}
