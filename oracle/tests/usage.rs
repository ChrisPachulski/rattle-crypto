//! Expressions that code commonly writes against the replaced crates, over
//! rattle_crypto's modules under the same names.

use rattle_crypto::{base64, blake2, rand, sha2, subtle, ulid, uuid};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::seq::SliceRandom;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[test]
fn hashes() {
    let digest = format!("{:x}", Sha256::digest("nonce".as_bytes()));
    assert_eq!(&digest[..16], "78377b525757b494");
    let key = URL_SAFE_NO_PAD.encode(Sha256::digest("token".as_bytes()));
    assert_eq!(key.len(), 43);
    let hex: String = Sha256::digest("a\r\nb".replace("\r\n", "\n").as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(hex.len(), 64);
    let digest = Sha256::digest("s".as_bytes());
    let head = u64::from_be_bytes(digest[..8].try_into().expect("8 bytes"));
    assert_eq!(format!("{head:016x}"), format!("{digest:x}")[..16]);
    let mut hasher = Sha256::new();
    hasher.update("s".as_bytes());
    let digest = hasher.finalize();
    let _: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    let sha = |b: &[u8]| -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    };
    assert_eq!(sha(b"s"), format!("{digest:x}"));
    let payload = base64::engine::general_purpose::STANDARD
        .decode(Some("AAECAw==").unwrap_or_default())
        .map_err(|e| format!("payload: {e}"))
        .unwrap();
    let _: String = sha2::Sha256::digest(&payload)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
}

#[test]
fn blake2s_seed() {
    use blake2::digest::{Update, VariableOutput};
    let mut h = blake2::Blake2sVar::new(4).expect("4 is a valid blake2s length");
    h.update(format!("{}:{}", "g", 28).as_bytes());
    let mut seed = [0u8; 4];
    h.finalize_variable(&mut seed)
        .expect("buffer matches the output length");
    let mut real = <::blake2::Blake2sVar as ::blake2::digest::VariableOutput>::new(4).unwrap();
    ::blake2::digest::Update::update(&mut real, b"g:28");
    let mut want = [0u8; 4];
    ::blake2::digest::VariableOutput::finalize_variable(real, &mut want).unwrap();
    assert_eq!(seed, want);
}

#[test]
fn base64_arguments() {
    let payload = "eyJzdWIiOiJ4eSJ9==";
    assert!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(payload.trim_end_matches('='))
            .ok()
            .is_some()
    );
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(Some(String::from("AQAB")).unwrap())
            .ok(),
        Some(vec![1, 0, 1])
    );
    assert_eq!(
        URL_SAFE_NO_PAD.encode(r#"{"sub":"xy"}"#),
        "eyJzdWIiOiJ4eSJ9"
    );
    assert_eq!(
        URL_SAFE_NO_PAD.encode(vec![1u8]),
        URL_SAFE_NO_PAD.encode(b"\x01")
    );
}

#[test]
fn comparisons() {
    let (expected, got) = ("abc", "abc");
    assert!(expected.len() == got.len() && bool::from(expected.as_bytes().ct_eq(got.as_bytes())));
    let matches: bool = got.as_bytes().ct_eq(b"abd").into();
    assert!(!matches);
}

#[test]
fn random_values() {
    assert_eq!(URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>()).len(), 43);
    assert_eq!(URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>()).len(), 22);
    let nonce: String = rand::random::<[u8; 16]>()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(nonce.len(), 32);
    let alphabet = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let code: String = (0..8)
        .map(|_| alphabet[usize::from(rand::random::<u8>()) % alphabet.len()] as char)
        .collect();
    assert_eq!(code.len(), 8);
    let mut safe_pool: Vec<String> = (0..100).map(|i| i.to_string()).collect();
    let before = safe_pool.clone();
    safe_pool.shuffle(&mut rand::rng());
    assert_ne!(safe_pool, before);
}

#[test]
fn identifiers() {
    assert_eq!(ulid::Ulid::generate().to_string().len(), 26);
    let given: Option<&str> = None;
    assert_eq!(
        given
            .map_or_else(|| ulid::Ulid::generate().to_string(), String::from)
            .len(),
        26
    );
    assert_eq!(format!("{}.ts", ulid::Ulid::generate()).len(), 29);
    let a = uuid::Uuid::new_v4().to_string();
    assert!(uuid::Uuid::parse_str(&a).is_ok());
    assert_eq!(format!("item:1:s:{}", uuid::Uuid::new_v4()).len(), 45);
    assert!(uuid::Uuid::parse_str(&a).is_ok_and(|u| u.get_version_num() == 4) && a.len() == 36);
    assert_eq!(
        uuid::Uuid::new_v4().simple().to_string()[..16]
            .to_string()
            .len(),
        16
    );
}
