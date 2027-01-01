//! ULIDs and UUIDs as text, and the shape of generated ones.

use std::time::{Duration, UNIX_EPOCH};

use oracle_crypto::{Prng, compared};

type Real = ulid::Ulid;
type Ours = rattle_crypto::ulid::Ulid;

/// Parses with both. True if the text was refused.
fn parse_ulid(text: &str) -> bool {
    let real = Real::from_string(text)
        .map(|u| u.0)
        .map_err(|e| e.to_string());
    let ours = Ours::from_string(text)
        .map(|u| u.0)
        .map_err(|e| e.to_string());
    assert_eq!(ours, real, "{text:?}");
    assert_eq!(text.parse::<Ours>().is_ok(), text.parse::<Real>().is_ok());
    ours.is_err()
}

#[test]
fn ulid_text_and_parts() {
    let seed = 0x011d_0001;
    let mut rng = Prng::new(seed);
    let symbols: Vec<u8> = (0..128).chain(*b"ILOUilou0123789ABCXYZabcxyz").collect();
    let (mut cases, mut refused) = (0, 0);
    for _ in 0..50_000 {
        let value = u128::from_le_bytes(rng.array());
        let (real, ours) = (Real::from(value), Ours::from(value));
        let text = real.to_string();
        assert_eq!(ours.to_string(), text);
        assert_eq!(format!("{ours}"), format!("{real}"));
        assert_eq!(ours.timestamp_ms(), real.timestamp_ms());
        assert_eq!(ours.datetime(), real.datetime());
        assert_eq!(ours.random(), real.random());
        assert_eq!(ours.to_bytes(), real.to_bytes());
        assert_eq!(Ours::from_bytes(real.to_bytes()), ours);
        let (time, random) = (rng.next(), u128::from_le_bytes(rng.array()));
        assert_eq!(
            Ours::from_parts(time, random).0,
            Real::from_parts(time, random).0
        );
        assert!(!parse_ulid(&text));
        assert!(!parse_ulid(&text.to_lowercase()));

        let mut changed = text.into_bytes();
        for _ in 0..1 + rng.below(2) {
            rng.mutate(&mut changed, &symbols);
        }
        refused += usize::from(parse_ulid(std::str::from_utf8(&changed).unwrap()));
        cases += 5;
    }
    // All bytes of ASCII in one place, a first digit that overflows, and more
    // bytes than characters.
    for c in 0..128u8 {
        refused += usize::from(parse_ulid(&format!(
            "01ARZ3NDEKTSV4RRFFQ69G5FA{}",
            c as char
        )));
        refused += usize::from(parse_ulid(&format!(
            "{}1ARZ3NDEKTSV4RRFFQ69G5FAV",
            c as char
        )));
        cases += 2;
    }
    refused += usize::from(parse_ulid("01ARZ3NDEKTSV4RRFFQ69G5F\u{e9}"));
    assert!(refused > 0);
    println!("  {refused} refused by both");
    compared("ULID, text, parts and mutated text", cases + 1, seed);
}

#[test]
fn ulid_times() {
    let seed = 0x011d_0002;
    let mut rng = Prng::new(seed);
    for _ in 0..2000 {
        let nanos = rng.next() % (1 << 62);
        for time in [
            UNIX_EPOCH + Duration::from_nanos(nanos),
            UNIX_EPOCH - Duration::from_nanos(nanos),
        ] {
            assert_eq!(
                Ours::from_datetime(time).timestamp_ms(),
                Real::from_datetime(time).timestamp_ms()
            );
        }
    }
    compared("ULID, times before and after 1970", 4000, seed);
}

#[test]
fn generated_ulids() {
    let mut last = 0;
    for _ in 0..5000 {
        let before = Real::generate().timestamp_ms();
        let ours = Ours::generate();
        let after = Real::generate().timestamp_ms();
        assert!(before <= ours.timestamp_ms() && ours.timestamp_ms() <= after);
        assert!(last <= ours.timestamp_ms());
        last = ours.timestamp_ms();
        assert_eq!(Real::from_string(&ours.to_string()).unwrap().0, ours.0);
    }
    compared("ULID, generated and read by the ulid crate", 5000, 0);
}

/// Parses with both. True if the text was refused.
fn parse_uuid(text: &str) -> bool {
    let real = uuid::Uuid::parse_str(text)
        .map(|u| *u.as_bytes())
        .map_err(|e| e.to_string());
    let ours = rattle_crypto::uuid::Uuid::parse_str(text)
        .map(|u| *u.as_bytes())
        .map_err(|e| e.to_string());
    assert_eq!(ours, real, "{text:?}");
    ours.is_err()
}

#[test]
fn uuid_text() {
    let seed = 0x00d_0001;
    let mut rng = Prng::new(seed);
    let symbols: Vec<u8> = (0..128)
        .chain(*b"--------{}{}urn:uuid:0123456789abcdefABCDEFgG")
        .collect();
    let (mut cases, mut refused) = (0, 0);
    for _ in 0..40_000 {
        let bytes: [u8; 16] = rng.array();
        let real = uuid::Uuid::from_bytes(bytes);
        let ours = rattle_crypto::uuid::Uuid::from_bytes(bytes);
        assert_eq!(ours.to_string(), real.to_string());
        assert_eq!(
            format!("{ours:?} {ours:x} {ours:X}"),
            format!("{real:?} {real:x} {real:X}")
        );
        assert_eq!(ours.simple().to_string(), real.simple().to_string());
        assert_eq!(ours.get_version_num(), real.get_version_num());
        assert_eq!(ours.into_bytes(), bytes);
        for text in [
            real.hyphenated().to_string(),
            real.simple().to_string(),
            real.braced().to_string(),
            real.urn().to_string(),
        ] {
            assert!(!parse_uuid(&text));
            assert!(!parse_uuid(&text.to_uppercase()));
            let mut changed = text.into_bytes();
            for _ in 0..1 + rng.below(3) {
                rng.mutate(&mut changed, &symbols);
            }
            refused += usize::from(parse_uuid(std::str::from_utf8(&changed).unwrap()));
            cases += 3;
        }
        cases += 1;
    }
    // Texts of all lengths, with characters of several bytes.
    let pieces = [
        "-",
        "a",
        "7",
        "F",
        "{",
        "}",
        "urn:uuid:",
        "\u{e9}",
        "\u{1f4fa}",
        "x",
    ];
    for _ in 0..60_000 {
        let mut text = String::new();
        for _ in 0..rng.below(50) {
            let kinds = if rng.below(3) == 0 { pieces.len() } else { 4 };
            text.push_str(pieces[rng.below(kinds)]);
        }
        refused += usize::from(parse_uuid(&text));
        cases += 1;
    }
    println!("  {refused} refused by both, with the same message");
    compared("UUID, text in all forms, mutated and random", cases, seed);
}

#[test]
fn generated_uuids() {
    let mut set = [0u32; 128];
    for _ in 0..20_000 {
        let ours = rattle_crypto::uuid::Uuid::new_v4();
        let real = uuid::Uuid::parse_str(&ours.to_string()).unwrap();
        assert_eq!(real.get_version(), Some(uuid::Version::Random));
        assert_eq!(real.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(ours.to_string().len(), 36);
        let bits = u128::from_be_bytes(*ours.as_bytes());
        for (i, count) in set.iter_mut().enumerate() {
            *count += (bits >> i & 1) as u32;
        }
    }
    // 122 bits vary, each set about half the time: 700 is ten deviations.
    let varying = set.iter().filter(|&&n| n.abs_diff(10_000) < 700).count();
    assert_eq!(varying, 122);
    compared("UUID v4, generated and read by the uuid crate", 20_000, 0);
}
