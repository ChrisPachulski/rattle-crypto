//! Base64: text, results and errors of every engine.

use oracle_crypto::{Prng, compared};

use base64::engine::general_purpose as real;
use rattle_crypto::base64::engine::general_purpose as ours;

type Engines = (&'static str, real::GeneralPurpose, ours::GeneralPurpose);

fn engines() -> Vec<Engines> {
    macro_rules! pairs {
        ($($name:ident),*) => { vec![$((stringify!($name), real::$name, ours::$name)),*] };
    }
    pairs!(
        STANDARD,
        STANDARD_PAD_INDIFFERENT,
        STANDARD_NO_PAD,
        STANDARD_NO_PAD_INDIFFERENT,
        URL_SAFE,
        URL_SAFE_PAD_INDIFFERENT,
        URL_SAFE_NO_PAD,
        URL_SAFE_NO_PAD_INDIFFERENT
    )
}

/// Decodes with both and compares the bytes, or the kind, place and message of
/// the error. True if the text was refused.
fn decode((name, real, ours): &Engines, text: &[u8]) -> bool {
    use rattle_crypto::base64::DecodeError as Our;
    let real = base64::Engine::decode(real, text);
    let ours = rattle_crypto::base64::Engine::decode(ours, text);
    match (real, ours) {
        (Ok(real), Ok(ours)) => {
            assert_eq!(ours, real, "{name}: {:?}", String::from_utf8_lossy(text));
            false
        }
        (Err(real), Err(ours)) => {
            let same = match (&real, &ours) {
                (base64::DecodeError::InvalidByte(a, b), Our::InvalidByte(c, d)) => {
                    a == c && b == d
                }
                (base64::DecodeError::InvalidLength(a), Our::InvalidLength(b)) => a == b,
                (
                    base64::DecodeError::InvalidLastSymbol {
                        offset,
                        symbol,
                        symbol_value,
                    },
                    Our::InvalidLastSymbol {
                        offset: a,
                        symbol: b,
                        symbol_value: c,
                    },
                ) => offset == a && symbol == b && symbol_value == c,
                (base64::DecodeError::InvalidPadding, Our::InvalidPadding) => true,
                _ => false,
            };
            let text = String::from_utf8_lossy(text);
            assert!(same, "{name}: {text:?}: {ours} instead of {real}");
            assert_eq!(ours.to_string(), real.to_string());
            assert_eq!(format!("{ours:?}"), format!("{real:?}"));
            true
        }
        (real, ours) => panic!(
            "{name}: {:?}: {ours:?} instead of {real:?}",
            String::from_utf8_lossy(text)
        ),
    }
}

#[test]
fn encoding() {
    let seed = 0xb64_0001;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    for len in (0..=600).chain([4095, 4096, 4097, 65_536]) {
        let data = rng.bytes(len);
        for engine in engines() {
            let want = base64::Engine::encode(&engine.1, &data);
            assert_eq!(rattle_crypto::base64::Engine::encode(&engine.2, &data), want);
            let mut appended = "head.".to_string();
            rattle_crypto::base64::Engine::encode_string(&engine.2, &data, &mut appended);
            assert_eq!(appended, format!("head.{want}"));
            assert!(!decode(&engine, want.as_bytes()));
            cases += 2;
        }
    }
    compared("base64, encoded and decoded again, 8 engines", cases, seed);
}

/// All texts of up to 2 bytes, and up to 6 of a few telling ones.
#[test]
fn short_texts() {
    let (mut cases, mut refused) = (0, 0);
    let engines = engines();
    let mut check = |text: &[u8]| {
        for engine in &engines {
            cases += 1;
            refused += usize::from(decode(engine, text));
        }
    };
    check(b"");
    for a in 0..=255u8 {
        check(&[a]);
        for b in 0..=255u8 {
            check(&[a, b]);
        }
    }
    // The first, last and middle values, both alphabets' ends, padding and junk.
    let telling = b"Aw/_=\n\xff";
    for len in 3..=6u32 {
        for code in 0..telling.len().pow(len) {
            let text: Vec<u8> = (0..len)
                .map(|i| telling[code / telling.len().pow(i) % telling.len()])
                .collect();
            check(&text);
        }
    }
    assert!(refused > 0 && refused < cases);
    println!("  {refused} refused by both");
    compared("base64, all short texts, 8 engines", cases, 0);
}

#[test]
fn changed_texts() {
    let seed = 0xb64_0002;
    let mut rng = Prng::new(seed);
    let engines = engines();
    let symbols: Vec<u8> = (0..=255)
        .chain(*b"====----____++++////AZaz09\n\r ")
        .collect();
    let (mut cases, mut refused) = (0, 0);
    for _ in 0..60_000 {
        let from = &engines[rng.below(engines.len())];
        let len = if rng.below(20) == 0 { 400 } else { 60 };
        let mut text = base64::Engine::encode(&from.1, rng.some_bytes(len)).into_bytes();
        for _ in 0..rng.below(4) {
            rng.mutate(&mut text, &symbols);
        }
        for engine in &engines {
            cases += 1;
            refused += usize::from(decode(engine, &text));
        }
    }
    assert!(refused > 0 && refused < cases);
    println!("  {refused} refused by both");
    compared("base64, mutated encodings, 8 engines", cases, seed);
}

#[test]
fn random_texts() {
    let seed = 0xb64_0003;
    let mut rng = Prng::new(seed);
    let engines = engines();
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/-_";
    let (mut cases, mut refused) = (0, 0);
    for case in 0..60_000 {
        let len = rng.below(80);
        let text: Vec<u8> = if case % 4 == 0 {
            rng.bytes(len)
        } else {
            // Without one of the pairs of ends, so that long texts can be valid.
            let part = if case % 2 == 0 {
                &alphabet[..64]
            } else {
                &alphabet[..62]
            };
            (0..len).map(|_| rng.pick(part)).collect()
        };
        for engine in &engines {
            cases += 1;
            refused += usize::from(decode(engine, &text));
        }
    }
    assert!(refused > 0 && refused < cases);
    println!("  {refused} refused by both");
    compared("base64, random texts, 8 engines", cases, seed);
}

/// Texts long enough for the loop that decodes 512 symbols at once, good and
/// with one byte changed anywhere.
#[test]
fn long_texts() {
    let seed = 0xb64_0004;
    let mut rng = Prng::new(seed);
    let (mut cases, mut refused) = (0, 0);
    for engine in engines() {
        for case in 0..4000 {
            let bytes = rng.bytes(300 + case % 1300);
            let mut text = base64::Engine::encode(&engine.1, &bytes).into_bytes();
            assert!(!decode(&engine, &text));
            for _ in 0..3 {
                let at = rng.below(text.len());
                let old = text[at];
                text[at] = rng.next() as u8;
                refused += usize::from(decode(&engine, &text));
                text[at] = old;
            }
            cases += 4;
        }
    }
    assert!(refused > cases / 4);
    println!("  {refused} refused by both");
    compared(
        "base64, texts of 400 to 2136 symbols, 8 engines",
        cases,
        seed,
    );
}

/// With the processor's instructions, if it has them, and without, at every offset from a multiple of 32.
#[test]
fn both_ways_of_encoding() {
    use rattle_crypto_core::base64::{encode, encode_portable};
    let seed = 0xb64_0006;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    for len in 0..=300 {
        for offset in 0..32 {
            let buffer = rng.bytes(len + 64);
            let start = buffer.as_ptr().align_offset(32) + offset;
            let data = &buffer[start..start + len];
            for (url, pad, real) in [
                (false, true, real::STANDARD),
                (false, false, real::STANDARD_NO_PAD),
                (true, true, real::URL_SAFE),
                (true, false, real::URL_SAFE_NO_PAD),
            ] {
                let want = ["x.", &base64::Engine::encode(&real, data)].concat();
                let (mut new, mut portable) = (b"x.".to_vec(), b"x.".to_vec());
                encode(url, pad, data, &mut new);
                encode_portable(url, pad, data, &mut portable);
                assert_eq!(new, want.as_bytes(), "{len} bytes at {offset}");
                assert_eq!(portable, want.as_bytes(), "{len} bytes at {offset}, portable");
                cases += 2;
            }
        }
    }
    compared("base64, encoded both ways at every offset", cases, seed);
}
