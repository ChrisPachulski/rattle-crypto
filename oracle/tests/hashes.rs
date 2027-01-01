//! SHA-256, HMAC, HKDF, BLAKE2s and constant-time equality.

use oracle_crypto::{Prng, compared};

#[test]
fn sha256() {
    use rattle_crypto::sha2::Digest as _;
    use sha2::Digest as _;
    let seed = 0x5a25_6001;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    for len in 0..=4096 {
        let data = rng.bytes(len);
        let want = sha2::Sha256::digest(&data);
        let got = rattle_crypto::sha2::Sha256::digest(&data);
        assert_eq!(got[..], want[..], "length {len}");
        assert_eq!(format!("{got:x}"), format!("{want:x}"));
        assert_eq!(format!("{got:X}"), format!("{want:X}"));

        // In random pieces.
        let mut pieces = rattle_crypto::sha2::Sha256::new();
        let mut rest = &data[..];
        while !rest.is_empty() {
            let (head, tail) = rest.split_at(1 + rng.below(rest.len().min(200)));
            pieces.update(head);
            rest = tail;
        }
        assert_eq!(pieces.finalize()[..], want[..], "pieces, length {len}");
        cases += 2;
    }
    compared(
        "SHA-256, lengths 0..=4096, whole and in pieces",
        cases,
        seed,
    );
}

#[test]
fn hmac() {
    use rattle_crypto::hmac::Mac as _;
    use hmac::Mac as _;
    type Real = hmac::Hmac<sha2::Sha256>;
    type Ours = rattle_crypto::hmac::Hmac<rattle_crypto::sha2::Sha256>;
    let seed = 0x4ac_0001;
    let mut rng = Prng::new(seed);
    let (mut cases, mut refused) = (0, 0);
    for len in 0..=4096 {
        let (key, data) = (rng.some_bytes(200), rng.bytes(len));
        let mut real = <Real as hmac::Mac>::new_from_slice(&key).unwrap();
        real.update(&data);
        let mut ours = <Ours as rattle_crypto::hmac::Mac>::new_from_slice(&key).unwrap();
        let cut = rng.below(len + 1);
        ours.update(&data[..cut]);
        ours.update(&data[cut..]);
        let want = real.clone().finalize().into_bytes();
        assert_eq!(
            ours.clone().finalize().into_bytes()[..],
            want[..],
            "length {len}"
        );
        assert_eq!(ours.clone().verify_slice(&want), Ok(()));
        cases += 1;

        let mut tag = want.to_vec();
        rng.mutate(&mut tag, &[0, 1, 0x80, 0xff]);
        let real_ok = real.verify_slice(&tag).is_ok();
        assert_eq!(ours.verify_slice(&tag).is_ok(), real_ok, "length {len}");
        refused += usize::from(!real_ok);
        cases += 1;
    }
    println!("  {refused} changed tags refused by both");
    compared("HMAC-SHA-256, sign and verify", cases, seed);

    // ring's HMAC.
    for _ in 0..500 {
        let (key, data) = (rng.some_bytes(200), rng.some_bytes(300));
        let want = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key), &data);
        let mut ours = <Ours as rattle_crypto::hmac::Mac>::new_from_slice(&key).unwrap();
        ours.update(&data);
        assert_eq!(&ours.finalize().into_bytes()[..], want.as_ref());
    }
    compared("HMAC-SHA-256 against ring", 500, seed);
}

#[test]
fn hkdf() {
    type Real = hkdf::Hkdf<sha2::Sha256>;
    type Ours = rattle_crypto::hkdf::Hkdf<rattle_crypto::sha2::Sha256>;
    let seed = 0x4bdf_0001;
    let mut rng = Prng::new(seed);
    let (mut cases, mut refused) = (0, 0);
    for case in 0..20_000 {
        let salt = (rng.below(4) > 0).then(|| rng.some_bytes(100));
        let (ikm, info) = (rng.some_bytes(200), rng.some_bytes(200));
        // Now and then a length around the limit of 8160 bytes.
        let len = if case % 100 == 0 {
            8100 + rng.below(120)
        } else {
            rng.below(300)
        };
        let (want_prk, real) = Real::extract(salt.as_deref(), &ikm);
        let (got_prk, ours) = Ours::extract(salt.as_deref(), &ikm);
        assert_eq!(got_prk[..], want_prk[..]);
        let (mut want, mut got) = (vec![0u8; len], vec![0u8; len]);
        let real_result = real.expand(&info, &mut want).map_err(|e| e.to_string());
        let our_result = ours.expand(&info, &mut got).map_err(|e| e.to_string());
        assert_eq!(our_result, real_result, "length {len}");
        assert_eq!(got, want);
        refused += usize::from(real_result.is_err());

        let prk = rng.some_bytes(80);
        match (Real::from_prk(&prk), Ours::from_prk(&prk)) {
            (Ok(real), Ok(ours)) => {
                real.expand(&info, &mut want[..len.min(300)]).unwrap();
                ours.expand(&info, &mut got[..len.min(300)]).unwrap();
                assert_eq!(got, want);
            }
            (Err(real), Err(ours)) => {
                assert_eq!(ours.to_string(), real.to_string());
                refused += 1;
            }
            _ => panic!("from_prk disagrees on {} bytes", prk.len()),
        }
        cases += 2;
    }
    assert!(refused > 0);
    println!("  {refused} refused by both");
    compared("HKDF-SHA-256, extract, expand and from_prk", cases, seed);
}

#[test]
fn blake2s() {
    use blake2::digest::{Update as _, VariableOutput as _};
    use rattle_crypto::blake2::digest::{Update as _, VariableOutput as _};
    let seed = 0xb1a_0001;
    let mut rng = Prng::new(seed);
    let mut cases = 0;
    for len in 0..=4096 {
        let data = rng.bytes(len);
        let size = if len % 4 == 0 { 4 } else { rng.below(33) };
        let mut real = blake2::Blake2sVar::new(size).unwrap();
        let mut ours = rattle_crypto::blake2::Blake2sVar::new(size).unwrap();
        let cut = rng.below(len + 1);
        real.update(&data);
        ours.update(&data[..cut]);
        ours.update(&data[cut..]);
        let (mut want, mut got) = (vec![0u8; size], vec![0u8; size]);
        real.finalize_variable(&mut want).unwrap();
        ours.finalize_variable(&mut got).unwrap();
        assert_eq!(got, want, "length {len}, output {size}");
        cases += 1;
    }
    for size in 0..100 {
        for buffer in [0, 1, 4, 31, 32, 33, 64] {
            let real = blake2::Blake2sVar::new(size).map_err(|e| e.to_string());
            let ours = rattle_crypto::blake2::Blake2sVar::new(size).map_err(|e| e.to_string());
            assert_eq!(ours.as_ref().err(), real.as_ref().err(), "output {size}");
            if let (Ok(real), Ok(ours)) = (real, ours) {
                assert_eq!(
                    ours.finalize_variable(&mut vec![0u8; buffer])
                        .map_err(|e| e.to_string()),
                    real.finalize_variable(&mut vec![0u8; buffer])
                        .map_err(|e| e.to_string()),
                    "output {size}, buffer {buffer}"
                );
            }
            cases += 1;
        }
    }
    compared("BLAKE2s, lengths 0..=4096, and output sizes", cases, seed);
}

#[test]
fn equality() {
    let seed = 0xe9_0001;
    let mut rng = Prng::new(seed);
    let mut equal = 0;
    for _ in 0..50_000 {
        let left = rng.some_bytes(70);
        let mut right = left.clone();
        if rng.below(2) == 1 {
            rng.mutate(&mut right, &[0, 1, 0x7f, 0x80, 0xff]);
        }
        let real: bool = subtle::ConstantTimeEq::ct_eq(&left[..], &right[..]).into();
        let ours: bool = rattle_crypto::subtle::ConstantTimeEq::ct_eq(&left[..], &right[..]).into();
        assert_eq!(ours, real);
        assert_eq!(ours, left == right);
        equal += usize::from(ours);
    }
    assert!(equal > 10_000 && equal < 40_000);
    compared("ct_eq", 50_000, seed);
}

/// RFC 7693, appendix E: a hash over hashes of many lengths.
#[test]
fn rfc_7693_self_test() {
    fn sequence(len: usize, seed: u32) -> Vec<u8> {
        let mut a = 0xDEAD_4BADu32.wrapping_mul(seed);
        let mut b: u32 = 1;
        let mut out = Vec::new();
        for _ in 0..len {
            let t = a.wrapping_add(b);
            a = b;
            b = t;
            out.push((t >> 24) as u8);
        }
        out
    }
    fn hash(data: &[u8], len: usize) -> Vec<u8> {
        use rattle_crypto::blake2::digest::{Update, VariableOutput};
        let mut hash = rattle_crypto::blake2::Blake2sVar::new(len).unwrap();
        hash.update(data);
        let mut out = vec![0u8; len];
        hash.finalize_variable(&mut out).unwrap();
        out
    }
    /// Our library takes no key, so the blake2 crate does this half.
    fn keyed(key: &[u8], data: &[u8]) -> Vec<u8> {
        use blake2::Blake2sMac;
        use blake2::digest::consts::{U16, U20, U28, U32};
        use blake2::digest::{FixedOutput, KeyInit, Update};
        macro_rules! mac {
            ($size:ty) => {{
                let mut mac = <Blake2sMac<$size> as KeyInit>::new_from_slice(key).unwrap();
                mac.update(data);
                mac.finalize_fixed().to_vec()
            }};
        }
        match key.len() {
            16 => mac!(U16),
            20 => mac!(U20),
            28 => mac!(U28),
            _ => mac!(U32),
        }
    }
    let mut all = Vec::new();
    for out_len in [16usize, 20, 28, 32] {
        for in_len in [0usize, 3, 64, 65, 255, 1024] {
            let data = sequence(in_len, in_len as u32);
            all.extend(hash(&data, out_len));
            all.extend(keyed(&sequence(out_len, out_len as u32), &data));
        }
    }
    let hex: String = hash(&all, 32).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "6a411f08ce25adcdfb02aba641451cec53c598b24f4fc787fbdc88797f4c1dfe"
    );
}
