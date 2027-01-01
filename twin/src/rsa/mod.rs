// Made by tools/make_twin.py from proved/rsa/src/lib.rt: change that file, not this one.
//! Verifying RS256 signatures (RSASSA-PKCS1-v1_5 with SHA-256, RFC 8017 §8.2.2), proved to decide
//! the definition in `//proved/rfc8017`.
//!
//! All of it is public: keys, messages and signatures. So nothing here takes care to run in
//! constant time.

mod limbs;
mod montgomery;

/// What §9.2 puts before a SHA-256 digest.
const PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20,
];

/// The number of an exponent that is odd and from 3 to 2^33 - 1, without a leading zero.
fn exponent(e: &[u8]) -> Option<u64>
{
    if e.is_empty() || e.len() > 5 || e[0] == 0 {
        return None;
    }
    let mut value: u64 = 0;
    'octets: for i in 0..e.len() {
        value = value * 256 + e[i] as u64;
    }
    if value % 2 == 1 && value >= 3 && value < 0x2_0000_0000 {
        Some(value)
    } else {
        None
    }
}

/// EMSA-PKCS1-v1_5-ENCODE (§9.2).
fn encode(message: &[u8], len: usize) -> Vec<u8>
{
    let digest = crate::sha256::sha256(message);
    let mut out: Vec<u8> = Vec::with_capacity(len);
    out.push(0);
    out.push(1);
    'padding: for _i in 0..len - 54 {
        out.push(0xff);
    }
    out.push(0);
    out.extend_from_slice(&PREFIX);
    out.extend_from_slice(&digest);
    out
}

/// Whether `signature` is an RS256 signature of `message` by the key of modulus `n` and exponent
/// `e`, which are big-endian. `specs.acceptable` lists which keys and lengths it takes: a modulus
/// of 256 to 1024 bytes, odd and without a leading zero, an exponent that is odd and from 3 to
/// 2^33 - 1, without a leading zero, a signature as long as the modulus, whose number is below the
/// modulus and not zero, and a message of fewer than 2^61 bytes. Anything else gives false.
pub fn verify(n: &[u8], e: &[u8], message: &[u8], signature: &[u8]) -> bool
{
    let len = n.len();
    if len < 256 || len > 1024 || signature.len() != len || message.len() > 0x1fff_ffff_ffff_ffff {
        return false;
    }
    if n[0] == 0 || n[len - 1] % 2 == 0 {
        return false;
    }
    let Some(power) = exponent(e) else {
        return false;
    };
    let modulus = limbs::from_bytes(n);
    let number = limbs::from_bytes(signature);
    if !limbs::is_less(number.as_slice(), modulus.as_slice()) || limbs::is_zero(number.as_slice()) {
        return false;
    }
    // The whole encoding is built and compared. Parsing what the signature holds instead is how
    // forgeries with odd padding get through.
    let opened = montgomery::power(number.as_slice(), power, modulus.as_slice());
    let encoded = encode(message, len);
    let wanted = limbs::from_bytes(encoded.as_slice());
    limbs::is_equal(opened.as_slice(), wanted.as_slice())
}
