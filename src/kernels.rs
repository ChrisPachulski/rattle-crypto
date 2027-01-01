//! AES-256-GCM in C, for processors with instructions for it: every declaration
//! of it and all of this crate's `unsafe`. The C is in `../c`.
//!
//! `aes_gcm` has the same in Rust, and uses it where `has_aes` says no. What
//! keeps this sound: C is given slices with their own lengths, and arrays of the
//! lengths that it relies on. It can only be reached with `Keys`, which
//! `Keys::new` makes only on a processor that has the instructions.

#![allow(unsafe_code)]

use std::sync::atomic::{AtomicU8, Ordering};

unsafe extern "C" {
    fn rattle_has_aes() -> i32;
    fn rattle_gcm_keys(key: *const u8, out: *mut u8);
    fn rattle_gcm_seal(
        keys: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_length: usize,
        text: *mut u8,
        length: usize,
        tag: *mut u8,
    );
    fn rattle_gcm_tag(
        keys: *const u8,
        nonce: *const u8,
        aad: *const u8,
        aad_length: usize,
        text: *const u8,
        length: usize,
        tag: *mut u8,
    );
    fn rattle_gcm_crypt(keys: *const u8, nonce: *const u8, text: *mut u8, length: usize);
}

const UNKNOWN: u8 = 0;
const NO: u8 = 1;
const YES: u8 = 2;

/// Whether the processor has the instructions, once that was asked.
static AES: AtomicU8 = AtomicU8::new(UNKNOWN);

fn has_aes() -> bool {
    match AES.load(Ordering::Relaxed) {
        UNKNOWN => {
            // SAFETY: it takes nothing and only looks at the processor.
            let found = if unsafe { rattle_has_aes() } != 0 {
                YES
            } else {
                NO
            };
            AES.store(found, Ordering::Relaxed);
            found == YES
        }
        known => known == YES,
    }
}

/// The 15 round keys and 8 powers of the hash key, 16 bytes each.
#[derive(Clone)]
pub(crate) struct Keys([u8; 368]);

impl Keys {
    /// None if the processor can't do it.
    pub(crate) fn new(key: &[u8; 32]) -> Option<Keys> {
        if !has_aes() {
            return None;
        }
        let mut keys = Keys([0u8; 368]);
        // SAFETY: C reads 32 bytes and writes 23 blocks of 16.
        unsafe { rattle_gcm_keys(key.as_ptr(), keys.0.as_mut_ptr()) };
        Some(keys)
    }

    /// Encrypts `text` where it is and gives its tag.
    pub(crate) fn seal(&self, nonce: &[u8; 12], aad: &[u8], text: &mut [u8]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        // SAFETY: both slices go with their lengths, and the arrays are as long
        // as C has them.
        unsafe {
            rattle_gcm_seal(
                self.0.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                text.as_mut_ptr(),
                text.len(),
                tag.as_mut_ptr(),
            );
        }
        tag
    }

    /// The tag that an encrypted `text` should have.
    pub(crate) fn tag(&self, nonce: &[u8; 12], aad: &[u8], text: &[u8]) -> [u8; 16] {
        let mut tag = [0u8; 16];
        // SAFETY: as in `seal`. C only reads `text`.
        unsafe {
            rattle_gcm_tag(
                self.0.as_ptr(),
                nonce.as_ptr(),
                aad.as_ptr(),
                aad.len(),
                text.as_ptr(),
                text.len(),
                tag.as_mut_ptr(),
            );
        }
        tag
    }

    /// Encrypts or decrypts `text` where it is.
    pub(crate) fn crypt(&self, nonce: &[u8; 12], text: &mut [u8]) {
        // SAFETY: as in `seal`.
        unsafe {
            rattle_gcm_crypt(
                self.0.as_ptr(),
                nonce.as_ptr(),
                text.as_mut_ptr(),
                text.len(),
            );
        }
    }
}
