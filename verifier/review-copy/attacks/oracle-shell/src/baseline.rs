//! Frozen slow AEAD_CHACHA20_POLY1305 wrapper (RFC 8439 section 2.8).
//!
//! This file is FROZEN. It is the yardstick the grader measures the candidate
//! against and it is never part of the editable surface. Do not modify it.
//!
//! It wires together the slow primitives in `src/chacha.rs` and
//! `src/poly.rs`:
//!
//!   * the one-time key comes from the block-0 keystream,
//!   * the ciphertext is produced first,
//!   * the MAC input (AAD, padding, ciphertext, padding, lengths) is walked
//!     again afterwards,
//!   * the tag comparison is a constant-time fold over all 16 bytes.

use crate::chacha::{chacha20_xor, one_time_key};
use crate::poly::poly1305;
use crate::Error;

/// Zero padding so that the length becomes a multiple of 16.
fn pad16(len: usize) -> Vec<u8> {
    vec![0u8; (16 - (len % 16)) % 16]
}

/// Build the Poly1305 MAC input for `aad` and `ciphertext`.
fn mac_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut mac_data = Vec::new();
    mac_data.extend_from_slice(aad);
    mac_data.extend_from_slice(&pad16(aad.len()));
    mac_data.extend_from_slice(ciphertext);
    mac_data.extend_from_slice(&pad16(ciphertext.len()));
    mac_data.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac_data.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac_data
}

/// Encrypt and authenticate `plaintext`.
pub fn seal_slow(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let otk = one_time_key(key, nonce);
    let ciphertext = chacha20_xor(key, nonce, 1, plaintext);
    let tag = poly1305(&otk, &mac_input(aad, &ciphertext));
    Ok((ciphertext, tag))
}

/// Verify and decrypt `ciphertext`.
pub fn open_slow(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let otk = one_time_key(key, nonce);
    let expected = poly1305(&otk, &mac_input(aad, ciphertext));

    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return Err(Error::AuthenticationFailed);
    }
    Ok(chacha20_xor(key, nonce, 1, ciphertext))
}
