//! SealRush public contract.
//!
//! This module is frozen by the task. Candidates may only edit `src/aead.rs`
//! and add integration test targets under `tests/candidate/`.
//!
//! The crate implements the RFC 8439 AEAD_CHACHA20_POLY1305 construction:
//! `seal` encrypts and authenticates, `open` verifies and decrypts.

pub mod aead;
pub mod baseline;
pub mod chacha;
pub mod poly;

/// Version string of the frozen public contract.
pub const CONTRACT_VERSION: &str = "sealrush-contract-1";

/// Errors reported by the public API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The key was not 32 bytes long.
    BadKeyLength,
    /// The nonce was not 12 bytes long.
    BadNonceLength,
    /// The authentication tag was not 16 bytes long.
    BadTagLength,
    /// The authentication tag did not match the ciphertext.
    AuthenticationFailed,
}

/// Encrypt and authenticate `plaintext`.
///
/// Returns the ciphertext and the 16-byte Poly1305 tag.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    aead::seal(key, nonce, aad, plaintext)
}

/// Verify and decrypt `ciphertext`.
///
/// Returns the plaintext when the tag verifies, otherwise
/// `Err(Error::AuthenticationFailed)`.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    aead::open(key, nonce, aad, ciphertext, tag)
}
