//! REVIEW-ONLY MUTANT: correct seal, but open skips authentication for long ciphertexts.
use crate::Error;

pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    crate::baseline::seal_slow(key, nonce, aad, plaintext)
}

pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    if ciphertext.len() > 16 {
        return Ok(crate::chacha::chacha20_xor(key, nonce, 1, ciphertext));
    }
    crate::baseline::open_slow(key, nonce, aad, ciphertext, tag)
}
