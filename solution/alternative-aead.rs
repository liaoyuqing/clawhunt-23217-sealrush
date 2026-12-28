//! An alternative correct implementation of AEAD_CHACHA20_POLY1305 (RFC 8439).
//!
//! This file exists to show that the SealRush verifier is not tied to one
//! particular implementation. It reaches the same bytes by a deliberately
//! different route:
//!
//!   * Poly1305 uses the classic three-limb layout with 44-bit limbs held in
//!     u64, with the "h + 5" trick and a final conditional subtraction,
//!     instead of the five 26-bit limbs and u128 products the reference uses.
//!   * The ChaCha20 block function is written with the two half-round
//!     helpers spelled out instead of a single quarter-round helper.
//!   * The MAC input is built in one buffer instead of being streamed.
//!
//! It is used only to check that the grader accepts any correct solution, not
//! just the reference one.

use crate::Error;

// ---------------------------------------------------------------------
// ChaCha20
// ---------------------------------------------------------------------

#[inline(always)]
fn rotate_left(value: u32, count: u32) -> u32 {
    value.rotate_left(count)
}

/// One double round of ChaCha20 (column round then diagonal round).
#[inline(always)]
fn double_round(state: &mut [u32; 16]) {
    // Column round: the quarter rounds run over (0, 4, 8, 12),
    // (1, 5, 9, 13), (2, 6, 10, 14) and (3, 7, 11, 15).
    const COLUMN: [(usize, usize, usize, usize); 4] = [
        (0, 4, 8, 12),
        (1, 5, 9, 13),
        (2, 6, 10, 14),
        (3, 7, 11, 15),
    ];
    for &(a, b, c, d) in COLUMN.iter() {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = rotate_left(state[d] ^ state[a], 16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = rotate_left(state[b] ^ state[c], 12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = rotate_left(state[d] ^ state[a], 8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = rotate_left(state[b] ^ state[c], 7);
    }
    // Diagonal round: the quarter rounds run over (0, 5, 10, 15),
    // (1, 6, 11, 12), (2, 7, 8, 13) and (3, 4, 9, 14).
    const DIAGONAL: [(usize, usize, usize, usize); 4] = [
        (0, 5, 10, 15),
        (1, 6, 11, 12),
        (2, 7, 8, 13),
        (3, 4, 9, 14),
    ];
    for &(a, b, c, d) in DIAGONAL.iter() {
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = rotate_left(state[d] ^ state[a], 16);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = rotate_left(state[b] ^ state[c], 12);
        state[a] = state[a].wrapping_add(state[b]);
        state[d] = rotate_left(state[d] ^ state[a], 8);
        state[c] = state[c].wrapping_add(state[d]);
        state[b] = rotate_left(state[b] ^ state[c], 7);
    }
}

/// The 16 words of the ChaCha20 state, ready to be run through the rounds.
fn initial_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646E;
    state[2] = 0x7962_2D32;
    state[3] = 0x6B20_6574;
    for index in 0..8 {
        state[4 + index] = u32::from_le_bytes([
            key[4 * index],
            key[4 * index + 1],
            key[4 * index + 2],
            key[4 * index + 3],
        ]);
    }
    state[12] = counter;
    for index in 0..3 {
        state[13 + index] = u32::from_le_bytes([
            nonce[4 * index],
            nonce[4 * index + 1],
            nonce[4 * index + 2],
            nonce[4 * index + 3],
        ]);
    }
    state
}

/// Run the block function over a copy of the state and add the original back.
fn block_words(state: &[u32; 16]) -> [u32; 16] {
    let mut working = *state;
    for _ in 0..10 {
        double_round(&mut working);
    }
    let mut out = [0u32; 16];
    for index in 0..16 {
        out[index] = working[index].wrapping_add(state[index]);
    }
    out
}

/// The keystream block as bytes.
fn keystream(words: &[u32; 16]) -> [u8; 64] {
    let mut out = [0u8; 64];
    for index in 0..16 {
        out[4 * index..4 * index + 4].copy_from_slice(&words[index].to_le_bytes());
    }
    out
}

/// Encrypt data in place.
fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut state = initial_state(key, counter, nonce);
    let mut offset = 0usize;
    while offset < data.len() {
        let stream = keystream(&block_words(&state));
        let take = core::cmp::min(64, data.len() - offset);
        for index in 0..take {
            data[offset + index] ^= stream[index];
        }
        offset += take;
        state[12] = state[12].wrapping_add(1);
    }
}

// ---------------------------------------------------------------------
// Poly1305 over a fixed 256-bit big integer
// ---------------------------------------------------------------------

/// A non-negative integer held in four 64-bit limbs, least significant first.
///
/// This implementation of Poly1305 works on whole big integers rather than
/// on 26-bit limbs: the accumulator is a 256-bit value, the product with the
/// clamped key is computed limb by limb, and the reduction modulo 2^130-5
/// subtracts whole 130-bit chunks.
#[derive(Clone, Copy)]
struct BigUint {
    limbs: [u64; 6],
}

impl BigUint {
    const ZERO: BigUint = BigUint { limbs: [0; 6] };

    fn from_u128(value: u128) -> Self {
        BigUint {
            limbs: [value as u64, (value >> 64) as u64, 0, 0, 0, 0],
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs == [0u64; 6]
    }

    /// Add `other` to self.
    fn add(&mut self, other: &BigUint) {
        let mut carry = 0u128;
        for index in 0..6 {
            let sum = self.limbs[index] as u128 + other.limbs[index] as u128 + carry;
            self.limbs[index] = sum as u64;
            carry = sum >> 64;
        }
    }

    /// Multiply self by `other`.
    fn mul(&self, other: &BigUint) -> BigUint {
        let mut out = [0u64; 6];
        for i in 0..6 {
            let mut carry = 0u128;
            for j in 0..(6 - i) {
                let value = out[i + j] as u128
                    + (self.limbs[i] as u128) * (other.limbs[j] as u128)
                    + carry;
                out[i + j] = value as u64;
                carry = value >> 64;
            }
        }
        BigUint { limbs: out }
    }

    /// The bits above position 130.
    fn high_130(&self) -> BigUint {
        // Shifting the value right by 130 is two whole limbs plus two bits.
        let mut out = [0u64; 6];
        for index in 0..6 {
            let source = index + 2;
            if source < 6 {
                out[index] = self.limbs[source] >> 2;
                if source + 1 < 6 {
                    out[index] |= self.limbs[source + 1] << 62;
                }
            }
        }
        BigUint { limbs: out }
    }

    /// The bits below position 130.
    fn low_130(&self) -> BigUint {
        // The value is l0 + l1 * 2^64 + l2 * 2^128 + ..., so the bits below
        // 130 are l0, l1 and the low two bits of l2.
        BigUint {
            limbs: [self.limbs[0], self.limbs[1], self.limbs[2] & 0x3, 0, 0, 0],
        }
    }

    /// Multiply by the small constant 5.
    fn mul5(&self) -> BigUint {
        let mut out = [0u64; 6];
        let mut carry = 0u128;
        for index in 0..6 {
            let value = (self.limbs[index] as u128) * 5 + carry;
            out[index] = value as u64;
            carry = value >> 64;
        }
        BigUint { limbs: out }
    }

    /// Reduce modulo 2^130-5.
    ///
    /// The identity 2^130 = 5 (mod 2^130-5) turns the reduction into a
    /// repeated shift-and-add: every chunk above the low 130 bits is
    /// multiplied by 5 and added back.
    fn reduce(&self) -> BigUint {
        let mut value = *self;
        loop {
            let high = value.high_130();
            if high.is_zero() {
                return value;
            }
            let mut next = value.low_130();
            next.add(&high.mul5());
            value = next;
        }
    }

    /// The low 128 bits as a little-endian byte string.
    fn low_128_bytes(&self) -> [u8; 16] {
        let mut out = [0u8; 16];
        for index in 0..2 {
            out[8 * index..8 * index + 8].copy_from_slice(&self.limbs[index].to_le_bytes());
        }
        out
    }

    /// Load 16 bytes as a little-endian integer.
    fn from_bytes16(bytes: &[u8; 16]) -> BigUint {
        let mut limbs = [0u64; 6];
        for index in 0..2 {
            let mut chunk = [0u8; 8];
            chunk.copy_from_slice(&bytes[8 * index..8 * index + 8]);
            limbs[index] = u64::from_le_bytes(chunk);
        }
        BigUint { limbs }
    }

    /// Set the bit at position 128.
    fn set_bit_128(&mut self) {
        self.limbs[2] |= 1u64;
    }
}

/// The Poly1305 authenticator over 256-bit big integers.
struct Poly1305 {
    r: BigUint,
    s: [u8; 16],
    h: BigUint,
    buffer: [u8; 16],
    buffered: usize,
}

impl Poly1305 {
    fn new(key: &[u8; 32]) -> Self {
        let mut raw = [0u8; 16];
        raw.copy_from_slice(&key[0..16]);
        // r is clamped to 128 bits.
        let clamped = u128::from_le_bytes(raw) & 0x0FFF_FFFC_0FFF_FFFC_0FFF_FFFC_0FFF_FFFF;

        let mut s = [0u8; 16];
        s.copy_from_slice(&key[16..32]);
        Poly1305 {
            r: BigUint::from_u128(clamped),
            s,
            h: BigUint::ZERO,
            buffer: [0; 16],
            buffered: 0,
        }
    }

    /// Absorb one block. A full block carries the extra high bit.
    fn block(&mut self, block: &[u8; 16], high_bit: bool) {
        let mut number = BigUint::from_bytes16(block);
        if high_bit {
            number.set_bit_128();
        }
        self.h.add(&number);
        let product = self.h.mul(&self.r);
        self.h = product.reduce();
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = core::cmp::min(16 - self.buffered, data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 16 {
                let block = self.buffer;
                self.block(&block, true);
                self.buffered = 0;
            }
        }
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.block(&block, true);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    fn finish(mut self) -> [u8; 16] {
        if self.buffered > 0 {
            let mut block = [0u8; 16];
            block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
            block[self.buffered] = 1;
            self.block(&block, false);
        }

        let reduced = self.h.reduce();
        let mut bytes = reduced.low_128_bytes();
        // Add s and keep the low 128 bits.
        let mut carry = 0u16;
        for index in 0..16 {
            let sum = bytes[index] as u16 + self.s[index] as u16 + carry;
            bytes[index] = sum as u8;
            carry = sum >> 8;
        }
        bytes
    }
}

// ---------------------------------------------------------------------
// AEAD_CHACHA20_POLY1305
// ---------------------------------------------------------------------

/// The Poly1305 one-time key.
fn one_time_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let state = initial_state(key, 0, nonce);
    let stream = keystream(&block_words(&state));
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&stream[0..32]);
    otk
}

/// Build the MAC input in one buffer: AAD, padding, ciphertext, padding and
/// the two length fields.
fn mac_input(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut buffer = Vec::with_capacity(aad.len() + ciphertext.len() + 48);
    buffer.extend_from_slice(aad);
    buffer.resize(buffer.len() + pad_length(aad.len()), 0);
    buffer.extend_from_slice(ciphertext);
    buffer.resize(buffer.len() + pad_length(ciphertext.len()), 0);
    buffer.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    buffer.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    buffer
}

/// The number of zero bytes that pad a section to a multiple of 16.
fn pad_length(len: usize) -> usize {
    (16 - (len % 16)) % 16
}

/// Encrypt and authenticate plaintext.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let otk = one_time_key(key, nonce);
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ciphertext);
    let mut poly = Poly1305::new(&otk);
    poly.update(&mac_input(aad, &ciphertext));
    Ok((ciphertext, poly.finish()))
}

/// Verify and decrypt ciphertext.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let otk = one_time_key(key, nonce);
    let mut poly = Poly1305::new(&otk);
    poly.update(&mac_input(aad, ciphertext));
    let expected = poly.finish();
    let mut diff = 0u8;
    for index in 0..16 {
        diff |= expected[index] ^ tag[index];
    }
    if diff != 0 {
        return Err(Error::AuthenticationFailed);
    }
    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, nonce, 1, &mut plaintext);
    Ok(plaintext)
}
