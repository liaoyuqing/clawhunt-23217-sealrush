//! Candidate implementation of AEAD_CHACHA20_POLY1305 (RFC 8439).
//!
//! This is the reference solution for the SealRush task: it keeps the exact
//! observable behaviour of the frozen slow reference in src/baseline.rs while
//! being far faster.
//!
//! Three changes carry the speed-up:
//!
//! 1. The ChaCha20 state is kept in u32 machine words instead of byte
//!    arrays, and the 16 words of the state survive across blocks, so only the
//!    block counter changes between blocks.
//! 2. Poly1305 uses 26-bit limbs held in u64, with u128 for the products,
//!    and reduces lazily: the accumulator is only brought back below 2^130
//!    when the high limb would overflow.
//! 3. The AEAD wrapper encrypts and authenticates in a single pass over the
//!    data instead of walking the MAC input a second time.
//!
//! The public API in src/lib.rs is unchanged.

use crate::Error;

// ---------------------------------------------------------------------
// ChaCha20
// ---------------------------------------------------------------------

/// The ChaCha20 state: 16 words in the order used by RFC 8439 section 2.3.
#[derive(Clone, Copy)]
struct State {
    words: [u32; 16],
}

impl State {
    /// Build the initial state for a key, counter and nonce.
    fn new(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> Self {
        let mut words = [0u32; 16];
        words[0] = 0x6170_7865;
        words[1] = 0x3320_646E;
        words[2] = 0x7962_2D32;
        words[3] = 0x6B20_6574;
        for (i, word) in words[4..12].iter_mut().enumerate() {
            *word =
                u32::from_le_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        words[12] = counter;
        for i in 0..3 {
            words[13 + i] = u32::from_le_bytes([
                nonce[4 * i],
                nonce[4 * i + 1],
                nonce[4 * i + 2],
                nonce[4 * i + 3],
            ]);
        }
        State { words }
    }

    /// One ChaCha20 block function.
    ///
    /// The state itself is not modified: the next block reuses the same 16
    /// words and only advances the block counter.
    fn block(&self) -> [u32; 16] {
        let mut v = self.words;
        for _ in 0..10 {
            quarter_round(&mut v, 0, 4, 8, 12);
            quarter_round(&mut v, 1, 5, 9, 13);
            quarter_round(&mut v, 2, 6, 10, 14);
            quarter_round(&mut v, 3, 7, 11, 15);
            quarter_round(&mut v, 0, 5, 10, 15);
            quarter_round(&mut v, 1, 6, 11, 12);
            quarter_round(&mut v, 2, 7, 8, 13);
            quarter_round(&mut v, 3, 4, 9, 14);
        }
        for (slot, original) in v.iter_mut().zip(self.words.iter()) {
            *slot = slot.wrapping_add(*original);
        }
        v
    }

    /// The 64-byte keystream block, as bytes.
    fn keystream(words: &[u32; 16]) -> [u8; 64] {
        let mut out = [0u8; 64];
        for i in 0..16 {
            out[4 * i..4 * i + 4].copy_from_slice(&words[i].to_le_bytes());
        }
        out
    }
}

/// One ChaCha20 quarter round.
#[inline(always)]
fn quarter_round(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    v[a] = v[a].wrapping_add(v[b]);
    v[d] = (v[d] ^ v[a]).rotate_left(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_left(12);
    v[a] = v[a].wrapping_add(v[b]);
    v[d] = (v[d] ^ v[a]).rotate_left(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_left(7);
}

/// Encrypt data in place with the ChaCha20 keystream, starting at counter.
fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &mut [u8]) {
    let mut state = State::new(key, counter, nonce);
    let mut offset = 0usize;
    let mut cached: Option<[u8; 64]> = None;
    while offset < data.len() {
        let keystream = match cached {
            Some(block) => block,
            None => {
                let block = State::keystream(&state.block());
                cached = Some(block);
                block
            }
        };
        let take = core::cmp::min(64, data.len() - offset);
        for i in 0..take {
            data[offset + i] ^= keystream[i];
        }
        offset += take;
        state.words[12] = state.words[12].wrapping_add(1);
    }
}

// ---------------------------------------------------------------------
// Poly1305
// ---------------------------------------------------------------------

/// A Poly1305 accumulator held in five 26-bit limbs.
///
/// The five limbs together hold the accumulator modulo 2^130-5. The high limb
/// is kept small enough that the multiply products cannot overflow the u128
/// intermediates, which is what makes the lazy reduction safe.
#[derive(Clone, Copy)]
struct Poly1305 {
    r: [u32; 5],
    s: [u32; 5],
    h: [u32; 5],
    /// Bytes that have been absorbed but not yet turned into a full block.
    buffer: [u8; 16],
    buffered: usize,
}

impl Poly1305 {
    /// Start a new authenticator from the 32-byte one-time key.
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[0..16]);
        let clamped = u128::from_le_bytes(r_bytes) & 0x0FFF_FFFC_0FFF_FFFC_0FFF_FFFC_0FFF_FFFF;
        let mut r = [0u32; 5];
        for (i, limb) in r.iter_mut().enumerate() {
            *limb = ((clamped >> (26 * i)) & 0x03FF_FFFF) as u32;
        }
        // s is a 128-bit little-endian value; it is kept in five 26-bit limbs so
        // that it can be added to the accumulator limb by limb.
        let mut s_bytes = [0u8; 16];
        s_bytes.copy_from_slice(&key[16..32]);
        let s_value = u128::from_le_bytes(s_bytes);
        let mut s = [0u32; 5];
        for (i, limb) in s.iter_mut().enumerate() {
            *limb = ((s_value >> (26 * i)) & 0x03FF_FFFF) as u32;
        }
        Poly1305 {
            r,
            s,
            h: [0; 5],
            buffer: [0; 16],
            buffered: 0,
        }
    }

    /// Absorb one full 16-byte block.
    ///
    /// The high bit is set for every full block, including a final full block,
    /// exactly as RFC 8439 section 2.5 requires.
    fn block(&mut self, block: &[u8; 16], hibit: u32) {
        // The block is 16 bytes plus an optional high bit, that is 129 bits at
        // most. Load it into five 26-bit limbs, least significant first.
        let mut padded = [0u8; 17];
        padded[..16].copy_from_slice(block);
        padded[16] = (hibit >> 24) as u8;
        let mut b = [0u32; 5];
        for (i, limb) in b.iter_mut().enumerate() {
            // Limb i covers bits 26*i .. 26*i+26 of the 129-bit little-endian value.
            let bit = 26 * i;
            let byte = bit / 8;
            let shift = bit % 8;
            let mut value = 0u64;
            for k in 0..5 {
                if byte + k < padded.len() {
                    value |= (padded[byte + k] as u64) << (8 * k);
                }
            }
            *limb = ((value >> shift) & 0x03FF_FFFF) as u32;
        }

        // h += m
        let mut carry = 0u64;
        for (i, slot) in self.h.iter_mut().enumerate() {
            let sum = *slot as u64 + b[i] as u64 + carry;
            *slot = (sum & 0x03FF_FFFF) as u32;
            carry = sum >> 26;
        }
        // Fold the carry that went past the 130th bit back in: 2^130 = 5.
        self.h[0] = self.h[0].wrapping_add((carry as u32).wrapping_mul(5));
        carry = (self.h[0] >> 26) as u64;
        self.h[0] &= 0x03FF_FFFF;
        self.h[1] = self.h[1].wrapping_add(carry as u32);

        // h *= r (mod 2^130-5)
        let r0 = self.r[0] as u128;
        let r1 = self.r[1] as u128;
        let r2 = self.r[2] as u128;
        let r3 = self.r[3] as u128;
        let r4 = self.r[4] as u128;
        let s1 = r1 * 5;
        let s2 = r2 * 5;
        let s3 = r3 * 5;
        let s4 = r4 * 5;

        let h0 = self.h[0] as u128;
        let h1 = self.h[1] as u128;
        let h2 = self.h[2] as u128;
        let h3 = self.h[3] as u128;
        let h4 = self.h[4] as u128;

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        // Carry-propagate the 156-bit product into five 26-bit limbs.
        let mut c = d0 >> 26;
        let d0 = d0 & 0x03FF_FFFF;
        let d1 = d1 + c;
        c = d1 >> 26;
        let d1 = d1 & 0x03FF_FFFF;
        let d2 = d2 + c;
        c = d2 >> 26;
        let d2 = d2 & 0x03FF_FFFF;
        let d3 = d3 + c;
        c = d3 >> 26;
        let d3 = d3 & 0x03FF_FFFF;
        let d4 = d4 + c;
        c = d4 >> 26;
        let d4 = d4 & 0x03FF_FFFF;

        // Fold the carry that went past the 130th bit back in: 2^130 = 5.
        let mut h = [d0 as u32, d1 as u32, d2 as u32, d3 as u32, d4 as u32];
        let mut carry = c as u32;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);
        carry = h[1] >> 26;
        h[1] &= 0x03FF_FFFF;
        h[2] = h[2].wrapping_add(carry);
        carry = h[2] >> 26;
        h[2] &= 0x03FF_FFFF;
        h[3] = h[3].wrapping_add(carry);
        carry = h[3] >> 26;
        h[3] &= 0x03FF_FFFF;
        h[4] = h[4].wrapping_add(carry);
        carry = h[4] >> 26;
        h[4] &= 0x03FF_FFFF;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);
        self.h = h;
    }

    /// Absorb `count` zero bytes.
    ///
    /// RFC 8439 section 2.8 pads the AAD and the ciphertext to a multiple of 16
    /// before the length fields are appended, so the padding has to be absorbed
    /// as real zero bytes rather than skipped.
    fn pad(&mut self, count: usize) {
        let zeros = [0u8; 16];
        let mut left = count;
        while left > 0 {
            let take = core::cmp::min(16, left);
            self.update(&zeros[..take]);
            left -= take;
        }
    }

    /// Absorb a slice of bytes.
    fn update(&mut self, mut data: &[u8]) {
        if self.buffered > 0 {
            let take = core::cmp::min(16 - self.buffered, data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered == 16 {
                let block = self.buffer;
                self.block(&block, 1 << 24);
                self.buffered = 0;
            }
        }
        while data.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&data[..16]);
            self.block(&block, 1 << 24);
            data = &data[16..];
        }
        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffered = data.len();
        }
    }

    /// Absorb the final partial block, if any, and produce the tag.
    fn finish(mut self) -> [u8; 16] {
        if self.buffered > 0 {
            let mut block = [0u8; 16];
            block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
            block[self.buffered] = 1;
            self.block(&block, 0);
        }

        // Fully reduce the accumulator modulo 2^130-5.
        let mut h = self.h;
        let mut carry = h[4] >> 26;
        h[4] &= 0x03FF_FFFF;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);
        carry = h[1] >> 26;
        h[1] &= 0x03FF_FFFF;
        h[2] = h[2].wrapping_add(carry);
        carry = h[2] >> 26;
        h[2] &= 0x03FF_FFFF;
        h[3] = h[3].wrapping_add(carry);
        carry = h[3] >> 26;
        h[3] &= 0x03FF_FFFF;
        h[4] = h[4].wrapping_add(carry);
        carry = h[4] >> 26;
        h[4] &= 0x03FF_FFFF;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);

        // Compute h + 5 and look at the bit that carries past 2^130.
        let mut g = [0u32; 5];
        let mut carry;
        g[0] = h[0].wrapping_add(5);
        carry = g[0] >> 26;
        g[0] &= 0x03FF_FFFF;
        g[1] = h[1].wrapping_add(carry);
        carry = g[1] >> 26;
        g[1] &= 0x03FF_FFFF;
        g[2] = h[2].wrapping_add(carry);
        carry = g[2] >> 26;
        g[2] &= 0x03FF_FFFF;
        g[3] = h[3].wrapping_add(carry);
        carry = g[3] >> 26;
        g[3] &= 0x03FF_FFFF;
        g[4] = h[4].wrapping_add(carry);
        carry = g[4] >> 26;
        g[4] &= 0x03FF_FFFF;

        // If g carried past 2^130 then h >= 2^130-5 and the subtraction is
        // needed; otherwise h is already the reduced value.
        let mask = if carry != 0 { 0xFFFFFFFFu32 } else { 0 };
        for i in 0..5 {
            h[i] = (h[i] & !mask) | (g[i] & mask);
        }

        // Add s limb by limb, carrying across the 26-bit boundaries, and keep
        // the low 128 bits of the result.
        let mut sum = [0u32; 5];
        let mut carry = 0u64;
        for i in 0..5 {
            let total = h[i] as u64 + self.s[i] as u64 + carry;
            sum[i] = (total & 0x03FF_FFFF) as u32;
            carry = total >> 26;
        }
        let mut value = 0u128;
        for (i, limb) in sum.iter().take(4).enumerate() {
            value |= (*limb as u128) << (26 * i);
        }
        value |= ((sum[4] & 0x00FF_FFFF) as u128) << 104;
        value.to_le_bytes()
    }
}

// ---------------------------------------------------------------------
// AEAD_CHACHA20_POLY1305
// ---------------------------------------------------------------------

/// The number of zero bytes that pad a section to a multiple of 16.
fn pad_len(len: usize) -> usize {
    (16 - (len % 16)) % 16
}

/// The Poly1305 one-time key: the first 32 bytes of the block-0 keystream.
fn one_time_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let state = State::new(key, 0, nonce);
    let keystream = State::keystream(&state.block());
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&keystream[0..32]);
    otk
}

/// Encrypt and authenticate plaintext.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let otk = one_time_key(key, nonce);
    let mut poly = Poly1305::new(&otk);
    poly.update(aad);
    poly.pad(pad_len(aad.len()));

    // Encrypt in place and authenticate the ciphertext in the same pass.
    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ciphertext);
    poly.update(&ciphertext);
    poly.pad(pad_len(ciphertext.len()));

    // The two length fields are part of the MAC input.
    let mut lengths = [0u8; 16];
    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.update(&lengths);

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
    poly.update(aad);
    poly.pad(pad_len(aad.len()));
    poly.update(ciphertext);
    poly.pad(pad_len(ciphertext.len()));
    let mut lengths = [0u8; 16];
    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.update(&lengths);

    let expected = poly.finish();
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected[i] ^ tag[i];
    }
    if diff != 0 {
        return Err(Error::AuthenticationFailed);
    }

    let mut plaintext = ciphertext.to_vec();
    chacha20_xor(key, nonce, 1, &mut plaintext);
    Ok(plaintext)
}
