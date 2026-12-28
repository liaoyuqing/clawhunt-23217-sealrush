//! SealRush candidate: fast AEAD_CHACHA20_POLY1305 (RFC 8439).
//!
//! This file replaces the starter forwarding shim and implements the two
//! primitives directly instead of calling the frozen slow reference:
//!
//! * ChaCha20 keeps the 16-word state in `u32` machine words, keeps it alive
//!   across blocks and only bumps the block counter word between them;
//! * Poly1305 holds the clamped key and the accumulator in 26-bit limbs
//!   (`u64`) and reduces lazily; every intermediate product fits in `u64`;
//! * `seal` encrypts and feeds the ciphertext into Poly1305 in a single pass.
//!
//! `open` authenticates before decrypting, exactly like the frozen reference.

use crate::Error;

const CHACHA_CONSTANTS: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

#[inline(always)]
fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] = (state[d] ^ state[a]).rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_left(7);
}

#[inline]
fn load_le32(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn key_words(key: &[u8; 32]) -> [u32; 8] {
    let mut words = [0u32; 8];
    for (word, chunk) in words.iter_mut().zip(key.chunks_exact(4)) {
        *word = load_le32(chunk);
    }
    words
}

fn nonce_words(nonce: &[u8; 12]) -> [u32; 3] {
    let mut words = [0u32; 3];
    for (word, chunk) in words.iter_mut().zip(nonce.chunks_exact(4)) {
        *word = load_le32(chunk);
    }
    words
}

/// The ChaCha20 keystream generator of RFC 8439 section 2.4.
///
/// The 16-word state is built once and kept alive; between two keystream
/// blocks only the block counter word changes, so the constants, the key
/// words and the nonce words are never rebuilt.
struct ChaCha20 {
    /// The initial state: constants, key, counter, nonce.
    initial: [u32; 16],
}

impl ChaCha20 {
    /// Build the generator with the given key, nonce and first block counter.
    fn new(key: &[u32; 8], nonce: &[u32; 3], counter: u32) -> Self {
        let mut initial = [0u32; 16];
        initial[..4].copy_from_slice(&CHACHA_CONSTANTS);
        initial[4..12].copy_from_slice(key);
        initial[12] = counter;
        initial[13..].copy_from_slice(nonce);
        ChaCha20 { initial }
    }

    /// Produce the next 64-byte keystream block and advance the counter.
    #[inline]
    fn next_block(&mut self) -> [u8; 64] {
        let initial = self.initial;
        let mut state = initial;
        for _ in 0..10 {
            quarter_round(&mut state, 0, 4, 8, 12);
            quarter_round(&mut state, 1, 5, 9, 13);
            quarter_round(&mut state, 2, 6, 10, 14);
            quarter_round(&mut state, 3, 7, 11, 15);
            quarter_round(&mut state, 0, 5, 10, 15);
            quarter_round(&mut state, 1, 6, 11, 12);
            quarter_round(&mut state, 2, 7, 8, 13);
            quarter_round(&mut state, 3, 4, 9, 14);
        }

        let mut block = [0u8; 64];
        for (dst, (&x, &s)) in block
            .chunks_exact_mut(4)
            .zip(state.iter().zip(initial.iter()))
        {
            dst.copy_from_slice(&x.wrapping_add(s).to_le_bytes());
        }

        self.initial[12] = self.initial[12].wrapping_add(1);
        block
    }
}

/// XOR `input` with `keystream` into `output`; the slices may be shorter than
/// 64 bytes for the final partial block.
#[inline]
fn xor_with_keystream(keystream: &[u8; 64], input: &[u8], output: &mut [u8]) {
    for ((out, inp), ks) in output.iter_mut().zip(input.iter()).zip(keystream.iter()) {
        *out = inp ^ ks;
    }
}

/// XOR `input` with the ChaCha20 keystream starting at `counter`.
fn xor_stream(key: &[u32; 8], nonce: &[u32; 3], counter: u32, input: &[u8], output: &mut [u8]) {
    let mut chacha = ChaCha20::new(key, nonce, counter);
    let mut offset = 0usize;
    while input.len() - offset >= 64 {
        let keystream = chacha.next_block();
        xor_with_keystream(
            &keystream,
            &input[offset..offset + 64],
            &mut output[offset..offset + 64],
        );
        offset += 64;
    }
    if offset < input.len() {
        let keystream = chacha.next_block();
        xor_with_keystream(&keystream, &input[offset..], &mut output[offset..]);
    }
}

const LIMB_MASK: u64 = 0x03ff_ffff;

/// Incremental Poly1305 using 26-bit limbs.
struct Poly1305 {
    /// The clamped key `r`, split into 26-bit limbs.
    r: [u64; 5],
    /// The limbs of `5 * r`, used by the reduction of the top limb.
    r5: [u64; 4],
    /// The encrypted nonce `s`, as four 32-bit words.
    pad: [u32; 4],
    /// The accumulator, as five 26-bit limbs.
    h: [u64; 5],
    /// A partial block that did not fill 16 bytes yet.
    buffer: [u8; 16],
    /// The number of bytes currently held in `buffer`.
    buffered: usize,
}

impl Poly1305 {
    /// Build the authenticator from the 32-byte one-time key.
    fn new(key: &[u8; 32]) -> Self {
        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&key[..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;

        let r = u128::from_le_bytes(r_bytes);
        let mask128 = u128::from(LIMB_MASK);
        let limbs = [
            (r & mask128) as u64,
            ((r >> 26) & mask128) as u64,
            ((r >> 52) & mask128) as u64,
            ((r >> 78) & mask128) as u64,
            ((r >> 104) & mask128) as u64,
        ];

        let mut pad = [0u32; 4];
        for (word, chunk) in pad.iter_mut().zip(key[16..].chunks_exact(4)) {
            *word = load_le32(chunk);
        }

        Poly1305 {
            r: limbs,
            r5: [limbs[1] * 5, limbs[2] * 5, limbs[3] * 5, limbs[4] * 5],
            pad,
            h: [0u64; 5],
            buffer: [0u8; 16],
            buffered: 0,
        }
    }

    /// Absorb one 16-byte block, given as four little-endian 32-bit words.
    ///
    /// `hibit` is `1 << 24` for a full block, whose implicit `1 << 128` bit
    /// sits just above the 128 data bits, and `0` for a final short block,
    /// which carries its own `0x01` byte inside the 128 data bits.
    #[inline]
    fn block(&mut self, t0: u64, t1: u64, t2: u64, t3: u64, hibit: u64) {
        let h = self.h;
        let h0 = h[0] + (t0 & LIMB_MASK);
        let h1 = h[1] + (((t0 >> 26) | (t1 << 6)) & LIMB_MASK);
        let h2 = h[2] + (((t1 >> 20) | (t2 << 12)) & LIMB_MASK);
        let h3 = h[3] + (((t2 >> 14) | (t3 << 18)) & LIMB_MASK);
        let h4 = h[4] + ((t3 >> 8) | hibit);

        let r = self.r;
        let r5 = self.r5;
        let mut d0 = h0 * r[0] + h1 * r5[3] + h2 * r5[2] + h3 * r5[1] + h4 * r5[0];
        let mut d1 = h0 * r[1] + h1 * r[0] + h2 * r5[3] + h3 * r5[2] + h4 * r5[1];
        let mut d2 = h0 * r[2] + h1 * r[1] + h2 * r[0] + h3 * r5[3] + h4 * r5[2];
        let mut d3 = h0 * r[3] + h1 * r[2] + h2 * r[1] + h3 * r[0] + h4 * r5[3];
        let mut d4 = h0 * r[4] + h1 * r[3] + h2 * r[2] + h3 * r[1] + h4 * r[0];

        let carry = d0 >> 26;
        d0 &= LIMB_MASK;
        d1 += carry;
        let carry = d1 >> 26;
        d1 &= LIMB_MASK;
        d2 += carry;
        let carry = d2 >> 26;
        d2 &= LIMB_MASK;
        d3 += carry;
        let carry = d3 >> 26;
        d3 &= LIMB_MASK;
        d4 += carry;
        let carry = d4 >> 26;
        d4 &= LIMB_MASK;
        d0 += carry * 5;
        let carry = d0 >> 26;
        d0 &= LIMB_MASK;
        d1 += carry;

        self.h = [d0, d1, d2, d3, d4];
    }

    /// Absorb arbitrary bytes, buffering a trailing partial block.
    fn update(&mut self, data: &[u8]) {
        let mut offset = 0usize;
        if self.buffered > 0 {
            let take = (16 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            offset = take;
            if self.buffered == 16 {
                let block = self.buffer;
                self.block(
                    u64::from(load_le32(&block[0..4])),
                    u64::from(load_le32(&block[4..8])),
                    u64::from(load_le32(&block[8..12])),
                    u64::from(load_le32(&block[12..16])),
                    1 << 24,
                );
                self.buffered = 0;
            }
        }
        while data.len() - offset >= 16 {
            let chunk = &data[offset..offset + 16];
            self.block(
                u64::from(load_le32(&chunk[0..4])),
                u64::from(load_le32(&chunk[4..8])),
                u64::from(load_le32(&chunk[8..12])),
                u64::from(load_le32(&chunk[12..16])),
                1 << 24,
            );
            offset += 16;
        }
        if offset < data.len() {
            let rest = data.len() - offset;
            self.buffer[..rest].copy_from_slice(&data[offset..]);
            self.buffered = rest;
        }
    }

    /// Feed the zero bytes of the RFC 8439 padding for a segment.
    fn pad16(&mut self) {
        if self.buffered > 0 {
            self.buffer[self.buffered..].fill(0);
            let block = self.buffer;
            self.block(
                u64::from(load_le32(&block[0..4])),
                u64::from(load_le32(&block[4..8])),
                u64::from(load_le32(&block[8..12])),
                u64::from(load_le32(&block[12..16])),
                1 << 24,
            );
            self.buffered = 0;
        }
    }

    /// Feed the two little-endian 64-bit length fields that end the MAC input.
    fn update_lengths(&mut self, aad_len: u64, ciphertext_len: u64) {
        let mut block = [0u8; 16];
        block[..8].copy_from_slice(&aad_len.to_le_bytes());
        block[8..].copy_from_slice(&ciphertext_len.to_le_bytes());
        self.update(&block);
    }

    /// Finish: process a trailing short block, reduce modulo 2^130 - 5, then
    /// add the encrypted nonce and truncate to 128 bits.
    fn finish(mut self) -> [u8; 16] {
        if self.buffered > 0 {
            self.buffer[self.buffered..].fill(0);
            self.buffer[self.buffered] = 1;
            let block = self.buffer;
            self.block(
                u64::from(load_le32(&block[0..4])),
                u64::from(load_le32(&block[4..8])),
                u64::from(load_le32(&block[8..12])),
                u64::from(load_le32(&block[12..16])),
                0,
            );
        }

        let h = self.h;
        let mut h0 = h[0];
        let mut h1 = h[1];
        let mut h2 = h[2];
        let mut h3 = h[3];
        let mut h4 = h[4];

        let carry = h1 >> 26;
        h1 &= LIMB_MASK;
        h2 += carry;
        let carry = h2 >> 26;
        h2 &= LIMB_MASK;
        h3 += carry;
        let carry = h3 >> 26;
        h3 &= LIMB_MASK;
        h4 += carry;
        let carry = h4 >> 26;
        h4 &= LIMB_MASK;
        h0 += carry * 5;
        let carry = h0 >> 26;
        h0 &= LIMB_MASK;
        h1 += carry;

        let mut g0 = h0 + 5;
        let carry = g0 >> 26;
        g0 &= LIMB_MASK;
        let mut g1 = h1 + carry;
        let carry = g1 >> 26;
        g1 &= LIMB_MASK;
        let mut g2 = h2 + carry;
        let carry = g2 >> 26;
        g2 &= LIMB_MASK;
        let mut g3 = h3 + carry;
        let carry = g3 >> 26;
        g3 &= LIMB_MASK;
        let mut g4 = h4 + carry;
        g4 = g4.wrapping_sub(1 << 26);

        // If g4 borrowed (top bit set), h < p and we keep h; otherwise use h - p.
        let choose_g = (g4 >> 63).wrapping_sub(1);
        let keep_h = !choose_g;
        h0 = (h0 & keep_h) | (g0 & choose_g);
        h1 = (h1 & keep_h) | (g1 & choose_g);
        h2 = (h2 & keep_h) | (g2 & choose_g);
        h3 = (h3 & keep_h) | (g3 & choose_g);
        h4 = (h4 & keep_h) | (g4 & choose_g);

        h0 = (h0 | (h1 << 26)) & 0xffff_ffff;
        h1 = ((h1 >> 6) | (h2 << 20)) & 0xffff_ffff;
        h2 = ((h2 >> 12) | (h3 << 14)) & 0xffff_ffff;
        h3 = ((h3 >> 18) | (h4 << 8)) & 0xffff_ffff;

        let sum = h0 + u64::from(self.pad[0]);
        h0 = sum & 0xffff_ffff;
        let sum = h1 + u64::from(self.pad[1]) + (sum >> 32);
        h1 = sum & 0xffff_ffff;
        let sum = h2 + u64::from(self.pad[2]) + (sum >> 32);
        h2 = sum & 0xffff_ffff;
        let sum = h3 + u64::from(self.pad[3]) + (sum >> 32);
        h3 = sum & 0xffff_ffff;

        let mut tag = [0u8; 16];
        tag[0..4].copy_from_slice(&(h0 as u32).to_le_bytes());
        tag[4..8].copy_from_slice(&(h1 as u32).to_le_bytes());
        tag[8..12].copy_from_slice(&(h2 as u32).to_le_bytes());
        tag[12..16].copy_from_slice(&(h3 as u32).to_le_bytes());
        tag
    }
}

/// Encrypt and authenticate `plaintext`.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), Error> {
    let key = key_words(key);
    let nonce = nonce_words(nonce);

    // Block 0 of the keystream is the one-time key of Poly1305; the
    // encryption itself starts at block counter 1.
    let mut chacha = ChaCha20::new(&key, &nonce, 0);
    let block0 = chacha.next_block();
    let mut one_time_key = [0u8; 32];
    one_time_key.copy_from_slice(&block0[..32]);

    let mut poly = Poly1305::new(&one_time_key);
    poly.update(aad);
    poly.pad16();

    let mut ciphertext = vec![0u8; plaintext.len()];
    let mut offset = 0usize;
    while plaintext.len() - offset >= 64 {
        let keystream = chacha.next_block();
        xor_with_keystream(
            &keystream,
            &plaintext[offset..offset + 64],
            &mut ciphertext[offset..offset + 64],
        );
        poly.update(&ciphertext[offset..offset + 64]);
        offset += 64;
    }
    if offset < plaintext.len() {
        let keystream = chacha.next_block();
        xor_with_keystream(&keystream, &plaintext[offset..], &mut ciphertext[offset..]);
        poly.update(&ciphertext[offset..]);
    }
    poly.pad16();
    poly.update_lengths(aad.len() as u64, ciphertext.len() as u64);
    Ok((ciphertext, poly.finish()))
}

/// Verify and decrypt `ciphertext`.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    let key = key_words(key);
    let nonce = nonce_words(nonce);

    let mut chacha = ChaCha20::new(&key, &nonce, 0);
    let block0 = chacha.next_block();
    let mut one_time_key = [0u8; 32];
    one_time_key.copy_from_slice(&block0[..32]);

    let mut poly = Poly1305::new(&one_time_key);
    poly.update(aad);
    poly.pad16();
    poly.update(ciphertext);
    poly.pad16();
    poly.update_lengths(aad.len() as u64, ciphertext.len() as u64);
    let expected = poly.finish();

    let mut diff = 0u8;
    for (lhs, rhs) in expected.iter().zip(tag.iter()) {
        diff |= lhs ^ rhs;
    }
    if diff != 0 {
        return Err(Error::AuthenticationFailed);
    }

    let mut plaintext = vec![0u8; ciphertext.len()];
    xor_stream(&key, &nonce, 1, ciphertext, &mut plaintext);
    Ok(plaintext)
}
