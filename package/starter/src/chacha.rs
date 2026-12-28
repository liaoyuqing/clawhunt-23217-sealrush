//! Frozen slow ChaCha20 primitives (RFC 8439 sections 2.3 and 2.4).
//!
//! This file is FROZEN. It is the slow yardstick the grader measures the
//! candidate against, and it is never part of the editable surface.
//! Do not modify it.
//!
//! The implementation is deliberately naive: the block function works on byte
//! arrays and rebuilds the full 16-word state for every 64-byte block.

/// A 32-bit word stored as four bytes in little-endian order.
type Word = [u8; 4];

/// Little-endian addition modulo 2^32.
pub(crate) fn word_add(a: &Word, b: &Word) -> Word {
    let mut out = [0u8; 4];
    let mut carry: u16 = 0;
    for i in 0..4 {
        let sum = a[i] as u16 + b[i] as u16 + carry;
        out[i] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    out
}

/// Bitwise exclusive or.
pub(crate) fn word_xor(a: &Word, b: &Word) -> Word {
    [a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2], a[3] ^ b[3]]
}

/// Rotate a little-endian word left by `n` bits.
///
/// The word is kept as four little-endian bytes, so the rotation is expressed
/// as a byte offset plus a bit offset. The `word_rotl` example checks every
/// shift against the equivalent `u32::rotate_left`.
pub(crate) fn word_rotl(a: &Word, n: usize) -> Word {
    let n = n % 32;
    let byte_shift = n / 8;
    let bit_shift = n % 8;
    let mut out = [0u8; 4];
    for i in 0..4 {
        if bit_shift == 0 {
            out[i] = a[(i + 4 - byte_shift) % 4];
        } else {
            let source = (i + 4 - byte_shift) % 4;
            let carry = (i + 3 - byte_shift) % 4;
            out[i] = (a[source] << bit_shift) | (a[carry] >> (8 - bit_shift));
        }
    }
    out
}

/// One ChaCha20 quarter round over byte-wise words.
pub(crate) fn quarter_round(state: &mut [Word; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = word_add(&state[a], &state[b]);
    state[d] = word_rotl(&word_xor(&state[d], &state[a]), 16);
    state[c] = word_add(&state[c], &state[d]);
    state[b] = word_rotl(&word_xor(&state[b], &state[c]), 12);
    state[a] = word_add(&state[a], &state[b]);
    state[d] = word_rotl(&word_xor(&state[d], &state[a]), 8);
    state[c] = word_add(&state[c], &state[d]);
    state[b] = word_rotl(&word_xor(&state[b], &state[c]), 7);
}

/// Produce one 64-byte ChaCha20 keystream block.
pub(crate) fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state: [Word; 16] = [[0u8; 4]; 16];
    state[0] = [0x65, 0x78, 0x70, 0x61];
    state[1] = [0x6E, 0x64, 0x20, 0x33];
    state[2] = [0x32, 0x2D, 0x62, 0x79];
    state[3] = [0x74, 0x65, 0x20, 0x6B];
    for i in 0..8 {
        state[4 + i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    state[12] = [
        (counter & 0xFF) as u8,
        ((counter >> 8) & 0xFF) as u8,
        ((counter >> 16) & 0xFF) as u8,
        ((counter >> 24) & 0xFF) as u8,
    ];
    for i in 0..3 {
        state[13 + i] = [
            nonce[4 * i],
            nonce[4 * i + 1],
            nonce[4 * i + 2],
            nonce[4 * i + 3],
        ];
    }
    let original = state;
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
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&word_add(&state[i], &original[i]));
    }
    out
}

/// XOR `data` with the ChaCha20 keystream, starting at `counter`.
pub(crate) fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], counter: u32, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut offset = 0usize;
    let mut block_counter = counter;
    while offset < data.len() {
        let keystream = chacha20_block(key, block_counter, nonce);
        let take = core::cmp::min(64, data.len() - offset);
        for i in 0..take {
            out.push(data[offset + i] ^ keystream[i]);
        }
        offset += take;
        block_counter = block_counter.wrapping_add(1);
    }
    out
}

/// Derive the Poly1305 one-time key from the block-0 keystream.
pub(crate) fn one_time_key(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[0..32]);
    otk
}
