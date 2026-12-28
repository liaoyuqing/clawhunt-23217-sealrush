//! Frozen slow Poly1305 authenticator (RFC 8439 section 2.5).
//!
//! This file is FROZEN. It is the slow yardstick the grader measures the
//! candidate against, and it is never part of the editable surface.
//! Do not modify it.
//!
//! The implementation is deliberately naive: it performs a schoolbook
//! big-integer multiply and a binary long-division reduction modulo 2^130-5
//! for every 16-byte block of the message.

use std::cmp::Ordering;

/// 2^130 - 5, little-endian.
const POLY_P: [u8; 17] = [
    0xFB, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x03,
];

/// Compare two little-endian non-negative integers.
pub(crate) fn bn_cmp(a: &[u8], b: &[u8]) -> Ordering {
    let width = a.len().max(b.len());
    for i in (0..width).rev() {
        let x = *a.get(i).unwrap_or(&0);
        let y = *b.get(i).unwrap_or(&0);
        if x != y {
            return x.cmp(&y);
        }
    }
    Ordering::Equal
}

/// Add two little-endian non-negative integers.
pub(crate) fn bn_add(a: &[u8], b: &[u8]) -> Vec<u8> {
    let width = a.len().max(b.len());
    let mut out = vec![0u8; width + 1];
    let mut carry: u16 = 0;
    for (i, slot) in out.iter_mut().enumerate().take(width) {
        let x = *a.get(i).unwrap_or(&0) as u16;
        let y = *b.get(i).unwrap_or(&0) as u16;
        let sum = x + y + carry;
        *slot = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    out[width] = carry as u8;
    out
}

/// Subtract `b` from `a`; the caller guarantees `a >= b`.
pub(crate) fn bn_sub(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len()];
    let mut borrow: i16 = 0;
    for i in 0..a.len() {
        let x = a[i] as i16;
        let y = *b.get(i).unwrap_or(&0) as i16;
        let mut diff = x - y - borrow;
        if diff < 0 {
            diff += 256;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out[i] = diff as u8;
    }
    out
}

/// Shift a little-endian integer left by `k` bits.
pub(crate) fn bn_shl(a: &[u8], k: usize) -> Vec<u8> {
    let byte_shift = k / 8;
    let bit_shift = k % 8;
    let mut out = vec![0u8; a.len() + byte_shift + 1];
    for i in 0..a.len() {
        let value = a[i] as u32;
        out[i + byte_shift] |= ((value << bit_shift) & 0xFF) as u8;
        if bit_shift != 0 {
            out[i + byte_shift + 1] |= (value >> (8 - bit_shift)) as u8;
        }
    }
    out
}

/// Test bit `i` of a little-endian integer.
pub(crate) fn bn_bit(a: &[u8], i: usize) -> bool {
    let byte = i / 8;
    if byte >= a.len() {
        return false;
    }
    (a[byte] >> (i % 8)) & 1 == 1
}

/// Schoolbook multiplication: for every set bit of `b`, add `a` shifted left.
pub(crate) fn bn_mul(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; a.len() + b.len() + 1];
    for i in 0..b.len() * 8 {
        if !bn_bit(b, i) {
            continue;
        }
        let shifted = bn_shl(a, i);
        let mut carry: u16 = 0;
        for j in 0..shifted.len() {
            let sum = out[j] as u16 + shifted[j] as u16 + carry;
            out[j] = (sum & 0xFF) as u8;
            carry = sum >> 8;
        }
        let mut j = shifted.len();
        while carry > 0 && j < out.len() {
            let sum = out[j] as u16 + carry;
            out[j] = (sum & 0xFF) as u8;
            carry = sum >> 8;
            j += 1;
        }
    }
    out
}

/// Reduce a big integer modulo 2^130 - 5 by binary long division.
pub(crate) fn bn_mod_p(value: &[u8]) -> Vec<u8> {
    let mut rest = value.to_vec();
    for k in (0..=130).rev() {
        let shifted = bn_shl(&POLY_P, k);
        if bn_cmp(&rest, &shifted) != Ordering::Less {
            rest = bn_sub(&rest, &shifted);
        }
    }
    // The remainder is strictly below 2^130-5, so 17 bytes are enough.
    let mut out = vec![0u8; 17];
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = *rest.get(i).unwrap_or(&0);
    }
    out
}

/// Poly1305 authenticator over `msg` with the 32-byte one-time key.
pub(crate) fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut clamped = [0u8; 17];
    clamped[..16].copy_from_slice(&key[0..16]);
    clamped[3] &= 15;
    clamped[7] &= 15;
    clamped[11] &= 15;
    clamped[15] &= 15;
    clamped[4] &= 252;
    clamped[8] &= 252;
    clamped[12] &= 252;
    let r = clamped.to_vec();
    let s = &key[16..32];

    let mut acc = vec![0u8; 17];
    let mut offset = 0usize;
    while offset < msg.len() {
        let take = core::cmp::min(16, msg.len() - offset);
        let mut block = [0u8; 17];
        block[..take].copy_from_slice(&msg[offset..offset + take]);
        block[take] = 1;
        let sum = bn_add(&acc, &block);
        let product = bn_mul(&sum, &r);
        acc = bn_mod_p(&product);
        offset += take;
    }

    let total = bn_add(&acc, s);
    let mut tag = [0u8; 16];
    for (i, byte) in tag.iter_mut().enumerate() {
        *byte = *total.get(i).unwrap_or(&0);
    }
    tag
}
