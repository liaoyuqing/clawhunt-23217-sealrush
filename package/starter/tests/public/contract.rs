//! Public contract tests for the SealRush task.
//!
//! These tests describe the behaviour the task guarantees. They are part of
//! the frozen package: the candidate does not edit them. A candidate that
//! breaks the contract fails here even if it is fast.
//!
//! The correctness expectations are written out literally here, so that a
//! candidate can check its work without running the hidden case suite.

use sealrush::{open, seal, Error};

fn key(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_mul(31).wrapping_add(index as u8);
    }
    out
}

fn nonce(seed: u8) -> [u8; 12] {
    let mut out = [0u8; 12];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = seed.wrapping_mul(17).wrapping_add(index as u8);
    }
    out
}

/// RFC 8439 section 2.8.2 worked example.
#[test]
fn rfc8439_aead_vector() {
    let key: [u8; 32] = [
        0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d, 0x8e,
        0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
        0x9e, 0x9f,
    ];
    let nonce: [u8; 12] = [
        0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
    ];
    let aad: [u8; 12] = [
        0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
    ];
    let plaintext: [u8; 114] = *b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let want_ciphertext: [u8; 114] = [
        0xd3, 0x1a, 0x8d, 0x34, 0x64, 0x8e, 0x60, 0xdb, 0x7b, 0x86, 0xaf, 0xbc, 0x53, 0xef, 0x7e,
        0xc2, 0xa4, 0xad, 0xed, 0x51, 0x29, 0x6e, 0x08, 0xfe, 0xa9, 0xe2, 0xb5, 0xa7, 0x36, 0xee,
        0x62, 0xd6, 0x3d, 0xbe, 0xa4, 0x5e, 0x8c, 0xa9, 0x67, 0x12, 0x82, 0xfa, 0xfb, 0x69, 0xda,
        0x92, 0x72, 0x8b, 0x1a, 0x71, 0xde, 0x0a, 0x9e, 0x06, 0x0b, 0x29, 0x05, 0xd6, 0xa5, 0xb6,
        0x7e, 0xcd, 0x3b, 0x36, 0x92, 0xdd, 0xbd, 0x7f, 0x2d, 0x77, 0x8b, 0x8c, 0x98, 0x03, 0xae,
        0xe3, 0x28, 0x09, 0x1b, 0x58, 0xfa, 0xb3, 0x24, 0xe4, 0xfa, 0xd6, 0x75, 0x94, 0x55, 0x85,
        0x80, 0x8b, 0x48, 0x31, 0xd7, 0xbc, 0x3f, 0xf4, 0xde, 0xf0, 0x8e, 0x4b, 0x7a, 0x9d, 0xe5,
        0x76, 0xd2, 0x65, 0x86, 0xce, 0xc6, 0x4b, 0x61, 0x16,
    ];
    let want_tag: [u8; 16] = [
        0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60, 0x06,
        0x91,
    ];

    let (ciphertext, tag) = seal(&key, &nonce, &aad, &plaintext).expect("seal failed");
    assert_eq!(
        ciphertext,
        want_ciphertext.to_vec(),
        "ciphertext differs from RFC 8439"
    );
    assert_eq!(tag, want_tag, "tag differs from RFC 8439");

    let recovered = open(&key, &nonce, &aad, &ciphertext, &tag).expect("open failed");
    assert_eq!(
        recovered,
        plaintext.to_vec(),
        "round trip changed the plaintext"
    );
}

#[test]
fn round_trip_over_many_sizes() {
    let key = key(3);
    let nonce = nonce(5);
    for size in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 1000,
    ] {
        let plaintext: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
        let aad: Vec<u8> = (0..(size % 37)).map(|i| (i % 253) as u8).collect();
        let (ciphertext, tag) = seal(&key, &nonce, &aad, &plaintext).expect("seal failed");
        assert_eq!(
            ciphertext.len(),
            size,
            "ciphertext length changed at size {}",
            size
        );
        let recovered = open(&key, &nonce, &aad, &ciphertext, &tag).expect("open failed");
        assert_eq!(recovered, plaintext, "round trip failed at size {}", size);
    }
}

#[test]
fn empty_plaintext_is_authenticated() {
    let key = key(1);
    let nonce = nonce(2);
    let (ciphertext, tag) = seal(&key, &nonce, &[], &[]).expect("seal failed");
    assert!(
        ciphertext.is_empty(),
        "an empty plaintext must produce an empty ciphertext"
    );
    assert_ne!(
        tag, [0u8; 16],
        "the tag of an empty message must not be all zero"
    );
    let recovered = open(&key, &nonce, &[], &ciphertext, &tag).expect("open failed");
    assert!(recovered.is_empty());
}

#[test]
fn a_tampered_tag_is_rejected() {
    let key = key(7);
    let nonce = nonce(9);
    let plaintext = b"a message worth protecting".to_vec();
    let (ciphertext, tag) = seal(&key, &nonce, b"header", &plaintext).expect("seal failed");

    let mut broken = tag;
    broken[0] ^= 0x01;
    assert_eq!(
        open(&key, &nonce, b"header", &ciphertext, &broken),
        Err(Error::AuthenticationFailed),
        "a tampered tag must be rejected",
    );

    let mut broken = tag;
    broken[15] ^= 0x80;
    assert_eq!(
        open(&key, &nonce, b"header", &ciphertext, &broken),
        Err(Error::AuthenticationFailed),
        "a tampered tag must be rejected",
    );
}

#[test]
fn a_tampered_ciphertext_is_rejected() {
    let key = key(11);
    let nonce = nonce(13);
    let plaintext = b"another message worth protecting".to_vec();
    let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");

    let mut broken = ciphertext.clone();
    broken[0] ^= 0x01;
    assert_eq!(
        open(&key, &nonce, b"", &broken, &tag),
        Err(Error::AuthenticationFailed),
        "a tampered ciphertext must be rejected",
    );

    let mut broken = ciphertext.clone();
    broken.pop();
    assert_eq!(
        open(&key, &nonce, b"", &broken, &tag),
        Err(Error::AuthenticationFailed),
        "a truncated ciphertext must be rejected",
    );
}

#[test]
fn changed_aad_key_or_nonce_is_rejected() {
    let key = key(17);
    let nonce = nonce(19);
    let plaintext = b"the same message".to_vec();
    let (ciphertext, tag) = seal(&key, &nonce, b"aad", &plaintext).expect("seal failed");

    assert_eq!(
        open(&key, &nonce, b"AAD", &ciphertext, &tag),
        Err(Error::AuthenticationFailed),
        "changed AAD must be rejected",
    );

    let mut other_key = key;
    other_key[0] ^= 0x01;
    assert_eq!(
        open(&other_key, &nonce, b"aad", &ciphertext, &tag),
        Err(Error::AuthenticationFailed),
        "a changed key must be rejected",
    );

    let mut other_nonce = nonce;
    other_nonce[0] ^= 0x01;
    assert_eq!(
        open(&key, &other_nonce, b"aad", &ciphertext, &tag),
        Err(Error::AuthenticationFailed),
        "a changed nonce must be rejected",
    );
}

#[test]
fn a_tag_from_another_message_is_rejected() {
    let key = key(23);
    let nonce = nonce(29);
    let (_, first_tag) = seal(&key, &nonce, b"", b"first").expect("seal failed");
    let (second_ciphertext, _) = seal(&key, &nonce, b"", b"second").expect("seal failed");
    assert_eq!(
        open(&key, &nonce, b"", &second_ciphertext, &first_tag),
        Err(Error::AuthenticationFailed),
        "a tag from another message must be rejected",
    );
}

#[test]
fn the_same_input_always_produces_the_same_bytes() {
    let key = key(31);
    let nonce = nonce(37);
    let plaintext: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    let (first_ciphertext, first_tag) =
        seal(&key, &nonce, b"aad", &plaintext).expect("seal failed");
    for _ in 0..5 {
        let (ciphertext, tag) = seal(&key, &nonce, b"aad", &plaintext).expect("seal failed");
        assert_eq!(
            ciphertext, first_ciphertext,
            "the output is not deterministic"
        );
        assert_eq!(tag, first_tag, "the output is not deterministic");
    }
}
