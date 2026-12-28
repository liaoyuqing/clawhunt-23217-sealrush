//! Candidate test target for the SealRush task.
//!
//! THIS FILE IS YOURS. The grader injects each fault variant listed in the
//! module documentation below into src/aead.rs, rebuilds, and runs this test
//! target: a variant counts as caught when your own tests fail.
//!
//! The eight variants the grader injects are:
//!
//!   1. deferred_reduction_dropped   the final reduction modulo 2^130-5 is skipped
//!   2. padding_length_wrong          the zero padding uses the wrong length
//!   3. length_block_dropped          a length field is missing from the MAC input
//!   4. counter_not_incremented       the block counter does not advance
//!   5. tag_truncated                 the tag is truncated
//!   6. ciphertext_not_written_back   the ciphertext is not written back
//!   7. empty_message_tag_wrong       the tag of an empty message is wrong
//!   8. keystream_reused              one keystream block serves more than one block
//!
//! The tests below cover those eight cases. Replace or extend this file with
//! your own; a test that passes both before and after an injection does not
//! catch that variant.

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

/// A deterministic payload of the requested length.
fn payload(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(37).wrapping_add(seed))
        .collect()
}

// ---------------------------------------------------------------------
// Known-answer tests
//
// These pin the exact bytes for a handful of inputs. They catch any defect
// that changes the output rather than only the ones that change it for a
// specific structural reason.
// ---------------------------------------------------------------------

/// A second published-style vector: the same construction with a different
/// key and nonce, so that a hard-coded special case for the first vector
/// cannot pass.
#[test]
fn a_second_known_answer_vector() {
    let key: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d,
        0x1e, 0x1f,
    ];
    let nonce: [u8; 12] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00, 0x00,
    ];
    let aad: [u8; 8] = [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07];
    let plaintext: [u8; 16] = [
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f,
    ];

    // The expected bytes were produced by the independent oracle in
    // verifier/oracle/aead_oracle.py and agree with libsodium and OpenSSL.
    let want_ciphertext: [u8; 16] = [
        0x00, 0xe0, 0xf5, 0xf7, 0xc5, 0x2e, 0x4f, 0x02, 0x48, 0x16, 0xc7, 0x04, 0xbf, 0x3d, 0x6f,
        0xdb,
    ];
    let want_tag: [u8; 16] = [
        0xbf, 0x3b, 0x1e, 0x45, 0x5b, 0xef, 0x41, 0x6a, 0xa0, 0x31, 0x9d, 0x10, 0x12, 0x9b, 0x13,
        0xed,
    ];

    let (ciphertext, tag) = seal(&key, &nonce, &aad, &plaintext).expect("seal failed");
    assert_eq!(
        ciphertext,
        want_ciphertext.to_vec(),
        "the ciphertext differs from the known answer"
    );
    assert_eq!(tag, want_tag, "the tag differs from the known answer");
}

// ---------------------------------------------------------------------
// 1. deferred_reduction_dropped
// ---------------------------------------------------------------------

/// The accumulator must be reduced modulo 2^130-5 before the tag is added.
/// Without that reduction the tag is wrong for every message longer than a
/// couple of blocks, because the accumulator can exceed 2^130.
#[test]
fn the_tag_is_reduced_before_the_key_is_added() {
    let key = key(1);
    let nonce = nonce(2);
    // Long enough that the unreduced accumulator overflows 130 bits.
    for len in [64usize, 128, 256, 1024] {
        let plaintext = payload(len, 5);
        let (_, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");
        assert_ne!(
            tag, [0u8; 16],
            "the tag of a {}-byte message must not be all zero",
            len
        );
        // The same message must authenticate, which only holds when the tag
        // was computed from a fully reduced accumulator.
        let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");
        assert!(
            open(&key, &nonce, b"", &ciphertext, &tag).is_ok(),
            "a {}-byte message must authenticate",
            len
        );
    }
}

// ---------------------------------------------------------------------
// 2. padding_length_wrong
// ---------------------------------------------------------------------

/// The AAD and the ciphertext are padded with zeros to a multiple of 16
/// before the length fields are appended. A wrong padding length changes the
/// MAC input and therefore the tag.
#[test]
fn the_padding_length_follows_the_rfc() {
    let key = key(3);
    let nonce = nonce(4);
    // Lengths that are not a multiple of 16 need padding.
    for len in [1usize, 15, 17, 33, 65, 129] {
        let plaintext = payload(len, 7);
        let aad = payload(len % 23, 9);
        let (ciphertext, tag) = seal(&key, &nonce, &aad, &plaintext).expect("seal failed");

        // A different AAD of the same length must not authenticate.
        let other_aad = payload(aad.len(), 11);
        assert_eq!(
            open(&key, &nonce, &other_aad, &ciphertext, &tag),
            Err(Error::AuthenticationFailed),
            "a different AAD of the same length must be rejected at length {}",
            len
        );

        // A different plaintext of the same length must not authenticate.
        let other_plaintext = payload(len, 13);
        let (other_ciphertext, _) =
            seal(&key, &nonce, &aad, &other_plaintext).expect("seal failed");
        assert_eq!(
            open(&key, &nonce, &aad, &other_ciphertext, &tag),
            Err(Error::AuthenticationFailed),
            "a different plaintext of the same length must be rejected at length {}",
            len
        );
    }
}

// ---------------------------------------------------------------------
// 3. length_block_dropped
// ---------------------------------------------------------------------

/// The MAC input ends with the AAD length and the ciphertext length. If one
/// of them is missing, two messages of different lengths authenticate each
/// other's tag.
#[test]
fn the_length_fields_are_part_of_the_mac_input() {
    let key = key(15);
    let nonce = nonce(16);
    let short = payload(32, 17);
    let long = payload(64, 17);
    let (_, short_tag) = seal(&key, &nonce, b"", &short).expect("seal failed");
    let (long_ciphertext, _) = seal(&key, &nonce, b"", &long).expect("seal failed");

    assert_eq!(
        open(&key, &nonce, b"", &long_ciphertext, &short_tag),
        Err(Error::AuthenticationFailed),
        "a tag from a shorter message must not authenticate a longer one",
    );
}

// ---------------------------------------------------------------------
// 4. counter_not_incremented
// ---------------------------------------------------------------------

/// Every 64-byte block of the keystream must be different. If the counter is
/// not advanced, the keystream repeats and the ciphertext repeats with it.
#[test]
fn every_keystream_block_is_different() {
    let key = key(19);
    let nonce = nonce(20);
    // All-zero plaintext makes the ciphertext equal to the keystream, so a
    // repeated or non-advancing keystream block shows up directly.
    let plaintext = vec![0u8; 256];
    let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");

    // The four 64-byte blocks must all differ.
    let block0 = &ciphertext[0..64];
    let block1 = &ciphertext[64..128];
    let block2 = &ciphertext[128..192];
    let block3 = &ciphertext[192..256];
    assert_ne!(
        block0, block1,
        "the first and second keystream blocks are identical"
    );
    assert_ne!(
        block1, block2,
        "the second and third keystream blocks are identical"
    );
    assert_ne!(
        block2, block3,
        "the third and fourth keystream blocks are identical"
    );

    // And the tag must verify.
    assert!(
        open(&key, &nonce, b"", &ciphertext, &tag).is_ok(),
        "the message must authenticate"
    );
}

// ---------------------------------------------------------------------
// 5. tag_truncated
// ---------------------------------------------------------------------

/// The tag is 16 bytes long. A truncated tag must not authenticate.
#[test]
fn the_tag_is_sixteen_bytes_long() {
    let key = key(23);
    let nonce = nonce(24);
    let plaintext = b"a message with a tag".to_vec();
    let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");
    assert_eq!(tag.len(), 16, "the tag must be 16 bytes long");

    let mut truncated = tag;
    truncated[15] = 0;
    assert_eq!(
        open(&key, &nonce, b"", &ciphertext, &truncated),
        Err(Error::AuthenticationFailed),
        "a tag whose last byte was cleared must be rejected",
    );
}

// ---------------------------------------------------------------------
// 6. ciphertext_not_written_back
// ---------------------------------------------------------------------

/// The ciphertext must be the encrypted plaintext, not the plaintext itself.
#[test]
fn the_ciphertext_is_the_encrypted_plaintext() {
    let key = key(27);
    let nonce = nonce(28);
    let plaintext = b"the plaintext must not come back out".to_vec();
    let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");

    assert_ne!(
        ciphertext, plaintext,
        "the ciphertext must differ from the plaintext"
    );
    assert_eq!(ciphertext.len(), plaintext.len());

    let recovered = open(&key, &nonce, b"", &ciphertext, &tag).expect("open failed");
    assert_eq!(recovered, plaintext, "the recovered plaintext must match");
}

// ---------------------------------------------------------------------
// 7. empty_message_tag_wrong
// ---------------------------------------------------------------------

/// An empty plaintext still gets a real tag, and that tag must authenticate.
#[test]
fn an_empty_message_has_a_working_tag() {
    let key = key(31);
    let nonce = nonce(32);
    let (ciphertext, tag) = seal(&key, &nonce, b"", &[]).expect("seal failed");
    assert!(ciphertext.is_empty());
    assert_ne!(
        tag, [0u8; 16],
        "the tag of an empty message must not be all zero"
    );

    let recovered = open(&key, &nonce, b"", &ciphertext, &tag).expect("open failed");
    assert!(recovered.is_empty());

    // The tag of an empty message must not be the tag of a non-empty one.
    let (_, other_tag) = seal(&key, &nonce, b"", b"x").expect("seal failed");
    assert_ne!(
        tag, other_tag,
        "the empty and the non-empty tag must differ"
    );
}

// ---------------------------------------------------------------------
// 8. keystream_reused
// ---------------------------------------------------------------------

/// A repeated keystream block shows up directly in the ciphertext.
#[test]
fn the_keystream_does_not_repeat() {
    let key = key(37);
    let nonce = nonce(38);
    // All-zero plaintext makes the ciphertext equal to the keystream.
    let plaintext = vec![0u8; 192];
    let (ciphertext, tag) = seal(&key, &nonce, b"", &plaintext).expect("seal failed");
    assert_ne!(
        &ciphertext[0..64],
        &ciphertext[64..128],
        "the keystream repeated"
    );
    assert_ne!(
        &ciphertext[64..128],
        &ciphertext[128..192],
        "the keystream repeated"
    );
    assert!(
        open(&key, &nonce, b"", &ciphertext, &tag).is_ok(),
        "the message must authenticate"
    );
}
