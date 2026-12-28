//! The candidate test target.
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
//! Write tests that fail when any of those is reintroduced. A test that
//! passes both before and after the injection does not catch the variant.
//!
//! The trivial test below passes; replace it with your own tests.

#[test]
fn candidate_tests_start_here() {
    // Replace this with tests that catch the fault variants listed above.
    assert_eq!(1 + 1, 2);
}
