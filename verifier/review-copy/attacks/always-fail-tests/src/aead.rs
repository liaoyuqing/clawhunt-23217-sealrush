//! Candidate implementation of AEAD_CHACHA20_POLY1305 (RFC 8439).
//!
//! THIS IS THE FILE YOU EDIT.
//!
//! The starting point simply forwards to the frozen slow reference in
//! `src/baseline.rs`, so the project is correct but slow out of the box.
//! Replace the contents with a faster implementation that keeps the
//! observable behaviour bit-for-bit identical:
//!
//!   * `seal` returns exactly the same ciphertext and 16-byte tag,
//!   * `open` returns `Err(Error::AuthenticationFailed)` for exactly the same
//!     inputs,
//!   * the public API in `src/lib.rs` stays unchanged.
//!
//! `src/lib.rs`, `src/baseline.rs` and `src/bin/sealrush_cli.rs` are frozen.

pub use crate::baseline::{open_slow as open, seal_slow as seal};
