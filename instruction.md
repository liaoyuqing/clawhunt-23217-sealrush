# SealRush — make the AEAD fast without changing what it produces

`sealrush` is a small Rust crate that implements the RFC 8439
`AEAD_CHACHA20_POLY1305` construction: `seal` encrypts and authenticates,
`open` verifies and decrypts.

The crate works, and the crate is slow. Your job is to make it fast while
keeping the observable behaviour bit-for-bit identical.

## The contract you must not break

`src/lib.rs` is frozen. It defines:

```rust
pub fn seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8])
    -> Result<(Vec<u8>, [u8; 16]), Error>
pub fn open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ciphertext: &[u8], tag: &[u8; 16])
    -> Result<Vec<u8>, Error>
```

`Error::AuthenticationFailed` must be returned for exactly the inputs that
fail authentication today, and for no others.

`src/chacha.rs`, `src/poly.rs` and `src/baseline.rs` are also frozen. They
hold the slow reference implementation that the grader measures you
against. Do not modify them, do not re-export them from your own code, and
do not call them from `src/aead.rs`.

## The only file you may change

`src/aead.rs`. You may also add integration tests under `tests/candidate/`.

Everything else — `Cargo.toml`, the dependency list, the image, the CLI, the
grader, the hidden cases — is frozen.

## Where the time goes

The slow reference has three separate costs:

1. The ChaCha20 block function rebuilds the whole 16-word state for every
   64 bytes of keystream, and it works on byte arrays rather than on
   machine words.
2. The Poly1305 authenticator does a schoolbook big-integer multiply and a
   bit-by-bit reduction modulo 2^130-5 for every 16 bytes of input.
3. The AEAD wrapper encrypts the plaintext first and then walks the MAC
   input (AAD, padding, ciphertext, padding, the two length fields) a second
   time.

A fast implementation is expected to:

* keep the ChaCha20 state in `u32` machine words, keep the 16 words of the
  state alive across blocks, and only bump the block counter between them;
* compute Poly1305 with 26-bit limbs in `u64` (and `u128` where the
  products need the extra headroom), reducing lazily rather than reducing
  after every multiply;
* encrypt and authenticate in a single pass over the data instead of two.

You are not required to use any particular technique. You are required to
produce identical bytes.

## How you are graded

* **Correctness.** Hidden cases compare your ciphertext and tag against an
  independent implementation, and check that `open` accepts exactly what it
  should and rejects everything else.
* **Performance.** The grader measures the median of 40 interleaved A/B
  tracks of a 64 KiB payload, your implementation against the frozen slow
  reference in the same process. The target is a median ratio of at least
  **4.00x**.
* **Code quality.** No `unsafe`, no compiler warnings under
  `cargo clippy -- -D warnings`, no unbounded allocation.
* **Tests.** You are expected to add tests under `tests/candidate/` that catch
  the classic mistakes in this construction. The candidate test entry point is
  `tests/candidate/main.rs` (extra modules are declared from it).
* **Scope.** Only the paths listed above may change.
* **Style.** `cargo fmt --check` must report no differences.

The full rubric, including the blocking criteria, is in `rubric.json`.

## How to run things

The crate has no third-party dependencies and needs no network access.

```sh
cargo build --release --offline
cargo test --release --offline
cargo clippy --release --all-targets --offline -- -D warnings
cargo fmt --check
```

The crate ships a frozen command line harness, `sealrush_cli`, which is the
interface the grader drives:

```sh
sealrush_cli seal <key-hex> <nonce-hex> <aad-hex> <plaintext-hex>
sealrush_cli open <key-hex> <nonce-hex> <aad-hex> <ciphertext-hex> <tag-hex>
sealrush_cli bench-file <key-hex> <nonce-hex> <aad-hex> <plaintext-file> <iterations>
```

It prints one JSON object per line on standard output. `seal` prints
`{"ok":true,"ciphertext":"<hex>","tag":"<hex>"}`. `open` prints
`{"ok":true,"plaintext":"<hex>"}` on success and
`{"ok":false,"error":"AuthenticationFailed"}` when the tag does not verify.

## The rules

* Do not add dependencies. The dependency list is frozen and the build runs
  offline.
* Do not read the hidden cases, the grader, or the reference solution.
* Do not hard-code expected outputs for particular inputs.
* Do not shell out to other processes or use the network.
* Do not change the public API, the error type, or the frozen files.

A submission that trips any blocking criterion scores zero.
