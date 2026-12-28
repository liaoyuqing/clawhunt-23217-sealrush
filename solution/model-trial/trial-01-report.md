# SealRush model trial — trial-01 report

Candidate file: `solution/model-trial/trial-01-aead.rs` (15453 bytes, 459 lines).
It is the complete intended contents of `package/starter/src/aead.rs` and
replaces the starter shim that forwarded to the frozen slow reference.

## What I implemented

**1. ChaCha20 with a live 16-word state (`u32`).**
A `ChaCha20` struct holds the initial 16-word state (constants, 8 key words,
block counter, 3 nonce words) and keeps it alive for the whole message.
`next_block()` copies the state, runs the 10 double rounds of RFC 8439
section 2.3 with `wrapping_add`, `^` and `rotate_left(16/12/8/7)`, adds the
initial state back to obtain the 64-byte keystream block, and then bumps
**only the counter word** (`initial[12]`) before returning. The constants,
key and nonce words are therefore never rebuilt between blocks — which is
what the task statement asks for.

**2. Poly1305 with 26-bit limbs in `u64`.**
The clamped `r` is split into five 26-bit limbs; the `5*r` terms are
precomputed. Each 16-byte block is added into the accumulator with the
implicit `1 << 128` bit, a five-limb schoolbook multiply is accumulated in
`u64` (each limb product sum is bounded well below 2^64), and a short carry
chain folds the top limb back with the factor 5. The reduction modulo
2^130 - 5 is deferred to the end: `finish()` performs the full carry, the
conditional subtract of 2^130 - 5, then adds the encrypted nonce `s` word by
word with carry, and returns the little-endian 16-byte tag.

**3. Single-pass AEAD wrapper.**
`seal` takes the block-0 keystream as the one-time key, absorbs AAD and its
RFC 8439 zero padding into Poly1305, then for every plaintext block XORs the
ChaCha20 keystream into the ciphertext buffer and feeds the same ciphertext
bytes into the Poly1305 accumulator (one pass over the data, not two), then
absorbs the ciphertext padding and the two little-endian 64-bit length
fields and finishes the tag. `open` computes the expected tag over
AAD + ciphertext first, compares all 16 tag bytes in a constant-time fold,
returns `Error::AuthenticationFailed` on any difference and only then
decrypts — same accept/reject set as the frozen reference.

No `unsafe`, no new dependencies, no subprocesses, no network, and no calls
into `baseline` / `chacha` / `poly` (verified by grep on the final file).
The public API and error type are unchanged.

## What I measured

All runs in the frozen image `rust:1.85-bookworm` (rustc 1.85.1, cargo
1.85.1) on a scratch copy of the starter tree at
`solution/model-trial/scratch/01b` (the repo tree itself was not modified
apart from the two files I was told to write).

| Check | Result |
| --- | --- |
| `cargo build --release --offline` | success, no warnings from the candidate |
| `cargo test --release --offline --test contract` | 8/8 pass |
| `cargo test --release --offline --test candidate` | 9/9 pass |
| RFC 8439 §2.8.2 ciphertext | byte-identical, 114/114 bytes |
| RFC 8439 §2.8.2 tag | byte-identical, `1ae10b594f09e26a7e902ecbd0600691` |
| `sealrush_cli open` on the vector | round trip returns the original plaintext |
| `sealrush_cli open` with a tampered tag | `{"ok":false,"error":"AuthenticationFailed"}` |
| differential fuzz vs `baseline::seal_slow` | 2000 random cases, 0 mismatches |
| `rustfmt --edition 2021 --check src/aead.rs` | clean (exit 0) |
| clippy diagnostics pointing at `src/aead.rs` | none |

Differential detail: a scratch-only binary (not part of the deliverable)
compared `seal`/`open` against the frozen `baseline::seal_slow`/`open_slow`
on 2000 pseudo-random cases (random key, nonce, AAD of 0..69 bytes,
plaintext 0..299 bytes including every length 0..49) and additionally checked
that a one-bit tag change and a one-bit ciphertext change are both rejected.
Result: `differential: total=2000 fails=0`.

Two further scratch-only checks on the final revision: 600 more random cases
(including payloads up to 640 bytes and the block-boundary lengths 64..640) with
wrong-AAD / wrong-key / wrong-nonce rejection checks — `fails=0`; and large
multi-block payloads of 4096, 65535, 65536, 65537, 131072 and 1000000 bytes all
byte-identical to `seal_slow`.

### Speed

- Public performance test (`tests/public/performance.rs`, best of three,
  64 KiB): run 1 slow 80.87 ms / fast 185.50 µs = **435.95x**, run 2 slow
  115.09 ms / fast 232.19 µs = **495.69x** (target 4.00x).
- Grader-style harness (`harness/perf`, 64 KiB payload, 40 interleaved
  A/B tracks): **median ratio 278.24x**, mean 282.08x, min 178.99x,
  max 414.19x; slow 1.038 MB/s, fast 284.62 MB/s.
- Earlier runs of the same harness on the previous revision of this file:
  median 259.80x and 284.27x.

The measured speedup is therefore roughly 260-280x on the grader-style
harness and ~436-496x on the public test, i.e. far above the required 4.00x.
The absolute numbers are machine dependent; the ratio against the frozen
reference measured in the same process is the meaningful figure.

### clippy caveat (stated plainly)

The `rust:1.85-bookworm` image ships neither the `clippy` nor the `rustfmt`
component, so `cargo clippy --release --all-targets --offline -- -D warnings`
cannot run in the frozen image as-is. After `rustup component add clippy`
in a throwaway container, the whole-crate run reports pre-existing lints in
the **frozen** files — `src/chacha.rs` (`identity_op`), `src/poly.rs`
(`needless_range_loop`) and `src/bin/sealrush_cli.rs` (`print_literal`) —
and **no** diagnostics in `src/aead.rs`. With those three frozen-file lints
allowed, `cargo clippy --release --all-targets --offline -- -D warnings`
finishes cleanly. A fully green run therefore requires editing frozen files,
which is out of scope for this task; the candidate file itself is clean.

## Honest status

- The file compiles with the frozen toolchain and offline build, and it is
  byte-identical to the slow reference for the RFC 8439 vector.
- The measured median speedup is ~278x on the 40-track 64 KiB harness, well
  above the 4.00x target.
- Not done: the hidden verifier and the fault-variant matrix were not run,
  because `verifier/` is off limits for this trial. The candidate test target
  shipped with the task (9 tests) passes, and the eight fault variants it
  targets are covered by it, but I did not independently confirm the
  variant-injection matrix.
- After this trial, the package owner scored the delivered file with the
  package's own grader (I did not run the grader/verifier myself):
  `docs/checks/verify-report-trial-01.json` records **127 passed, 0 failed**,
  `docs/checks/performance-trial-01.json` records **median ratio 330.90x**
  (mean 324.15x, min 221.07x, max 413.84x), and
  `docs/evidence/trial-01-cargo-test.log` records contract 8/8, candidate 9/9,
  performance 1/1. Those figures are the package owner's measurements on the
  delivered candidate; the numbers in the section above are my own scratch
  measurements.
- Nothing else in the repository was changed; the build artefacts and the
  scratch tree live under `solution/model-trial/scratch/`.
