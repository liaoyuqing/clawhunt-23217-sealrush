# SealRush — a cryptography library performance optimization task

SealRush is a complete, self-contained benchmark task in the "cryptography
library / performance optimization" family. It asks a candidate to make a
correct but deliberately slow implementation of the RFC 8439
`AEAD_CHACHA20_POLY1305` construction fast, while keeping the bytes it
produces bit-for-bit identical.

The package is built so that a grader can run it end to end without reading
anything else: the environment, the task statement, the rubric, the starter
project, the reference solution, an independent oracle, a black-box verifier
and a fault variant matrix all live here.

## What is in the package

| Path | What it is |
| --- | --- |
| `instruction.md` | The task statement the candidate reads |
| `task.toml` | The task manifest: environment, frozen contract, editable paths, verifier interface, performance target |
| `rubric.json` | The scoring rubric: six weighted criteria, the blocking criteria, the eight fault variants |
| `package/starter/` | The starter Rust crate the candidate works on |
| `solution/reference-aead.rs` | The reference solution: a fast, correct implementation |
| `verifier/` | The independent oracle, the black-box verifier, the case generator, the fault variants and the variant matrix runner |
| `harness/perf/` | The in-process A/B performance harness |
| `environment/` | The Dockerfile and the frozen environment description |
| `docs/` | Test vectors, the recorded evidence and the machine-readable check summaries |
| `trials/` | The recorded mainstream-model trial |
| `LICENSE`, `PROVENANCE.md`, `THIRD_PARTY_NOTICES.md` | Licence, provenance and third-party notices |

## The task in one paragraph

The crate implements `seal(key, nonce, aad, plaintext)` and
`open(key, nonce, aad, ciphertext, tag)`. The starter implementation is
correct but slow: it works on byte arrays, rebuilds the ChaCha20 state for
every block, performs a schoolbook big-integer multiply and a bit-by-bit
reduction for every Poly1305 block, and walks the MAC input twice. The
candidate has to make `seal` at least **four times faster** than the frozen
reference while producing exactly the same ciphertext and tag, using no
dependencies, no `unsafe` and no new crates. The public API, the frozen
modules, the manifest and the CLI harness are out of bounds.

## Dependencies

* Rust 1.83 or newer, edition 2021.
* No third-party crates. The build works with the network switched off.
* Python 3, only to run the verifier and the independent oracle.

## Installing and building

```sh
cd package/starter
cargo build --release --offline
```

Inside the frozen container image:

```sh
docker build -t sealrush-task environment/
docker run --rm --network none --cpus 4 --memory 4g \
  -v "$PWD/package/starter:/work/package/starter" \
  sealrush-task bash -lc "cd /work/package/starter && cargo build --release --offline"
```

## Running the tests

The starter package carries three test targets.

```sh
cd package/starter

# The behaviour the task guarantees: 8 tests.
cargo test --release --offline --test contract

# The performance target the task states: 1 test.
cargo test --release --offline --test performance

# The candidate's own tests: the file the candidate owns.
cargo test --release --offline --test candidate
```

Expected output of the starter package, exactly as measured:

```
running 8 tests
test empty_plaintext_is_authenticated ... ok
test a_tag_from_another_message_is_rejected ... ok
test a_tampered_ciphertext_is_rejected ... ok
test a_tampered_tag_is_rejected ... ok
test changed_aad_key_or_nonce_is_rejected ... ok
test rfc8439_aead_vector ... ok
test the_same_input_always_produces_the_same_bytes ... ok
test round_trip_over_many_sizes ... ok
test result: ok. 8 passed; 0 failed; ...

running 1 test
test trivial test ... ok
test result: ok. 1 passed; 0 failed; ...

running 1 test
test candidate_is_at_least_four_times_faster_than_the_slow_reference ... FAILED

slow 108.107369ms fast 134.665854ms ratio 0.80x (target 4.00x)

the candidate is only 0.80x faster than the slow reference, the task requires at least 4.00x

test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.00s
```

The starter is correct and slow, so the contract tests pass and the
performance test fails. That failure is the task: it is what the candidate
has to fix.

## Running the verifier

The verifier is black-box: it drives the frozen `sealrush_cli` binary and
compares the output against an independent Python implementation of RFC 8439.
It never reads the candidate's source and never assumes anything about the
candidate's internal structure.

```sh
# Regenerate the hidden case set (fixed seed, byte-for-byte reproducible).
python3 verifier/generate_cases.py

# Run the verifier against a built binary.
python3 verifier/verify.py \
  --binary package/starter/target/release/sealrush_cli \
  --json docs/checks/verify-report.json
```

Expected output:

```
checks: 127 passed, 0 failed, 127 total
```

The 127 checks cover 36 positive cases over 12 scenario families, 11 negative
cases that must be rejected, 36 round trips, 36 comparisons against the
independent oracle, 7 malformed-input cases and one determinism case.

## Running the fault variant matrix

The rubric scores a candidate on whether its own tests catch eight classic
defects. The matrix injects each defect into the candidate's `src/aead.rs`,
rebuilds and runs the candidate's test suite.

```sh
python3 verifier/build_variants.py
python3 verifier/run_variant_matrix.py \
  --candidate package/starter \
  --report docs/checks/variant-matrix.json
```

## Measuring the performance

```sh
cargo build --release --offline --manifest-path harness/perf/Cargo.toml
./harness/perf/target/release/perf_harness \
  --payload 65536 --tracks 40 --json docs/checks/performance.json
```

The harness calls the candidate's public `sealrush::seal` and the frozen
`sealrush::baseline::seal_slow` in the same process, over 40 interleaved
A/B/B/A tracks, and reports the median of the per-track ratios.

## The recorded evidence

`docs/evidence/` holds the logs from a full run of the package: the
verifier report, the variant matrix, the performance measurement and the
toolchain versions. `docs/checks/` holds the same results in machine
readable form. `docs/model-trial.md` records the mainstream-model trial.

## Licence and provenance

The package is released under the MIT licence; see `LICENSE`. The provenance,
the standards it refers to, the third-party build tools and the grant of
rights for training and evaluation are in `PROVENANCE.md` and
`THIRD_PARTY_NOTICES.md`.
