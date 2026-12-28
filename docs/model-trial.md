# Mainstream strong model trial — SealRush

This is the recorded trial of a mainstream strong model against the SealRush task. It ships as evidence for acceptance criterion 3 of the order: a task package has to show what a strong model actually does with it, with the output and the scoring, not just the claim that the task is solvable.

## How the trial was run

* The model was given **only the public material**: `instruction.md`, the starter sources (`package/starter/src/**`), and the RFC 8439 test vectors in `docs/rfc8439-vectors.json`.
* The model was **not** given, and did not read: the reference solution (`solution/reference-aead.rs`), the reference patch, the alternative solution, the fault variants, the verifier, the oracle or the hidden case set.
* The model was asked to write its candidate implementation to `solution/model-trial/trial-01-aead.rs` and its own report to `solution/model-trial/trial-01-report.md`.
* The trial was then scored by the package's own grader, with no special treatment.

## What the model produced

* `solution/model-trial/trial-01-aead.rs` — a self-contained replacement for `src/aead.rs`. No `unsafe`, no new dependencies, no calls into the frozen `baseline`/`chacha`/`poly` modules, public API unchanged.
* `solution/model-trial/trial-01-report.md` — the model's own account of what it did and what it measured.

Approach, in the model's words: ChaCha20 keeps the 16-word state in `u32` machine words alive across blocks and only bumps the counter word between them; Poly1305 with five 26-bit limbs in `u64` and a deferred reduction; a single-pass AEAD that encrypts and authenticates in one traversal.

## What the grader measured

Scored with the same tooling the package ships, so the numbers are comparable with the reference solution.

| Measurement | Result | Where |
| --- | --- | --- |
| Black-box verifier | **127 passed, 0 failed, 127 total** | `docs/checks/verify-report-trial-01.json` |
| Package test suite | contract 8/8, candidate 9/9, performance 1/1 — **exit 0** | `docs/evidence/trial-01-cargo-test.log` |
| RFC 8439 section 2.8.2 vector | ciphertext and tag byte-identical | `solution/model-trial/trial-01-report.md` |
| Performance, 40 tracks, 64 KiB, fresh inputs | **median ratio 254.84x** (mean 261.13x, min 119.50x, max 414.90x; slow 0.919 MB/s, fast 230.665 MB/s) | `verifier/hidden/grade-trial-01.json` |
| Target | 4.00x — met with a large margin | `rubric.json` |

## What the model reported about itself

The model reported, honestly and in its own words, that its implementation compiles, matches the RFC 8439 vector byte for byte, and (by its own measurement with its own harness copy) reaches a median speedup of roughly 278x. It also reported two limitations that this package reproduces rather than hides:

1. The trial used the stock `rust:1.85-bookworm` image, which does not ship `clippy` or `rustfmt`; after installing them in a throwaway container, `cargo clippy -D warnings` reported pre-existing lints in the frozen files at trial time. The package's environment Dockerfile now installs both components, the frozen files were cleaned, and the package's own clippy and fmt checks pass.
2. The model did not run the hidden verifier, because it was not part of the trial material. The grader ran it afterwards, and it passed.

## Reproducing the scoring

```sh
cp solution/model-trial/trial-01-aead.rs <scratch>/package/starter/src/aead.rs
cd <scratch>/package/starter && cargo build --release --offline
python3 verifier/verify.py \
  --binary <scratch>/package/starter/target/release/sealrush_cli \
  --json docs/checks/verify-report-trial-01.json
```

## A note on what this trial does and does not show

The trial shows that the task is solvable by a strong model without any reference to the reference solution, and it gives the grading numbers for one such attempt. It is a single trial: it is not a distribution over models, not a pass rate, and not a claim that the task is easy. The task package ships the grader rather than the grader's opinion, so a buyer can score their own models against the same rubric.
