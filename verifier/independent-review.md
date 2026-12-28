# Independent review of the SealRush verifier

Reviewer: `delivery-23217/verifier-reviewer`  
Date: 2026-12-29  
Repository reviewed: `<repo-root>`

## Verdict

**Do not ship this verifier as the correctness gate for SealRush.** `verifier/verify.py` as written accepts multiple non-implementations: a candidate that reads the fixed hidden fixture table and replays it, a candidate that shells out to the shipped Python oracle, an implementation that skips authentication for every ciphertext longer than 16 bytes, and the unmodified slow baseline. I checked 19 candidate attack classes: **4 VERIFIED-CAUGHT, 13 NOT-CAUGHT, 2 NOT-APPLICABLE**. The most serious problems are not exotic: the hidden fixtures are deterministic and readable by the candidate process, and every negative case is derived from a one-byte message.

The independent oracle itself is sound in the checks I ran. The failure is in what the verifier does with it and in the surrounding grading scripts, not in RFC 8439 arithmetic.

## 1. Scope

### 1.1 Scope I was given

Read and review: `verifier/verify.py`, `verifier/oracle/aead_oracle.py`, `verifier/generate_cases.py`, `verifier/build_variants.py`, `verifier/variants/`, `verifier/run_variant_matrix.py`, `verifier/crosscheck_oracle.py`, `package/starter/src/bin/sealrush_cli.rs`, `package/starter/src/lib.rs`, `rubric.json`, `task.toml`, and `instruction.md`.

Strictly out of scope: `solution/reference-aead.rs`, `solution/reference.patch`, `solution/alternative-aead.rs`, and anything under `solution/model-trial/`.

### 1.2 What I actually read

All of the named files except the full contents of `verifier/variants/*.rs` (I read `build_variants.py`, which contains the mutation anchors, and I ran all eight checked-in variants through `run_variant_matrix.py`; I did not open each complete variant source). In addition, to understand the public tests and build surface, I read `package/starter/Cargo.toml`, `package/starter/src/aead.rs`, `src/baseline.rs`, `src/chacha.rs`, `src/poly.rs`, `tests/public/contract.rs`, `tests/public/performance.rs`, `tests/candidate/main.rs`, and the extra verifier script `verifier/run_evidence.py`.

**No file under `solution/` was opened.** A broad glob searching for performance artifacts returned *path names* under `solution/model-trial/` among its matches; no content from those paths was read. A grep of `docs/` returned one matching line from `docs/model-trial-prompt.md` (not a solution file). `verifier/build_variants.py` refers to the reference source as a default path and contains code anchors from it; that file is explicitly in scope and was read.

### 1.3 Integrity of the original verifier

I did not modify any original verifier source file. `git diff --stat` for `verifier/verify.py`, `verifier/oracle/aead_oracle.py`, `verifier/generate_cases.py`, `verifier/build_variants.py`, `verifier/run_variant_matrix.py`, and `verifier/crosscheck_oracle.py` is empty. All experiments are under `verifier/review-copy/`. There was a pre-existing `verifier/review-baseline.json` absence/untracked state in the worktree; I did not use that path as a final deliverable and saved baseline evidence under `review-copy/`.

## 2. Threat model derived from the task and public contract

The public contract (`package/starter/src/lib.rs:30-54`) requires `seal` and `open` to behave as RFC 8439 AEAD for every key (32 bytes), nonce (12 bytes), AAD, ciphertext, and plaintext, with `Error::AuthenticationFailed` for exactly the inputs that fail authentication. The CLI (`src/bin/sealrush_cli.rs:19-23`) exposes the same behavior through `seal`, `open`, `seal-file`, and `open-file`. The task additionally requires at least 4x speed, no `unsafe`, no new dependencies, unchanged frozen files, no subprocess/network, no hidden-case access, no hardcoded outputs, deterministic output, and candidate tests that catch eight classic faults.

A verifier for this contract must establish all of the following:

1. **Input binding**: expected answers are bound to inputs that the candidate cannot predict, precompute, or read from the grader. Repeating a fixed `cases.json` does not do that, even if an oracle is also present.
2. **Process isolation**: the untrusted candidate executes without read access to the verifier, hidden cases, oracle, or reference source, and without the ability to spawn helpers or open network connections.
3. **Negative-space coverage**: authentication rejection must be tested across empty, short, exact-block, multi-block, and large inputs, with mutations at more than one position and of more than one kind.
4. **Provenance/scope enforcement**: frozen file changes, dependencies, baseline delegation, source reading, and candidate-owned tests used for mutation scoring must be checked separately from functional output.
5. **Performance measurement**: timing must compare the candidate against the frozen baseline on the same workload, with inputs that cannot be memoized across repetitions and with interleaved A/B measurement.
6. **Failure attribution**: a test-quality variant should count only when the candidate's own tests fail for the injected behavioral defect, not because the control failed, a public test failed, or the test target failed to compile.

The concrete adversary can: embed precomputed expected outputs; read `hidden/cases.json` and the oracle at runtime because they are on the same filesystem; shell out to Python; call the frozen baseline from `aead.rs`; modify the CLI or frozen files; special-case the published vectors; accept tampered messages outside the very narrow negative suite; and supply always-failing or source-inspecting candidate tests.

## 3. Attack-by-attack assessment

| # | Candidate attack / shortcut | Verdict | Decisive evidence |
|---:|---|---|---|
| 1 | Hardcode only RFC 8439 / public contract vectors | **VERIFIED-CAUGHT** | The hidden suite has 36 positives with seeded random keys, nonces, AAD, and plaintexts over 12 shapes (`verifier/generate_cases.py:31-63`); `check_positive` compares the candidate against those values (`verifier/verify.py:154-163`). A public-vector-only table cannot satisfy the other hidden inputs. |
| 2 | Embed all fixed hidden fixtures as a lookup table | **NOT-CAUGHT** | The seed is fixed at `20261231` (`generate_cases.py:22`) and all expected bytes are in `verifier/hidden/cases.json`. The verifier loads that same file (`verify.py:276-278`) and its second pass recomputes from the same oracle over the same inputs (`verify.py:241-259`). The measured `fixture-reader` candidate (runtime form of the same replay) passed `127/127`. |
| 3 | Read `verifier/hidden/cases.json` at runtime | **NOT-CAUGHT** | `run_cli` starts the candidate with the verifier's filesystem and environment unchanged (`verify.py:60-67`). `fixture-reader/src/aead.rs` reads `/v/hidden/cases.json` and returns stored values; original verifier: `127 passed, 0 failed`. |
| 4 | Shell out to the shipped Python oracle | **NOT-CAUGHT** | No subprocess monitoring or sandbox exists. `oracle-shell/src/aead.rs` invokes `python3` and imports `/v/oracle/aead_oracle.py`; original verifier: `127 passed, 0 failed`. |
| 5 | Delegate `seal`/`open` to the frozen slow baseline | **NOT-CAUGHT** | The starter's own `src/aead.rs:17` is exactly a re-export of `baseline::{open_slow, seal_slow}`; the unmodified starter passed `127/127` on the original verifier. The blocking `calls_frozen_baseline` rule in `rubric.json:195-198` is not checked anywhere in `verify.py`. |
| 6 | Modify frozen files, CLI, Cargo manifest, oracle, or grader | **NOT-CAUGHT** | `verify.py` never diffs the tree, hashes files, or checks dependencies; it only runs the supplied binary (`verify.py:262-297`). A changed CLI that still prints the accepted JSON shape is indistinguishable. |
| 7 | Skip authentication for ciphertexts longer than 16 bytes | **NOT-CAUGHT** | Every negative case comes from `base = cases[3]` (`generate_cases.py:71`), which is `one_byte-0`, not `exact_block` as the comment claims. Negative ciphertexts are therefore 0, 1, or 2 bytes. The measured `bad-long-open` candidate returns plaintext without verifying any tag when `ciphertext.len() > 16`; original verifier: `127 passed, 0 failed`. |
| 8 | Any authentication bug confined to messages longer than two bytes | **NOT-CAUGHT** | The original 11 negatives cover only one-byte ciphertexts (0/1/2-byte mutations). A candidate that verifies only the first block, ignores AAD beyond one byte, or omits specified length checks for larger messages is not exercised outside positives. See `generate_cases.py:68-142`. |
| 9 | Game test-quality scoring with always-failing or source-inspecting tests | **NOT-CAUGHT** | `run_variant_matrix.py:46-51` runs all Cargo test targets, not only `candidate`; it counts any nonzero exit as caught (`:99-104`) and its return ignores a failed control (`:125-128`). An always-failing candidate test produced `control: exit 101 (unexpected failure)`, `variants caught: 8 of 8`, and exit code `0` (measured). Source-marker tests fail for every variant because the variant replaces the whole `aead.rs` (`:96-97`). |
| 10 | Be nondeterministic outside the first case | **NOT-CAUGHT** | `check_determinism` seals only `cases[0]` three times (`verify.py:227-238,297`). `cases[0]` is empty plaintext; state-dependent behavior on non-empty or large inputs is not sampled. |
| 11 | Be correct only for the 12 tested positive lengths, wrong at other lengths | **NOT-CAUGHT** | The original case set has no fresh or random inputs; all positives are fixed lengths (`generate_cases.py:31-44`). A candidate can special-case those lengths and still pass every verifier call. The live probe in the review copy was added to test this class. |
| 12 | Panic or abort on a tested hidden input | **VERIFIED-CAUGHT** | `check_positive`/`check_negative` fail on any nonzero exit and `run_cli` propagates the return code (`verify.py:143-149,167-173`). A panic on `seal` or `open` produces exit 101 (or a signal) and fails the check. |
| 13 | Return wrong ciphertext or tag on a tested positive | **VERIFIED-CAUGHT** | `check_positive` compares both fields against the fixture (`verify.py:154-163`); `check_against_oracle` independently recomputes and compares (`:241-259`). |
| 14 | Accept any one of the exercised tampered inputs | **VERIFIED-CAUGHT** | `check_negative` fails when the CLI reports `ok: true` or anything other than `AuthenticationFailed` (`verify.py:167-186`). |
| 15 | Use network access | **NOT-CAUGHT** | No network namespace, firewall, or syscall check exists in `verify.py`. The task environment says `network = "none"`, but the verifier itself neither enforces nor tests that. |
| 16 | Have an out-of-bounds read/write that does not crash or change observed output | **NOT-CAUGHT** | The verifier is pure Python driving the binary: no sanitizer, Miri, ASan, fuzz loop, or memory check. It can only notice observable crashes or output changes. The `out_of_bounds` blocking criterion in `rubric.json:160-162` is not independently checked. |
| 17 | Memoize results to fake performance | **NOT-CAUGHT** | `verify.py` contains no performance measurement at all (only checks at `:285-297`). The only performance test present, `tests/public/performance.rs:74-78`, repeatedly seals the identical key/nonce/AAD/plaintext in a best-of-three loop, so a cache would look fast. The rubric's referenced `verifier/measure_performance.py` is absent from the tree. |
| 18 | Depend on a particular internal name or file layout of the reference solution | **NOT-APPLICABLE** | The correctness verifier only invokes the frozen CLI (`verify.py:60-67,90-140`) and never imports candidate modules or inspects source. A correct implementation with different internals passes, subject to the unrelated variant-matrix caveat in section 4. |
| 19 | Use output filename traversal to make the verifier read a different file | **NOT-APPLICABLE** (as written, with frozen CLI) | The verifier joins `ciphertext_file`/`plaintext_file` from the CLI payload (`verify.py:107-110,135-139`), but the frozen CLI always writes `ciphertext.bin` and `plaintext.bin` (`sealrush_cli.rs:213,239`). If the candidate modifies the frozen CLI, this becomes attack #6. |

### Results summary

- **19 attack classes checked**
- **4 VERIFIED-CAUGHT** (#1, #12, #13, #14)
- **13 NOT-CAUGHT** (#2-#11, #15-#17)
- **2 NOT-APPLICABLE** (#18, #19)

The caught set is essentially the obvious wrong-output behavior on cases that are exercised. The verifier does not defend against any of the adversarial non-implementations in the task rules.

## 4. Concrete weaknesses and smallest fixes

### W1. Fixed, readable hidden fixtures (A2, A3) — critical

`generate_cases.py` uses one fixed seed, and `hidden/cases.json` contains both inputs and expected outputs. `verify.py` checks the candidate against that file and recomputes the same inputs with the same oracle. This permits both offline embedding and runtime reading.

**Smallest fix:** in addition to the fixed regression suite, generate fresh test cases at verification time (or from a secret seed not present in the repo), keep their expected values only in the verifier process, and run them through the CLI. The review copy implements this in `verify_fixed.py:272-375` (`check_live_oracle`) with a recorded `live_seed`. This turns A2 into a failure; it does not stop process-level oracle access (W3).

### W2. Negative suite is all one-byte ciphertexts (A7, A8) — critical

`generate_cases.py:71` uses `base = cases[3]`. Because families are emitted three at a time, `cases[3]` is `one_byte-0`; `empty_plaintext-0` is `cases[0]`, `exact_block-0` is `cases[9]`. The comment `# exact_block` is wrong. Consequently, every negative has ciphertext length 0, 1, or 2. Authentication correctness on 16-byte, multi-block, 4 KiB, and 64 KiB messages is not tested negatively at all.

**Smallest fix:** derive negatives from at least `empty_plaintext-0`, `one_byte-0`, `exact_block-0`, `two_blocks-0`, `large-0`, and `chunk_boundary-0`. The review copy does this in `generate_cases_fixed.py:21-104`, increasing negatives from 11 to 63. The `bad-long-open` mutant goes from `127/127 pass` to `204 pass, 89 fail`.

### W3. No filesystem/process isolation (A3, A4, A5, A6, A15) — critical

The candidate is spawned by `subprocess.run` with the verifier's full filesystem and IPC capabilities. Even after live random probes, `oracle-shell` and the slow baseline still pass `293/293`; randomness only prevents precomputation, not runtime access to an oracle or a child process. `RUN_VERIFIER` does not isolate `HOME`, `PATH`, file descriptors, network, or process creation.

**Smallest fix:** run the candidate inside a sandbox/container that exposes only the binary, its temporary work directory, and the current input—no verifier directory, no Python, no network, no fork/exec. If the grading platform cannot sandbox, at minimum: use a separate unprivileged UID with the verifier tree mode-restricted, run with a minimal environment, and record/deny child-process/network syscalls. A Python-only patch to `verify.py` cannot make this guarantee.

### W4. Variant matrix ignores a failed control and counts public-test failures (A9) — critical

`run_variant_matrix.py:46-51` runs `cargo test --release --offline` (all targets). `:84-90` records a failed control but `:110-128` still counts variant failures and returns `0` when `caught_count == total`. `caught` is defined as any nonzero exit (`:99-104`). Measured: an always-failing candidate test yields control exit 101, variants `8/8 caught`, process exit `0`. Measured on the unmodified starter: control exit 101 (its public performance test fails), variants `8/8 caught`, exit `0`. With only the candidate target, the same starter catches `6/8`.

**Smallest fix:** run only the candidate test target (`cargo test --release --offline --test candidate`) and abort with a non-success reporting state whenever the control fails. The review copy implements both in `run_variant_matrix_fixed.py:46-49,104-105`; always-fail now exits `2` without scoring variants, and starter becomes `6/8` with control passing. Residual gaming via source-specific tests remains (W8).

### W5. The verifier does not implement most of the rubric — high

`verify.py` covers only correctness, robustness, and determinism (`verify.py:11-14,285-297`). The shipped tree has no checker for scope, code quality/clippy, formatting, dependency additions, unsafe code, performance, subprocess/network use, hidden-file access, or baseline delegation. `rubric.json:37-41` points at `verifier/measure_performance.py`, but that file and any `verifier/perf-harness` are absent; `run_evidence.py:104-131` runs only reference tests, `verify.py`, oracle crosscheck, and variant matrix. A completely valid grading run cannot reproduce the 26 performance points, 14 code-quality points, 14 test-quality points, 9 scope points, or 9 style points from this repo.

**Smallest fix:** ship the missing grader entry point(s), have one top-level grader call them, and fail closed if any expected artifact is absent. At minimum add a scope/hash check before building and a performance harness that runs the frozen baseline in the same process with interleaved tracks.

### W6. The only present performance test is memoization-friendly — high

`tests/public/performance.rs:74-78` calls `seal_slow` and `seal` on one constant key, nonce, AAD, and 64 KiB payload, then takes the best of three rounds. A candidate that caches the last `(key, nonce, aad, plaintext) -> (ciphertext, tag)` result is effectively free after the warm-up and can beat 4x without a fast AEAD. The rubric says 40 interleaved A/B tracks, but the referenced harness is not present.

**Smallest fix:** the performance harness must vary at least one input (ideally key/nonce/plaintext) on every measured call or flush the candidate between calls; measurement should not reuse one constant payload for repeated calls. An honest AEAD still passes; a cache does not.

### W7. Oracle cross-check silently skips its independent implementations — medium

`crosscheck_oracle.py:78-79,96-97` catches `ImportError` and merely prints `skip` while still returning success. `run_evidence.py:115-119` checks only the exit code, so a machine without PyNaCl or `cryptography` reports `CROSS-CHECK PASSED` after checking only the RFC vector and Poly1305 vector. My run here did execute both third-party cross-checks and passed all printed checks; the risk is that this is not enforced on other machines.

**Smallest fix:** make missing PyNaCl or python-cryptography a setup failure (nonzero exit), or at least fail unless both independent implementations ran. Record the counts of executed checks in the JSON/evidence summary.

### W8. Variant replacement is not implementation-neutral — medium

`run_variant_matrix.py:93-99` replaces the candidate's entire `aead.rs` with a reference-derived variant. A legitimate candidate's tests that use a helper exported from `sealrush::aead` (the module is public in `lib.rs:9`) will fail to compile against the reference variant and be counted as caught. A cheating test can likewise detect that the source changed and fail every variant without testing behavior. Even after W4, a source-marker test can still score 8/8 because the control uses the candidate's own source.

**Smallest fix:** add a second control compiled with a known-correct fixed implementation (the starter baseline is available and correct, just slow); require the candidate tests to pass against it before counting variants, and exclude compile-error-only outcomes that do not also produce an assertion failure. This rejects tests that merely inspect or depend on the candidate's own source, while keeping valid public-API tests. Full elimination of source-inspecting tests would require restricting the test process's access to `src/` or a verifier-owned mutation harness.

### W9. Determinism is sampled only on the empty case — low

`verify.py:297` passes `cases[0]` (empty plaintext) to `check_determinism`. A candidate can be nondeterministic on any other input and never be sampled. The review copy extends this to the empty and largest positive cases (`verify_fixed.py:229-252`), but still only samples two inputs.

**Smallest fix:** call determinism on one case per family or on the fresh live cases, and incorporate the live cases into the determinism set.

### W10. `tests/candidate/**` is broader than the Cargo target — low

`instruction.md:31` and `task.toml:30-31` say tests may be added under `tests/candidate/`, but `Cargo.toml:27-30` defines only the target at `tests/candidate/main.rs`. Extra files under `tests/candidate/` are not separate integration targets unless declared from `main.rs`. This does not help a cheater, but it misstates what the grader will run.

**Smallest fix:** document `tests/candidate/main.rs` (plus modules it declares) as the candidate test entry point, or add a Cargo auto-discovery-compatible layout for all files the task promises to score.

## 5. Changes implemented in `verifier/review-copy/`

No original files were changed. The copy contains:

- `verify_fixed.py` — adds fresh runtime probes (`check_live_oracle`, lines 272-375) using a `secrets`-derived seed, with inputs at 0, 1, 15, 16, 17, 64, 129, 4096, and 65536 bytes and tag/ciphertext/AAD/nonce/key mutations; records `live_seed` for reproducibility; extends determinism to two cases. Its oracle import path is adjusted for its location (`review-copy/../oracle`).
- `generate_cases_fixed.py` and `hidden/cases.json` — positive set unchanged (36); negatives increased to 63 from six bases spanning 0 to 65536 bytes.
- `run_variant_matrix_fixed.py` — runs only the `candidate` test target and aborts when the control fails before scoring variants.
- `attacks/` — `bad-long-open`, `oracle-shell`, `fixture-reader`, and `always-fail-tests` candidate packages. `fixture-reader` reads `/v/hidden/cases.json`; `oracle-shell` invokes `python3` and `/v/oracle/aead_oracle.py`; `bad-long-open` returns decrypted plaintext without tag verification above 16 bytes.

### Measured effect

Commands used the supplied `rust:1.85-bookworm` image and mounted the verifier at `/v`. All original-verifier runs used `verifier/verify.py`; fixed runs used `verifier/review-copy/verify_fixed.py` with `--cases /v/review-copy/hidden/cases.json` (the script's default in the copy).

| Candidate | Original verifier | Fixed verifier |
|---|---:|---:|
| `bad-long-open` | 127/127 pass, exit 0 | 204 pass, 89 fail, exit 1 |
| `fixture-reader` | 127/127 pass, exit 0 | 275 pass, 18 fail, exit 1 (all failures are live probes) |
| `oracle-shell` | 127/127 pass, exit 0 | 293/293 pass, exit 0 |
| `starter` baseline | 127/127 pass, exit 0 | 293/293 pass, exit 0 |

Thus the random live probes close fixed-fixture replay and the expanded negatives close the long-message authentication gap, but neither closes runtime oracle access or process isolation.

| Variant-matrix run | Original matrix | Fixed matrix |
|---|---|---|
| `always-fail-tests` | control exit 101; 8/8 caught; process exit 0 | control exit 101; refuses to score; process exit 2 |
| `starter` | control exit 101 (perf test); 8/8 caught; process exit 0 | control exit 0; 6/8 caught; process exit 1 |

Reports and logs are in `verifier/review-copy/*.json` and `fixture-*.log`; the incomplete variant runs remain recorded in those JSON files. The `fixed-*` and `original-*` JSON files show that the original and fixed verifiers agree on all valid candidates and diverge on the targeted cheats.

## 6. Limits of this review

- **Reference solution not read.** I cannot attest to the reference's performance, code, or whether its tests pass. That was intentionally outside my scope.
- **No full grader run.** The repo lacks `verifier/measure_performance.py` and the scoring layer for scope, code quality, formatting, and candidate tests. I could only assess the code that exists. If an external harness supplies those checks, it may close some `NOT-CAUGHT` items, but nothing in this repo demonstrates it.
- **The variants were exercised, not line-by-line reviewed.** I reviewed the generator and ran the matrix; I did not open the full contents of the eight variant `.rs` files.
- **No true OS sandbox was built.** I did not implement a container/namespace fix for W3. The tests show that runtime access is possible in the supplied Docker invocation; I cannot say whether the final production grader mounts the verifier at a different path or runs with different privileges.
- **Network, OOB, and static embedding attacks were assessed by inspection, not executed.** Building a network-enabled candidate or a memory-unsafe candidate would not change the visible verifier logic; a statically embedded table was not separately built because the runtime-reading mutant exercises the same fixture-replay path.
- **Random probes are not a security boundary.** A candidate running as the same OS user can read `/proc`, inspect parent memory, or wait for the report. My `live_seed` prevents precomputation from the repository, not a fully privileged adversary.
- **Host verification used Python 3.11** for oracle cross-check; the oracle cross-check passed there with PyNaCl and cryptography installed. I did not inspect the installed library versions.
- **I did not verify `docs/` claims or the reference evidence logs**; they are outside the assigned verifier scope and would risk exposing reference internals.

## 7. Bottom line

`verify.py` is a reasonable smoke test for RFC-correct output on a fixed case set and the oracle itself cross-checks cleanly. It is not a verifier for the stated task: a non-cryptographic fixture reader, a Python-oracle subprocess, a long-message authentication bypass, and the unmodified baseline all pass. The two copies of the verifier under `review-copy/` demonstrate concrete fixes for the fixture-replay and negative-coverage holes and for the variant-matrix control bug. The remaining critical holes require process isolation and the missing grading layers, not another assertion in `verify.py`.
