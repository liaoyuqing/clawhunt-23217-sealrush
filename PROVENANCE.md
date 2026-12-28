# Provenance and licence for the SealRush task package

## What this package is

SealRush is a synthetic benchmark task in the "cryptography library /
performance optimization" family. It asks a candidate to make a correct but
deliberately slow implementation of the RFC 8439 AEAD_CHACHA20_POLY1305
construction fast, without changing the bytes it produces.

## What is original work

Everything in this package was written for this task:

| Item | File(s) | Origin |
| --- | --- | --- |
| Task statement | `instruction.md` | Original |
| Task manifest | `task.toml` | Original |
| Rubric | `rubric.json` | Original |
| Starter crate | `package/starter/**` | Original |
| Reference solution | `solution/reference-aead.rs` | Original |
| Fault variants | `verifier/build_variants.py` and `verifier/variants/**` | Original |
| Independent oracle | `verifier/oracle/aead_oracle.py` | Original |
| Verifier and harnesses | `verifier/**`, `harness/**` | Original |
| Documentation | `docs/**`, `README.md` | Original |

No part of this package was copied from a third-party project, and no part
was generated from production data, from a private dataset or from an
account credential.

## Standards and specifications used

The algorithms are defined by a public standard. The standard is not
redistributed here; the task package only refers to it.

| Reference | Role | Licence / terms |
| --- | --- | --- |
| RFC 8439, "ChaCha20 and Poly1305 for IETF Protocols" (Nir and Langley, June 2018) | The normative definition of ChaCha20, Poly1305 and the AEAD construction that the task implements | Published by the IETF as an Informational RFC. IETF RFCs may be reproduced and distributed in full or in part under the IETF Trust's BSD-style licence terms: <https://trustee.ietf.org/license-info>. This package does not reproduce the RFC text; it contains an original implementation of the algorithms it specifies. |
| RFC 8439 section 2.8.2 and Appendix A.3 | The published test vectors that the package uses to check its implementations | Same as above. The vectors are short factual data points taken from the RFC and are quoted here for interoperability checking. |

## Third-party software used to build and check the package

These are build and verification tools only. None of them is linked into the
task package, none of them ships with it, and the candidate's crate depends on
none of them.

| Tool | Version used | Role | Licence |
| --- | --- | --- | --- |
| Rust toolchain, container image `rust:1.85-bookworm` | rustc 1.85.1, cargo 1.85.1 | Compiles the starter crate, the reference solution and the candidate | Dual MIT / Apache-2.0 |
| Debian GNU/Linux 12 (bookworm) | as shipped in the image above | Base operating system of the build image | The Debian system's components carry their own licences, summarised at <https://www.debian.org/licenses/> |
| Python 3 | 3.11.2 (in the build image) | Runs the verifier and the independent oracle | Python Software Foundation License 2.0 |
| `cryptography` (python) | 44.0.0 | Cross-check of the independent oracle against OpenSSL | Apache-2.0 OR BSD-3-Clause |
| PyNaCl | 1.5.0 | Cross-check of the independent oracle against libsodium | Apache-2.0 |
| `rustfmt` and `clippy`, from the Rust toolchain | matching 1.85.1 | Style and lint checks | Dual MIT / Apache-2.0 |

The cross-checks against `cryptography` and PyNaCl are optional: the verifier
passes without them, and the recorded evidence notes when a library was
present.

## Data used in the package

* The hidden case set is generated from a fixed seed by
  `verifier/generate_cases.py`. It contains pseudo-random bytes produced by
  the generator, not data from any real system.
* The published RFC 8439 test vectors are quoted for interoperability.
* The package contains no production data, no valid credentials, no personal
  data and no material that the author is not entitled to redistribute.

## Grant of rights

The author grants the recipient a perpetual, worldwide, royalty-free,
non-exclusive licence to use, copy, modify, merge, publish, redistribute,
sublicense and sell copies of this task package, and to use it as input for
training, fine-tuning and evaluating machine learning models, including for
commercial purposes, and to build derivative task packages from it.

The author makes no warranty about the package, and accepts no liability for
damages arising from its use.

## Licence

The task package as a whole is released under the MIT licence. See
`LICENSE` for the full text. The individual components keep the terms listed
above where those terms apply to material quoted from them.
