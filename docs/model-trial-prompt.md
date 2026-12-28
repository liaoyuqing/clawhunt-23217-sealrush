# SealRush task packet (public material only)

You are given a Rust performance-optimization task. Produce a patch for the file
`src/aead.rs` of the crate `sealrush`.

Read these files first:

- `instruction.md` — the task statement.
- `package/starter/src/lib.rs` — the frozen public contract.
- `package/starter/src/baseline.rs` — the frozen slow reference (read-only yardstick).
- `package/starter/src/chacha.rs` — the frozen slow ChaCha20.
- `package/starter/src/poly.rs` — the frozen slow Poly1305.
- `package/starter/src/aead.rs` — the only file you may change.
- `package/starter/src/bin/sealrush_cli.rs` — the frozen CLI harness.
- `package/starter/Cargo.toml` — the frozen manifest.
- `docs/rfc8439-vectors.json` — RFC 8439 test vectors.

## What to produce

Write the complete new contents of `package/starter/src/aead.rs` to the file
`solution/model-trial/trial-01-aead.rs`, and write a short report to
`solution/model-trial/trial-01-report.md` describing what you changed and why.

Do not modify any other file. Do not add dependencies. Do not use `unsafe`.

## How to verify your own work

The crate builds offline with no third-party dependencies:

```sh
cd package/starter
cargo build --release --offline
./target/release/sealrush_cli seal <key-hex> <nonce-hex> <aad-hex> <plaintext-hex>
```

The output must stay byte-for-byte identical to the slow reference for every
input. `docs/rfc8439-vectors.json` holds the RFC 8439 section 2.8.2 vector whose
ciphertext and tag you can compare against.

## Rules

- Only `src/aead.rs` may change.
- No dependencies, no `unsafe`, no subprocesses, no network.
- Do not hard-code expected outputs.
- Do not read or write anything under `verifier/`, `solution/reference.patch`
  or `docs/logs/`.

Report honestly: if your implementation is not faster or not identical, say so
in the report.