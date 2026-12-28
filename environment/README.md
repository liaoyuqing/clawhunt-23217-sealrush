# The frozen environment of the SealRush task

These are the conditions the task and the grader assume. The candidate does
not change them.

## Build image

| Item | Value |
| --- | --- |
| Image | `rust:1.85-bookworm` |
| Base operating system | Debian GNU/Linux 12 (bookworm) |
| Architecture | x86_64 |
| rustc | 1.85.1 |
| cargo | 1.85.1 |
| Edition | 2021 |
| Minimum supported rustc | 1.83 |
| Python (verifier only) | 3.11.2 |
| clippy | 0.1.85 (installed via rustup in the image) |
| rustfmt | 1.8.0-stable (installed via rustup in the image) |
| Network during the build | none required |
| Third-party crates | none |

## Resources

| Item | Value |
| --- | --- |
| CPUs | 4 |
| Memory | 4 GiB |
| Disk | under 1 GiB for the build tree |

## How to build the environment

```sh
docker build -t sealrush-task environment/
```

## How to run the crate inside the environment

```sh
docker run --rm --network none --cpus 4 --memory 4g \
  -v "$PWD/package/starter:/work/package/starter" \
  sealrush-task bash -lc "cd /work/package/starter && cargo test --release --offline"
```

## What the candidate may change

Only `package/starter/src/aead.rs` and the files under
`package/starter/tests/candidate/` (the candidate test entry point is
`tests/candidate/main.rs`; extra modules are declared from it). The manifest, the frozen modules, the CLI
harness, the image and the grader are out of bounds; see `task.toml` for the
authoritative list and `rubric.json` for the blocking criteria.

## Measurement conditions

The performance figure in the rubric is the median of 40 interleaved A/B
tracks of a 64 KiB payload, candidate against the frozen slow reference in the
same process, on the same machine, with the same payload. The harness is
`harness/perf`; it calls the public `sealrush::seal` and the frozen
`sealrush::baseline::seal_slow` and never looks inside the candidate's
source.
