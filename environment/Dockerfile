# Build and run environment for the SealRush task.
#
# The image is the frozen environment: the candidate must not change it.
#
#   docker build -t sealrush-task environment/
#   docker run --rm --network none --cpus 4 --memory 4g sealrush-task cargo test --release --offline
#
# The crate has no third-party dependencies, so the build works with the
# network switched off.

FROM rust:1.85-bookworm

# The crate is copied to /work and built there.
WORKDIR /work

# Toolchain versions that the task freezes.
ENV RUSTC_VERSION=1.85.1
ENV CARGO_VERSION=1.85.1
ENV DEBIAN_FRONTEND=noninteractive

# Python is used by the verifier and by the independent oracle.
RUN rustup component add clippy rustfmt \
 && apt-get update \
 && apt-get install -y --no-install-recommends python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

# Copy the starter package and pre-build it once so that the candidate does
# not pay for the dependency resolution at task time.
COPY package/starter /work/package/starter
RUN cd /work/package/starter && cargo build --release --offline

# The task statement and the rubric, so that they are readable inside the
# container.
COPY instruction.md /work/instruction.md
COPY task.toml /work/task.toml
COPY rubric.json /work/rubric.json

# The verifier and the independent oracle.
COPY verifier /work/verifier
COPY harness /work/harness

# Report the toolchain on start-up so that a run is self-documenting.
CMD ["bash", "-lc", "rustc --version && cargo --version && python3 --version && ls /work"]
