Third-party notices for the SealRush task package

This package contains no third-party source code. The items below are the
third-party works that are used to build, check or run the package. None of
them is redistributed inside the package.

--------------------------------------------------------------------------------
Rust toolchain (rustc, cargo, rustfmt, clippy)
--------------------------------------------------------------------------------

The task package is written in Rust and is built with the official Rust
toolchain, distributed through the container image "rust:1.85-bookworm".

  rustc 1.85.1, cargo 1.85.1

  Copyright (c) 2010-2026 The Rust Project Developers
  Copyright (c) 2013-2015 The Rust Core Team

  Licensed under either of

    * Apache License, Version 2.0
      (https://www.apache.org/licenses/LICENSE-2.0)

    * MIT license
      (https://opensource.org/licenses/MIT)

  at your option.

  This task package is distributed under the MIT licence; the Rust toolchain
  itself keeps the dual licence above.

--------------------------------------------------------------------------------
Debian GNU/Linux 12 (bookworm)
--------------------------------------------------------------------------------

The build image is based on Debian GNU/Linux 12 "bookworm". Debian is a
collection of software licensed under a variety of licences. The complete list
of licences for the Debian system is published at:

  https://www.debian.org/licenses/

  Copyright (c) each individual package's respective copyright holder.

--------------------------------------------------------------------------------
Python 3
--------------------------------------------------------------------------------

The verifier and the independent oracle are written in Python and run on the
Python 3 interpreter shipped in the build image (3.11.2).

  Copyright (c) 2001-present Python Software Foundation
  All rights reserved.

  Licensed under the Python Software Foundation License Version 2.

  SPDX-License-Identifier: PSF-2.0

--------------------------------------------------------------------------------
cryptography (Python package), used only as an optional cross-check
--------------------------------------------------------------------------------

  Copyright (c) 2013-2022 The Python Cryptographic Authority and contributors

  Licensed under either of

    * Apache License, Version 2.0
    * BSD 3-Clause License

  at your option.

  This package does not link against or redistribute this library. It is used
  only during development to cross-check the independent oracle against an
  OpenSSL-backed implementation, and the verifier treats it as optional.

--------------------------------------------------------------------------------
PyNaCl, used only as an optional cross-check
--------------------------------------------------------------------------------

  Copyright (c) 2013-2018 Sodium-Auth and contributors

  Licensed under the Apache License, Version 2.0.

  This package does not link against or redistribute this library. It is used
  only during development to cross-check the independent oracle against a
  libsodium-backed implementation, and the verifier treats it as optional.

--------------------------------------------------------------------------------
RFC 8439
--------------------------------------------------------------------------------

  "ChaCha20 and Poly1305 for IETF Protocols"
  Y. Nir and J. Langley, RFC 8439, June 2018.

  Published by the IETF as an Informational RFC. IETF RFCs may be reproduced
  and distributed in full or in part under the IETF Trust's BSD-style licence
  terms:

  https://trustee.ietf.org/license-info

  This package does not reproduce the RFC text. It contains an original
  implementation of the algorithms the RFC specifies, plus the short published
  test vectors quoted for interoperability checking.
