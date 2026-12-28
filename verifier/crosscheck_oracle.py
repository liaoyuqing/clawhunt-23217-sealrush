#!/usr/bin/env python3
"""Cross-check the independent oracle against published vectors and two
independent third-party implementations (PyNaCl / libsodium and
python-cryptography / OpenSSL).

Exit code 0 means every cross-check matched.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "oracle"))

import aead_oracle as oracle

FAILURES = []
ALLOW_MISSING = "--allow-missing" in sys.argv
EXECUTED = 0


def check(name, got, want):
    global EXECUTED
    EXECUTED += 1
    if got != want:
        FAILURES.append("%s: got %r want %r" % (name, got, want))
        print("FAIL %s" % name)
    else:
        print("ok   %s" % name)


# ---------------------------------------------------------------- RFC 8439
import json

_doc_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "docs")
with open(os.path.join(_doc_dir, "rfc8439-vectors.json"), "r") as _handle:
    RFC = json.load(_handle)

RFC_KEY = bytes.fromhex(RFC["key"])
RFC_NONCE = bytes.fromhex(RFC["nonce"])
RFC_AAD = bytes.fromhex(RFC["aad"])
RFC_PT = bytes.fromhex(RFC["plaintext"])
RFC_CT = bytes.fromhex(RFC["ciphertext"])
RFC_TAG = bytes.fromhex(RFC["tag"])

ct, tag = oracle.encrypt(RFC_KEY, RFC_NONCE, RFC_AAD, RFC_PT)
check("rfc8439 ciphertext", ct.hex(), RFC_CT.hex())
check("rfc8439 tag", tag.hex(), RFC_TAG.hex())
check("rfc8439 decrypt", oracle.decrypt(RFC_KEY, RFC_NONCE, RFC_AAD, ct, tag), RFC_PT)

# RFC 8439 section 2.5.2 Poly1305 test vector.
POLY_KEY = bytes.fromhex(RFC["poly1305_key"])
POLY_MSG = bytes.fromhex(RFC["poly1305_msg"])
check(
    "rfc8439 poly1305",
    oracle.poly1305_mac(POLY_MSG, POLY_KEY).hex(),
    RFC["poly1305_tag"],
)

# ------------------------------------------------------------- PyNaCl/libsodium
try:
    import nacl.bindings as nb

    for index, (aad_len, pt_len) in enumerate(
        [(0, 0), (0, 1), (0, 64), (0, 129), (16, 200), (0, 4096)]
    ):
        key = bytes((index * 7 + i) & 0xFF for i in range(32))
        nonce = bytes((index * 3 + i) & 0xFF for i in range(12))
        aad = bytes((i * 5 + 1) & 0xFF for i in range(aad_len))
        pt = bytes((i * 11 + 3) & 0xFF for i in range(pt_len))
        combined = nb.crypto_aead_chacha20poly1305_ietf_encrypt(
            pt, aad, nonce, key
        )
        want_ct, want_tag = combined[:-16], combined[-16:]
        got_ct, got_tag = oracle.encrypt(key, nonce, aad, pt)
        check("nacl ct #%d" % index, got_ct, want_ct)
        check("nacl tag #%d" % index, got_tag, want_tag)
        check(
            "nacl roundtrip #%d" % index,
            oracle.decrypt(key, nonce, aad, want_ct, want_tag),
            pt,
        )
except ImportError:
    print("skip PyNaCl cross-check (module unavailable)")
    if not ALLOW_MISSING:
        FAILURES.append("PyNaCl (libsodium) cross-check could not run: module unavailable")

# ------------------------------------------------- python-cryptography/OpenSSL
try:
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

    for index, (aad_len, pt_len) in enumerate(
        [(0, 0), (0, 1), (0, 64), (0, 129), (16, 200), (0, 4096)]
    ):
        key = bytes((index * 13 + i) & 0xFF for i in range(32))
        nonce = bytes((index * 5 + i) & 0xFF for i in range(12))
        aad = bytes((i * 3 + 9) & 0xFF for i in range(aad_len))
        pt = bytes((i * 17 + 2) & 0xFF for i in range(pt_len))
        ref = ChaCha20Poly1305(key).encrypt(nonce, pt, aad)
        got_ct, got_tag = oracle.encrypt(key, nonce, aad, pt)
        check("openssl ct #%d" % index, got_ct, ref[:-16])
        check("openssl tag #%d" % index, got_tag, ref[-16:])
except ImportError:
    print("skip python-cryptography cross-check (module unavailable)")
    if not ALLOW_MISSING:
        FAILURES.append("python-cryptography (OpenSSL) cross-check could not run: module unavailable")

# ------------------------------------------------------------- negative paths
try:
    oracle.decrypt(RFC_KEY, RFC_NONCE, RFC_AAD, RFC_CT, bytes(16))
    FAILURES.append("tampered tag was accepted")
    print("FAIL tampered tag accepted")
except ValueError:
    print("ok   tampered tag rejected")

try:
    oracle.decrypt(RFC_KEY, RFC_NONCE, RFC_AAD, RFC_CT[:-1], RFC_TAG)
    FAILURES.append("truncated ciphertext was accepted")
    print("FAIL truncated ciphertext accepted")
except ValueError:
    print("ok   truncated ciphertext rejected")

print("")
if FAILURES:
    print("CROSS-CHECK FAILURES: %d" % len(FAILURES))
    for item in FAILURES:
        print("  " + item)
    sys.exit(1)
print("CROSS-CHECK PASSED")
print("cross-checks executed: %d" % EXECUTED)
sys.exit(0)
