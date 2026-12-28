"""Independent ChaCha20-Poly1305 AEAD oracle (Python standard library only).

This module is a second, independent implementation of RFC 8439 used by the
SealRush verifier.  It shares no code with the Rust crate under test: it is
written from the RFC 8439 specification using Python's arbitrary precision
integers.  Cross-checked during development against OpenSSL-backed and
libsodium-backed third-party implementations (see docs/checks/).

Public API:
    encrypt(key, nonce, aad, plaintext) -> (ciphertext, tag)
    decrypt(key, nonce, aad, ciphertext, tag) -> plaintext
"""

import struct

MASK32 = 0xFFFFFFFF
POLY_P = (1 << 130) - 5
CLAMP_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF


def _rotl32(value, count):
    value &= MASK32
    return ((value << count) | (value >> (32 - count))) & MASK32


def _quarter_round(state, a, b, c, d):
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b]) & MASK32
    state[d] = _rotl32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & MASK32
    state[b] = _rotl32(state[b] ^ state[c], 7)


def chacha20_block(key, counter, nonce):
    """Return the 64-byte ChaCha20 keystream block for (key, counter, nonce)."""
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key),
        counter & MASK32,
        *struct.unpack("<3I", nonce),
    ]
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    out = [(work[i] + state[i]) & MASK32 for i in range(16)]
    return struct.pack("<16I", *out)


def chacha20_xor(key, counter, nonce, data):
    """XOR data with the ChaCha20 keystream (RFC 8439 section 2.4)."""
    out = bytearray(len(data))
    for offset in range(0, len(data), 64):
        block = chacha20_block(key, counter + offset // 64, nonce)
        chunk = data[offset:offset + 64]
        for i, byte in enumerate(chunk):
            out[offset + i] = byte ^ block[i]
    return bytes(out)


def poly1305_mac(message, key):
    """Poly1305 one-time authenticator (RFC 8439 section 2.5)."""
    r = int.from_bytes(key[0:16], "little") & CLAMP_MASK
    s = int.from_bytes(key[16:32], "little")
    acc = 0
    for offset in range(0, len(message), 16):
        block = message[offset:offset + 16]
        number = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + number) * r) % POLY_P
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(data):
    remainder = len(data) % 16
    return b"" if remainder == 0 else b"\x00" * (16 - remainder)


def _mac_data(aad, ciphertext):
    return (
        bytes(aad) + _pad16(aad)
        + bytes(ciphertext) + _pad16(ciphertext)
        + struct.pack("<Q", len(aad))
        + struct.pack("<Q", len(ciphertext))
    )


def poly1305_key(key, nonce):
    """Derive the Poly1305 one-time key from the block-0 keystream."""
    return chacha20_block(key, 0, nonce)[:32]


def encrypt(key, nonce, aad, plaintext):
    """AEAD_CHACHA20_POLY1305 encryption (RFC 8439 section 2.8)."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("bad key or nonce length")
    ciphertext = chacha20_xor(key, 1, nonce, plaintext)
    tag = poly1305_mac(_mac_data(aad, ciphertext), poly1305_key(key, nonce))
    return ciphertext, tag


def decrypt(key, nonce, aad, ciphertext, tag):
    """AEAD_CHACHA20_POLY1305 decryption; raises ValueError on tag mismatch."""
    if len(key) != 32 or len(nonce) != 12:
        raise ValueError("bad key or nonce length")
    if len(tag) != 16:
        raise ValueError("bad tag length")
    expected = poly1305_mac(_mac_data(aad, ciphertext), poly1305_key(key, nonce))
    if not _constant_time_eq(expected, tag):
        raise ValueError("tag mismatch")
    return chacha20_xor(key, 1, nonce, ciphertext)


def _constant_time_eq(left, right):
    if len(left) != len(right):
        return False
    diff = 0
    for a, b in zip(left, right):
        diff |= a ^ b
    return diff == 0
