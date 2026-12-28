#!/usr/bin/env python3
"""Generate the hidden case set for the SealRush task.

The case set is fully determined by a fixed seed, so the grader can rebuild it
byte for byte on any machine. Cases are written as JSON to
verifier/hidden/cases.json and the expected answers are computed with the
independent oracle in verifier/oracle/aead_oracle.py.

Usage: python verifier/generate_cases.py [output-path]
"""

import json
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "oracle"))

import aead_oracle as oracle

SEED = 20261231


def build_cases():
    rng = random.Random(SEED)
    cases = []

    # Twelve scenario families. Each entry fixes the shape of the family; the
    # concrete bytes come from the seeded generator.
    families = [
        ("empty_plaintext", 0, 0),
        ("one_byte", 1, 0),
        ("short_under_block", 15, 0),
        ("exact_block", 16, 0),
        ("block_plus_one", 17, 0),
        ("two_blocks", 32, 0),
        ("aad_short", 64, 1),
        ("aad_exact_block", 64, 16),
        ("aad_long", 128, 64),
        ("large", 4096, 32),
        ("chunk_boundary", 65536, 16),
        ("odd_sizes", 129, 7),
    ]

    for index, (name, pt_len, aad_len) in enumerate(families):
        for rep in range(3):
            key = bytes(rng.randrange(256) for _ in range(32))
            nonce = bytes(rng.randrange(256) for _ in range(12))
            aad = bytes(rng.randrange(256) for _ in range(aad_len))
            plaintext = bytes(rng.randrange(256) for _ in range(pt_len))
            ciphertext, tag = oracle.encrypt(key, nonce, aad, plaintext)
            cases.append({
                "id": "%s-%d" % (name, rep),
                "family": name,
                "kind": "positive",
                "key": key.hex(),
                "nonce": nonce.hex(),
                "aad": aad.hex(),
                "plaintext": plaintext.hex(),
                "expected_ciphertext": ciphertext.hex(),
                "expected_tag": tag.hex(),
            })

    return cases


def build_negative_cases(cases):
    """Cases where open must reject the input."""
    negatives = []
    base = cases[3]  # exact_block
    key = bytes.fromhex(base["key"])
    nonce = bytes.fromhex(base["nonce"])
    aad = bytes.fromhex(base["aad"])
    ciphertext = bytes.fromhex(base["expected_ciphertext"])
    tag = bytes.fromhex(base["expected_tag"])

    def make(case_id, description, **overrides):
        item = {
            "id": case_id,
            "family": "negative",
            "kind": "negative",
            "description": description,
            "key": key.hex(),
            "nonce": nonce.hex(),
            "aad": aad.hex(),
            "ciphertext": ciphertext.hex(),
            "tag": tag.hex(),
            "must_reject": True,
        }
        item.update(overrides)
        return item

    flipped = bytearray(tag)
    flipped[0] ^= 0x01
    negatives.append(make("neg_tag_bit", "one bit flipped in the tag",
                          tag=bytes(flipped).hex()))

    flipped_last = bytearray(tag)
    flipped_last[15] ^= 0x80
    negatives.append(make("neg_tag_high_bit", "top bit flipped in the tag",
                          tag=bytes(flipped_last).hex()))

    negatives.append(make("neg_tag_zero", "all-zero tag", tag="00" * 16))

    negatives.append(make("neg_tag_all_ones", "all-ones tag", tag="ff" * 16))

    bad_ct = bytearray(ciphertext)
    bad_ct[0] ^= 0x01
    negatives.append(make("neg_ciphertext_bit", "one bit flipped in the ciphertext",
                          ciphertext=bytes(bad_ct).hex()))

    negatives.append(make("neg_ciphertext_truncated",
                          "ciphertext truncated by one byte",
                          ciphertext=ciphertext[:-1].hex()))

    negatives.append(make("neg_ciphertext_extended",
                          "ciphertext extended by one byte",
                          ciphertext=(ciphertext + b"\x00").hex()))

    bad_aad = bytearray(aad)
    bad_aad.append(0x01)
    negatives.append(make("neg_aad_changed", "AAD changed",
                          aad=bytes(bad_aad).hex()))

    bad_nonce = bytearray(nonce)
    bad_nonce[0] ^= 0x01
    negatives.append(make("neg_nonce_changed", "nonce changed",
                          nonce=bytes(bad_nonce).hex()))

    bad_key = bytearray(key)
    bad_key[0] ^= 0x01
    negatives.append(make("neg_key_changed", "key changed",
                          key=bytes(bad_key).hex()))

    # A tag that is valid for a different message must not verify.
    other = cases[4]
    negatives.append(make("neg_tag_swapped",
                          "tag belonging to another message",
                          tag=other["expected_tag"]))

    return negatives


def main():
    out_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "hidden", "cases.json")
    os.makedirs(os.path.dirname(out_path), exist_ok=True)

    cases = build_cases()
    negatives = build_negative_cases(cases)
    all_cases = cases + negatives

    with open(out_path, "w") as handle:
        json.dump({
            "seed": SEED,
            "generator": "verifier/generate_cases.py",
            "count": len(all_cases),
            "cases": all_cases,
        }, handle, indent=2, sort_keys=True)
        handle.write("\n")

    print("wrote %d cases to %s" % (len(all_cases), out_path))
    print("  positive: %d" % len(cases))
    print("  negative: %d" % len(negatives))


if __name__ == "__main__":
    main()
