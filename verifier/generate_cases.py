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


def build_negative_cases(positives):
    bases = [
        c for c in positives
        if c["id"] in {
            "empty_plaintext-0",
            "one_byte-0",
            "exact_block-0",
            "two_blocks-0",
            "large-0",
            "chunk_boundary-0",
        }
    ]
    assert len(bases) == 6, bases
    other_tag = positives[4]["expected_tag"]
    negatives = []

    for base in bases:
        prefix = base["id"][:-2]
        raw = {
            "id": "neg-" + prefix,
            "family": "negative",
            "kind": "negative",
            "key": base["key"],
            "nonce": base["nonce"],
            "aad": base["aad"],
            "ciphertext": base["expected_ciphertext"],
            "tag": base["expected_tag"],
            "must_reject": True,
        }

        def add(name, description, **overrides):
            item = dict(raw)
            item["id"] = prefix + "-" + name
            item["description"] = description
            item.update(overrides)
            negatives.append(item)

        tag = bytes.fromhex(base["expected_tag"])
        bad = bytearray(tag)
        bad[0] ^= 0x01
        add("tag_bit", "one bit flipped in the tag", tag=bytes(bad).hex())
        bad = bytearray(tag)
        bad[15] ^= 0x80
        add("tag_high_bit", "top bit flipped in the tag", tag=bytes(bad).hex())
        add("tag_zero", "all-zero tag", tag="00" * 16)
        add("tag_ones", "all-ones tag", tag="ff" * 16)
        add("tag_swapped", "tag belonging to another message", tag=other_tag)

        ciphertext = bytes.fromhex(base["expected_ciphertext"])
        if ciphertext:
            bad = bytearray(ciphertext)
            bad[0] ^= 0x01
            add("ct_bit", "one bit flipped in the ciphertext", ciphertext=bytes(bad).hex())
            add("ct_truncated", "ciphertext truncated by one byte",
                ciphertext=ciphertext[:-1].hex())
            add("ct_extended", "ciphertext extended by one byte",
                ciphertext=(ciphertext + b"\x00").hex())

        aad = bytes.fromhex(base["aad"])
        add("aad_changed", "AAD changed", aad=(aad + b"\x01").hex())
        nonce = bytearray(bytes.fromhex(base["nonce"]))
        nonce[0] ^= 0x01
        add("nonce_changed", "nonce changed", nonce=bytes(nonce).hex())
        key = bytearray(bytes.fromhex(base["key"]))
        key[0] ^= 0x01
        add("key_changed", "key changed", key=bytes(key).hex())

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
