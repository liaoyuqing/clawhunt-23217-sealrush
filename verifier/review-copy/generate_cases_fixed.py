#!/usr/bin/env python3
"""Review-copy replacement for generate_cases.py.

Only build_negative_cases() changes: negatives are derived from several
plaintext lengths (empty through 64 KiB) instead of only the one-byte case
that the original cases[3] happens to select.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "oracle"))

import aead_oracle as oracle
import generate_cases as original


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
    positives = original.build_cases()
    negatives = build_negative_cases(positives)
    all_cases = positives + negatives
    with open(out_path, "w") as handle:
        json.dump({
            "seed": original.SEED,
            "generator": "verifier/review-copy/generate_cases_fixed.py",
            "count": len(all_cases),
            "cases": all_cases,
        }, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print("wrote %d cases to %s" % (len(all_cases), out_path))
    print("  positive: %d" % len(positives))
    print("  negative: %d" % len(negatives))


if __name__ == "__main__":
    main()
