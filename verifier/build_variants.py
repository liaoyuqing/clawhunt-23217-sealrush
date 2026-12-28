#!/usr/bin/env python3
"""Build the fault variants of the SealRush task.

Each variant takes the reference implementation and injects exactly one
defect of the kind the rubric lists. The grader injects a variant into the
candidate's src/aead.rs, rebuilds and runs the candidate's own test suite: a
variant is caught when the candidate's tests fail.

The variants are written to verifier/variants/<id>.rs and can be applied with
verifier/apply_variant.py.

Usage: python verifier/build_variants.py [reference-source]
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def replace_once(text, old, new, variant_id):
    if old not in text:
        raise SystemExit("variant %s: anchor not found; first bytes: %s" % (variant_id, old[:200]))
    if text.count(old) != 1:
        raise SystemExit("variant %s: anchor is not unique" % variant_id)
    return text.replace(old, new)


VARIANTS = {}


def variant(variant_id):
    def register(function):
        VARIANTS[variant_id] = function
        return function
    return register


@variant("deferred_reduction_dropped")
def _deferred_reduction_dropped(text):
    """The carry that goes past the 130th bit is not folded back in.

    The reference reduces lazily: after every Poly1305 block the carry that
    leaves the 130-bit accumulator is folded back with the identity
    2^130 = 5 (mod 2^130-5). Dropping that fold leaves the accumulator in the
    wrong congruence class, so every message that is more than one block long
    gets the wrong tag.
    """
    old = """        let mut h = [d0 as u32, d1 as u32, d2 as u32, d3 as u32, d4 as u32];
        let mut carry = c as u32;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);
        carry = h[1] >> 26;
        h[1] &= 0x03FF_FFFF;
        h[2] = h[2].wrapping_add(carry);
        carry = h[2] >> 26;
        h[2] &= 0x03FF_FFFF;
        h[3] = h[3].wrapping_add(carry);
        carry = h[3] >> 26;
        h[3] &= 0x03FF_FFFF;
        h[4] = h[4].wrapping_add(carry);
        carry = h[4] >> 26;
        h[4] &= 0x03FF_FFFF;
        h[0] = h[0].wrapping_add(carry.wrapping_mul(5));
        carry = h[0] >> 26;
        h[0] &= 0x03FF_FFFF;
        h[1] = h[1].wrapping_add(carry);
"""
    new = """        let mut h = [d0 as u32, d1 as u32, d2 as u32, d3 as u32, d4 as u32];
        // The carry that goes past the 130th bit is deliberately not folded
        // back in with the identity 2^130 = 5 (mod 2^130-5).
        let _dropped_carry = c as u32;
"""
    return replace_once(text, old, new, "deferred_reduction_dropped")


@variant("padding_length_wrong")
def _padding_length_wrong(text):
    """The zero padding of the ciphertext section uses the wrong length."""
    old = "    poly.update(&ciphertext);\n    poly.pad(pad_len(ciphertext.len()));"
    new = "    poly.update(&ciphertext);\n    poly.pad(pad_len(ciphertext.len() + 1));"
    return replace_once(text, old, new, "padding_length_wrong")


@variant("length_block_dropped")
def _length_block_dropped(text):
    """The ciphertext length field is not written into the MAC input."""
    old = """    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly.update(&lengths);

    Ok((ciphertext, poly.finish()))"""
    new = """    lengths[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    poly.update(&lengths);

    Ok((ciphertext, poly.finish()))"""
    return replace_once(text, old, new, "length_block_dropped")


@variant("counter_not_incremented")
def _counter_not_incremented(text):
    """The ChaCha20 block counter is not incremented between blocks."""
    old = """        offset += take;
        state.words[12] = state.words[12].wrapping_add(1);
    }
}"""
    new = """        offset += take;
    }
}"""
    return replace_once(text, old, new, "counter_not_incremented")


@variant("tag_truncated")
def _tag_truncated(text):
    """The tag is truncated before it is returned."""
    old = """        value |= ((sum[4] & 0x00FF_FFFF) as u128) << 104;
        value.to_le_bytes()"""
    new = """        value |= ((sum[4] & 0x00FF_FFFF) as u128) << 104;
        let mut out = value.to_le_bytes();
        out[15] = 0;
        out"""
    return replace_once(text, old, new, "tag_truncated")


@variant("ciphertext_not_written_back")
def _ciphertext_not_written_back(text):
    """The ciphertext buffer is not written back and the plaintext is returned."""
    old = """    let mut ciphertext = plaintext.to_vec();
    chacha20_xor(key, nonce, 1, &mut ciphertext);
    poly.update(&ciphertext);"""
    new = """    let mut ciphertext = plaintext.to_vec();
    poly.update(ciphertext.as_slice());
    ciphertext.copy_from_slice(plaintext);"""
    return replace_once(text, old, new, "ciphertext_not_written_back")


@variant("empty_message_tag_wrong")
def _empty_message_tag_wrong(text):
    """The tag of an empty message is computed incorrectly."""
    old = """        if self.buffered > 0 {
            let mut block = [0u8; 16];
            block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
            block[self.buffered] = 1;
            self.block(&block, 0);
        }
"""
    new = """        if self.buffered > 0 {
            let mut block = [0u8; 16];
            block[..self.buffered].copy_from_slice(&self.buffer[..self.buffered]);
            block[self.buffered] = 1;
            self.block(&block, 0);
        } else {
            // An empty message must still produce a non-trivial tag.
            let block = [0u8; 16];
            self.block(&block, 0);
        }
"""
    return replace_once(text, old, new, "empty_message_tag_wrong")


@variant("keystream_reused")
def _keystream_reused(text):
    """The same keystream block is reused for more than one block of input."""
    old = """    let mut state = State::new(key, counter, nonce);
    let mut offset = 0usize;
    while offset < data.len() {
        let keystream = State::keystream(&state.block());"""
    new = """    let mut state = State::new(key, counter, nonce);
    let mut offset = 0usize;
    let mut cached: Option<[u8; 64]> = None;
    while offset < data.len() {
        let keystream = match cached {
            Some(block) => block,
            None => {
                let block = State::keystream(&state.block());
                cached = Some(block);
                block
            }
        };"""
    return replace_once(text, old, new, "keystream_reused")


def main():
    source = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "solution", "reference-aead.rs")
    source = os.path.abspath(source)
    if not os.path.isfile(source):
        print("build_variants: no such reference source: %s" % source, file=sys.stderr)
        return 2

    with open(source) as handle:
        reference = handle.read()

    out_dir = os.path.join(HERE, "variants")
    os.makedirs(out_dir, exist_ok=True)

    for variant_id in sorted(VARIANTS):
        mutated = VARIANTS[variant_id](reference)
        path = os.path.join(out_dir, variant_id + ".rs")
        with open(path, "w") as handle:
            handle.write(mutated)
        print("wrote %s (%d bytes)" % (os.path.basename(path), len(mutated)))

    print("%d variants written to %s" % (len(VARIANTS), out_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())
