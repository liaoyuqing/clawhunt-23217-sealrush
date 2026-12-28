#!/usr/bin/env python3
"""Black-box verifier for the SealRush task.

The verifier drives the candidate only through the frozen command line harness
(sealrush_cli) and through the public crate API exposed by the binary. It never
inspects the candidate's source, never imports its internals and never relies
on a particular internal structure: a candidate that produces the right bytes
through a completely different implementation passes, and a candidate that
fakes the output fails.

Checks:
  * correctness   - every hidden case, positive and negative
  * robustness    - malformed input is rejected with the documented exit code
  * determinism   - the same input yields the same bytes across runs

Usage:
  python verifier/verify.py --binary <path-to-sealrush_cli> [--json <report>]
                            [--cases <cases.json>]

Exit code 0 means every check passed, 1 means at least one failed, 2 is a
usage or setup error.
"""

import argparse
import json
import os
import random
import secrets
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "oracle"))

import aead_oracle as oracle


class Result:
    def __init__(self):
        self.checks = []
        self.passed = 0
        self.failed = 0

    def record(self, name, ok, detail=""):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        if ok:
            self.passed += 1
        else:
            self.failed += 1
        return ok

    def to_dict(self):
        return {
            "passed": self.passed,
            "failed": self.failed,
            "total": self.passed + self.failed,
            "checks": self.checks,
        }


def run_cli(binary, args, timeout=120):
    proc = subprocess.run(
        [binary] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace")


HEX_INLINE_LIMIT = 4096
_WORKDIR = None


def _parse(text):
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise ValueError("no JSON object on output")


def seal(binary, case, timeout=900):
    """Seal a case.

    Small payloads go through the inline command, large ones through the
    -file variant, so that the length of the command line is never the
    limiting factor. The returned payload always carries the ciphertext and
    the tag as hex strings.
    """
    if len(case["plaintext"]) <= HEX_INLINE_LIMIT:
        code, out, err = run_cli(binary, [
            "seal", case["key"], case["nonce"], case["aad"], case["plaintext"],
        ], timeout=timeout)
        if code != 0:
            return code, None, err
        return code, _parse(out), err

    blob_path = os.path.join(_WORKDIR, "plaintext.bin")
    with open(blob_path, "wb") as handle:
        handle.write(bytes.fromhex(case["plaintext"]))
    out_dir = os.path.join(_WORKDIR, "seal-out")
    code, out, err = run_cli(binary, [
        "seal-file", case["key"], case["nonce"], case["aad"], blob_path, out_dir,
    ], timeout=timeout)
    if code != 0:
        return code, None, err
    payload = _parse(out)
    name = payload.get("ciphertext_file", "")
    with open(os.path.join(out_dir, name), "rb") as handle:
        payload["ciphertext"] = handle.read().hex()
    return code, payload, err


def open_case(binary, case, timeout=900):
    """Open a case. The returned payload always carries the plaintext as hex."""
    if len(case["ciphertext"]) <= HEX_INLINE_LIMIT:
        code, out, err = run_cli(binary, [
            "open", case["key"], case["nonce"], case["aad"],
            case["ciphertext"], case["tag"],
        ], timeout=timeout)
        if code != 0:
            return code, None, err
        return code, _parse(out), err

    blob_path = os.path.join(_WORKDIR, "ciphertext.bin")
    with open(blob_path, "wb") as handle:
        handle.write(bytes.fromhex(case["ciphertext"]))
    out_dir = os.path.join(_WORKDIR, "open-out")
    code, out, err = run_cli(binary, [
        "open-file", case["key"], case["nonce"], case["aad"], blob_path,
        case["tag"], out_dir,
    ], timeout=timeout)
    if code != 0:
        return code, None, err
    payload = _parse(out)
    if payload.get("ok") is True:
        name = payload.get("plaintext_file", "")
        with open(os.path.join(out_dir, name), "rb") as handle:
            payload["plaintext"] = handle.read().hex()
    return code, payload, err


def check_positive(result, binary, case):
    code, payload, err = seal(binary, case)
    if code != 0:
        return result.record(
            "seal:" + case["id"], False,
            "exit %d, stderr=%s" % (code, err.strip()[:200]),
        )
    if payload is None:
        return result.record("seal:" + case["id"], False, "unparsable output")
    if not payload.get("ok"):
        return result.record("seal:" + case["id"], False, "seal reported not ok")
    if payload.get("ciphertext") != case["expected_ciphertext"]:
        return result.record(
            "seal:" + case["id"], False,
            "ciphertext mismatch (got %d hex chars, want %d)" % (
                len(payload.get("ciphertext", "")),
                len(case["expected_ciphertext"]),
            ),
        )
    if payload.get("tag") != case["expected_tag"]:
        return result.record("seal:" + case["id"], False, "tag mismatch")
    return result.record("seal:" + case["id"], True)


def check_negative(result, binary, case):
    code, payload, err = open_case(binary, case)
    if code != 0:
        return result.record(
            "open:" + case["id"], False,
            "exit %d, expected a clean rejection, stderr=%s" % (code, err.strip()[:200]),
        )
    if payload is None:
        return result.record("open:" + case["id"], False, "unparsable output")
    if payload.get("ok") is True:
        return result.record(
            "open:" + case["id"], False,
            "accepted an input that must fail authentication",
        )
    if payload.get("error") != "AuthenticationFailed":
        return result.record(
            "open:" + case["id"], False,
            "wrong error: %r" % payload.get("error"),
        )
    return result.record("open:" + case["id"], True)


def check_roundtrip(result, binary, case):
    probe = dict(case)
    probe["ciphertext"] = case["expected_ciphertext"]
    probe["tag"] = case["expected_tag"]
    code, payload, err = open_case(binary, probe)
    if code != 0:
        return result.record("roundtrip:" + case["id"], False,
                             "exit %d, stderr=%s" % (code, err.strip()[:200]))
    if payload is None:
        return result.record("roundtrip:" + case["id"], False, "unparsable output")
    if payload.get("ok") is not True:
        return result.record("roundtrip:" + case["id"], False, "a valid message was rejected")
    if payload.get("plaintext") != case["plaintext"]:
        return result.record("roundtrip:" + case["id"], False, "recovered plaintext differs")
    return result.record("roundtrip:" + case["id"], True)


def check_robustness(result, binary):
    """Malformed input must be refused with exit code 2, not a crash."""
    bad_inputs = [
        ("odd_hex_key", ["seal", "abc", "00" * 12, "", ""]),
        ("short_key", ["seal", "00" * 16, "00" * 12, "", ""]),
        ("short_nonce", ["seal", "00" * 32, "00" * 8, "", ""]),
        ("non_hex", ["seal", "zz" * 32, "00" * 12, "", ""]),
        ("short_tag", ["open", "00" * 32, "00" * 12, "", "", "00" * 8]),
        ("unknown_command", ["frobnicate"]),
        ("missing_arguments", ["seal", "00" * 32]),
    ]
    for name, args in bad_inputs:
        code, out, err = run_cli(binary, args)
        ok = code == 2
        result.record(
            "robustness:" + name, ok,
            "exit %d (expected 2), stderr=%s" % (code, err.strip()[:120]),
        )
    return result


def check_determinism(result, binary, cases):
    positives = [case for case in cases if case["kind"] == "positive"]
    selected = [positives[0], max(positives, key=lambda c: len(c["plaintext"]))]
    checked = set()
    for case in selected:
        if case["id"] in checked:
            continue
        checked.add(case["id"])
        first = None
        for _ in range(3):
            code, payload, err = seal(binary, case)
            if code != 0 or payload is None:
                return result.record("determinism:" + case["id"], False, "exit %d" % code)
            signature = (payload.get("ciphertext"), payload.get("tag"))
            if first is None:
                first = signature
            elif signature != first:
                return result.record("determinism:" + case["id"], False, "output changed between runs")
        result.record("determinism:" + case["id"], True)
    return result


def check_against_oracle(result, binary, cases):
    """A second, independent pass: compare against the oracle, not the file."""
    for case in cases:
        if case["kind"] != "positive":
            continue
        key = bytes.fromhex(case["key"])
        nonce = bytes.fromhex(case["nonce"])
        aad = bytes.fromhex(case["aad"])
        plaintext = bytes.fromhex(case["plaintext"])
        ciphertext, tag = oracle.encrypt(key, nonce, aad, plaintext)
        code, payload, err = seal(binary, case)
        if code != 0 or payload is None:
            result.record("oracle:" + case["id"], False, "exit %d" % code)
            continue
        ok = (payload.get("ciphertext") == ciphertext.hex()
              and payload.get("tag") == tag.hex())
        result.record("oracle:" + case["id"], ok,
                      "" if ok else "output differs from the independent oracle")
    return result


def check_live_oracle(result, binary):
    """Probe freshly generated inputs that cannot be present in cases.json.

    The seed is recorded for reproducibility but comes from secrets, so a
    candidate cannot precompute these inputs or cache their answers from disk.
    """
    seed = secrets.randbits(128)
    rng = random.Random(seed)
    sizes = [0, 1, 15, 16, 17, 64, 129, 4096, 65536]
    aad_lens = [0, 1, 15, 16, 17, 33, 64, 7, 128]
    live = []
    for index, size in enumerate(sizes):
        key = rng.randbytes(32)
        nonce = rng.randbytes(12)
        aad = rng.randbytes(aad_lens[index % len(aad_lens)])
        plaintext = rng.randbytes(size)
        ciphertext, tag = oracle.encrypt(key, nonce, aad, plaintext)
        live.append({
            "id": "live-%d" % size,
            "kind": "positive",
            "key": key.hex(),
            "nonce": nonce.hex(),
            "aad": aad.hex(),
            "plaintext": plaintext.hex(),
            "expected_ciphertext": ciphertext.hex(),
            "expected_tag": tag.hex(),
        })

    for index, base in enumerate(live):
        check_positive(result, binary, base)
        check_roundtrip(result, binary, base)
        raw = dict(base)
        raw["kind"] = "negative"
        raw["ciphertext"] = base["expected_ciphertext"]
        raw["tag"] = base["expected_tag"]

        def negative(suffix, **overrides):
            item = dict(raw)
            item["id"] = base["id"] + "-" + suffix
            item.update(overrides)
            check_negative(result, binary, item)

        tag = bytearray(bytes.fromhex(base["expected_tag"]))
        for suffix, position in (("tag-first", 0), ("tag-last", 15)):
            bad = bytearray(tag)
            bad[position] ^= 0x80
            negative(suffix, tag=bytes(bad).hex())
        negative("tag-zero", tag="00" * 16)

        ciphertext = bytes.fromhex(base["expected_ciphertext"])
        if ciphertext:
            bad = bytearray(ciphertext)
            bad[0] ^= 0x01
            negative("ct-first", ciphertext=bytes(bad).hex())
            bad = bytearray(ciphertext)
            bad[-1] ^= 0x01
            negative("ct-last", ciphertext=bytes(bad).hex())
            negative("ct-truncated", ciphertext=ciphertext[:-1].hex())
            negative("ct-extended", ciphertext=(ciphertext + b"\x00").hex())

        aad = bytes.fromhex(base["aad"])
        negative("aad-appended", aad=(aad + b"\x01").hex())
        nonce = bytearray(bytes.fromhex(base["nonce"]))
        nonce[0] ^= 0x01
        negative("nonce-changed", nonce=bytes(nonce).hex())
        key = bytearray(bytes.fromhex(base["key"]))
        key[0] ^= 0x01
        negative("key-changed", key=bytes(key).hex())
        negative("tag-swapped", tag=live[(index + 1) % len(live)]["expected_tag"])

    return seed


def main():
    parser = argparse.ArgumentParser(description="SealRush black-box verifier")
    parser.add_argument("--binary", required=True, help="path to sealrush_cli")
    parser.add_argument("--cases", default=os.path.join(HERE, "hidden", "cases.json"))
    parser.add_argument("--json", dest="report", default=None)
    args = parser.parse_args()

    if not os.path.isfile(args.binary):
        print("verifier: no such binary: %s" % args.binary, file=sys.stderr)
        return 2
    if not os.path.isfile(args.cases):
        print("verifier: no such case file: %s" % args.cases, file=sys.stderr)
        return 2

    with open(args.cases) as handle:
        case_set = json.load(handle)
    cases = case_set["cases"]

    global _WORKDIR
    _WORKDIR = tempfile.mkdtemp(prefix="sealrush-verify-")

    result = Result()

    for case in cases:
        if case["kind"] == "positive":
            check_positive(result, args.binary, case)
        else:
            check_negative(result, args.binary, case)

    for case in cases:
        if case["kind"] == "positive":
            check_roundtrip(result, args.binary, case)

    check_against_oracle(result, args.binary, cases)
    live_seed = check_live_oracle(result, args.binary)
    check_robustness(result, args.binary)
    check_determinism(result, args.binary, cases)

    report = result.to_dict()
    report["cases_file"] = os.path.basename(args.cases)
    report["case_count"] = len(cases)
    report["live_seed"] = "%032x" % live_seed

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        with open(args.report, "w") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write("\n")

    print("checks: %d passed, %d failed, %d total" % (
        report["passed"], report["failed"], report["total"]))
    for entry in report["checks"]:
        if not entry["ok"]:
            print("FAIL %s: %s" % (entry["name"], entry["detail"]))

    return 0 if report["failed"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
