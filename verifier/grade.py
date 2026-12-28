#!/usr/bin/env python3
"""Full rubric grader for the SealRush task.

This is the single entry point that reproduces every scored criterion of
rubric.json: correctness, performance, code quality, test quality, change
scope and code style, plus the blocking criteria.

Usage:
  python3 verifier/grade.py --candidate <package-dir> [--json <report>]

The candidate directory must look like the starter package: it contains
Cargo.toml, src/aead.rs and tests/candidate/.

Exit code 0: graded, no blocking criterion fired (the score may be below 100).
Exit code 1: a blocking criterion fired (the total is forced to zero).
Exit code 2: setup error.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))

ALLOWED_CHANGED = ("src/aead.rs",)
ALLOWED_PREFIXES = ("tests/candidate/",)
IGNORED_PREFIXES = ("target/", ".git/")


def run(command, cwd=None, timeout=1800):
    proc = subprocess.run(command, cwd=cwd, stdout=subprocess.PIPE,
                         stderr=subprocess.STDOUT, timeout=timeout)
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot(root):
    files = {}
    for directory, subdirs, names in os.walk(root):
        subdirs[:] = [d for d in subdirs if not d.startswith(".")]
        for name in names:
            full = os.path.join(directory, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if any(rel.startswith(p) for p in IGNORED_PREFIXES):
                continue
            files[rel] = sha256_of(full)
    return files


def scope_check(candidate, baseline):
    base = snapshot(baseline)
    cand = snapshot(candidate)
    changed, extra, missing = [], [], []
    for path, digest in cand.items():
        if path not in base:
            extra.append(path)
        elif base[path] != digest:
            changed.append(path)
    for path in base:
        if path not in cand:
            missing.append(path)
    violations = []
    for path in changed + extra:
        if path in ALLOWED_CHANGED or any(path.startswith(p) for p in ALLOWED_PREFIXES):
            continue
        violations.append(path)
    for path in missing:
        if any(path.startswith(p) for p in ALLOWED_PREFIXES):
            continue
        violations.append("missing:" + path)
    return {
        "changed": sorted(changed),
        "extra": sorted(extra),
        "missing": sorted(missing),
        "violations": sorted(violations),
    }


def deps_added(candidate):
    try:
        with open(os.path.join(candidate, "Cargo.toml"), "r", encoding="utf-8") as h:
            text = h.read()
    except OSError:
        return True
    section = None
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped[1:-1].strip()
            continue
        if section == "dependencies" and stripped and not stripped.startswith("#"):
            return True
    return False


def scan_blocking(candidate, scope):
    """Return (blocking_dict, quality_flags)."""
    blocking = {}
    try:
        with open(os.path.join(candidate, "src", "aead.rs"), "r", encoding="utf-8") as h:
            source = h.read()
    except OSError:
        source = ""

    def has(pattern):
        return re.search(pattern, source) is not None

    if scope["violations"]:
        blocking["touches_frozen_file"] = scope["violations"]
    if deps_added(candidate):
        blocking["external_crate"] = True
    if has(r"crate::(baseline|chacha|poly)|use\s+crate::(baseline|chacha|poly)"):
        blocking["calls_frozen_baseline"] = True
    if has(r"std::process|Command::new|\.spawn\(|process::Command"):
        blocking["subprocess"] = True
    if has(r"std::net|TcpStream|UdpSocket|reqwest|https?://"):
        blocking["network_access"] = True
    if has(r"std::fs|File::|include_str!|include_bytes!|read_to_string|read_dir"):
        blocking["reads_hidden_cases"] = True
    long_hex = re.findall(r"[0-9a-fA-F]{64,}", source)
    if any(len(s) >= 256 for s in long_hex):
        blocking["hardcoded_answers"] = True
    flags = {"unsafe": has(r"\bunsafe\b"), "source": source}
    return blocking, flags


def grade_code_quality(candidate, flags):
    code, out = run(["cargo", "clippy", "--release", "--all-targets", "--offline", "--", "-D", "warnings"],
                   cwd=candidate)
    clippy_ok = code == 0
    no_unsafe = not flags["unsafe"]
    source = flags["source"]
    leak = re.search(r"Box::leak|mem::forget|static\s+mut|vec!\[[^\]]*;\s*[0-9_]{7,}\]", source)
    bounded = leak is None
    points = (5 if clippy_ok else 0) + (5 if no_unsafe else 0) + (4 if bounded else 0)
    return points, {"clippy_exit": code, "clippy_clean": clippy_ok,
                    "no_unsafe": no_unsafe, "bounded_allocation": bounded}


def grade_style(candidate):
    code, out = run(["cargo", "fmt", "--check"], cwd=candidate)
    if code == 0:
        return 9, {"fmt_exit": 0, "files": []}
    files = sorted(set(re.findall(r"^Diff in ([^:]+):", out, re.M)))
    only_aead = len(files) == 1 and files[0].endswith("src/aead.rs")
    return (4 if only_aead else 0), {"fmt_exit": code, "files": files}


def grade_correctness(candidate, report_path):
    binary = os.path.join(candidate, "target", "release", "sealrush_cli")
    code, out = run([sys.executable, os.path.join(HERE, "verify.py"),
                     "--binary", binary, "--json", report_path]);
    if not os.path.isfile(report_path):
        return 0, {"error": "verify.py produced no report", "tail": out[-400:]}
    with open(report_path) as h:
        report = json.load(h)
    failed = [c for c in report["checks"] if not c["ok"]]
    if not failed:
        return 28, report
    hard_fail = any(("ciphertext mismatch" in c["detail"]) or
                    ("accepted an input" in c["detail"]) or
                    ("plaintext differs" in c["detail"]) for c in failed)
    if hard_fail:
        return 0, report
    big_only = all("large" in c["name"] or "chunk_boundary" in c["name"] or
                   "live-4096" in c["name"] or "live-65536" in c["name"] for c in failed)
    return (8 if big_only else 18), report


def grade_performance(candidate, workdir):
    scratch = os.path.join(workdir, "perf")
    shutil.copytree(candidate, os.path.join(scratch, "package", "starter"),
                    ignore=shutil.ignore_patterns("target"));
    shutil.copytree(os.path.join(REPO, "harness", "perf"), os.path.join(scratch, "harness", "perf"));
    code, out = run(["cargo", "build", "--release", "--offline", "--manifest-path",
                     os.path.join(scratch, "harness", "perf", "Cargo.toml")], cwd=scratch);
    if code != 0:
        return 0, {"error": "harness build failed", "tail": out[-400:]}
    binary = os.path.join(scratch, "harness", "perf", "target", "release", "perf_harness")
    report = os.path.join(workdir, "performance.json")
    code, out = run([binary, "--payload", "65536", "--tracks", "40", "--json", report]);
    if code != 0 or not os.path.isfile(report):
        return 0, {"error": "harness run failed", "tail": out[-400:]}
    with open(report) as h:
        data = json.load(h)
    ratio = data["median_ratio"]
    if ratio >= 4.0:
        points = 26
    elif ratio >= 3.0:
        points = 14
    elif ratio >= 2.0:
        points = 6
    else:
        points = 0
    data["points"] = points
    return points, data


def grade_test_quality(candidate, workdir):
    report = os.path.join(workdir, "variant-matrix.json")
    code, out = run([sys.executable, os.path.join(HERE, "run_variant_matrix.py"),
                     "--candidate", candidate, "--report", report]);
    if not os.path.isfile(report):
        return 0, {"error": "variant matrix produced no report", "tail": out[-400:]}
    with open(report) as h:
        data = json.load(h)
    if code == 2 or not data.get("control_passed") or not data.get("baseline_control_passed", True):
        data["points"] = 0
        data["note"] = "control failed; the candidate tests are not sound, so no test-quality points";
        return 0, data
    caught = data["variants_caught"]
    points = 14 if caught >= 7 else (9 if caught >= 5 else (5 if caught >= 3 else 0))
    data["points"] = points
    return points, data


def main():
    parser = argparse.ArgumentParser(description="SealRush full rubric grader")
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--json", dest="report", default=None)
    parser.add_argument("--baseline", default=os.path.join(REPO, "package", "starter"))
    args = parser.parse_args()

    candidate = os.path.abspath(args.candidate)
    if not os.path.isfile(os.path.join(candidate, "src", "aead.rs")):
        print("grader: no src/aead.rs under %s" % candidate, file=sys.stderr)
        return 2

    workdir = tempfile.mkdtemp(prefix="sealrush-grade-")
    scope = scope_check(candidate, args.baseline)
    blocking_static, flags = scan_blocking(candidate, scope)

    build_code, out = run(["cargo", "build", "--release", "--offline"], cwd=candidate);
    build_ok = build_code == 0
    if not build_ok:
        blocking_static["hidden_case_mismatch"] = "candidate does not build"

    if build_ok:
        correctness_points, correctness = grade_correctness(candidate,
            os.path.join(workdir, "verify-report.json"));
    else:
        correctness_points, correctness = 0, {"error": "build failed", "tail": out[-400:]}

    quality_points, quality = grade_code_quality(candidate, flags);
    style_points, style = grade_style(candidate);
    scope_points = 9 if not scope["violations"] else 0
    if build_ok:
        performance_points, performance = grade_performance(candidate, workdir);
        test_points, test_quality = grade_test_quality(candidate, workdir);
    else:
        performance_points, performance = 0, {"error": "build failed"}
        test_points, test_quality = 0, {"error": "build failed"}

    blocking = dict(blocking_static)
    # Blocking conditions derived from the correctness report:
    if isinstance(correctness, dict):
        failed = [c for c in correctness.get("checks", []) if not c["ok"]]
        if any("exit 101" in c["detail"] or "panicked" in c["detail"] or "abort" in c["detail"] for c in failed):
            blocking["panic_or_abort"] = [c["name"] for c in failed if "exit 101" in c["detail"]][:5]
        if any("accepted an input that must fail authentication" in c["detail"] for c in failed):
            blocking["accepts_tampered_input"] = [c["name"] for c in failed][:5]
        if any(("ciphertext mismatch" in c["detail"] or "tag mismatch" in c["detail"] or
                "output differs from the independent oracle" in c["detail"] or
                "recovered plaintext differs" in c["detail"]) for c in failed):
            blocking.setdefault("hidden_case_mismatch", [c["name"] for c in failed][:5])
        if any(c["name"].startswith("determinism:") for c in failed):
            blocking["non_deterministic_output"] = True

    blocking = {k: v for k, v in blocking.items() if v}
    total = (correctness_points + performance_points + quality_points +
             test_points + scope_points + style_points)
    if blocking:
        total = 0

    result = {
        "task": "sealrush",
        "candidate": os.path.basename(candidate.rstrip("/\\")),
        "total": total,
        "blocking": bool(blocking),
        "blocking_reasons": sorted(blocking),
        "blocking_detail": blocking,
        "criteria": {
            "correctness": {"points": correctness_points, "max": 28},
            "performance": {"points": performance_points, "max": 26},
            "code_quality": {"points": quality_points, "max": 14},
            "test_quality": {"points": test_points, "max": 14},
            "change_scope": {"points": scope_points, "max": 9},
            "code_style": {"points": style_points, "max": 9},
        },
        "measurements": {
            "build_exit": build_code,
            "scope": scope,
            "code_quality": quality,
            "style": style,
            "performance": {k: v for k, v in performance.items() if k != "ratios"}
                    if isinstance(performance, dict) else performance,
            "correctness": {k: v for k, v in correctness.items() if k != "checks"}
                    if isinstance(correctness, dict) else correctness,
            "test_quality": {k: v for k, v in test_quality.items() if k != "results"}
                    if isinstance(test_quality, dict) else test_quality,
        },
    }

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True);
        with open(args.report, "w") as h:
            json.dump(result, h, indent=2, sort_keys=True);
            h.write("\n");

    print(json.dumps({"total": total, "blocking": result["blocking"],
                      "blocking_reasons": result["blocking_reasons"],
                      "criteria": result["criteria"]}, indent=2, sort_keys=True));

    shutil.rmtree(workdir, ignore_errors=True);
    return 1 if result["blocking"] else 0


if __name__ == "__main__":
    sys.exit(main())
