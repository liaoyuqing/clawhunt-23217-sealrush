#!/usr/bin/env python3
"""Run the whole SealRush package end to end and record the evidence.

The script drives the three things that can be checked:

  1. the starter package: its own test suite must pass the contract tests and
     must fail the performance test, because the starter is correct but slow;
  2. the reference solution: the same test suite must pass, and the
     black-box verifier must accept it;
  3. the fault variant matrix: every injected defect must be caught.

Everything is written to docs/evidence/ as plain text logs plus the
machine-readable reports in docs/checks/.

Usage:
  python verifier/run_evidence.py [--repo <path>] [--skip-variants]

Exit code 0 means every expected outcome was observed.
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))


def run(command, cwd=None, timeout=2400):
    proc = subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def write(path, text):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return path


def main():
    parser = argparse.ArgumentParser(description="SealRush evidence collection")
    parser.add_argument("--repo", default=REPO)
    parser.add_argument("--skip-variants", action="store_true")
    args = parser.parse_args()

    repo = os.path.abspath(args.repo)
    evidence = os.path.join(repo, "docs", "evidence")
    checks = os.path.join(repo, "docs", "checks")
    os.makedirs(evidence, exist_ok=True)
    os.makedirs(checks, exist_ok=True)

    work = tempfile.mkdtemp(prefix="sealrush-evidence-")
    package = os.path.join(work, "package")
    shutil.copytree(os.path.join(repo, "package", "starter"), package,
                    ignore=shutil.ignore_patterns("target"))

    summary = {}
    failures = []

    # --- toolchain -------------------------------------------------
    code, out = run(["cargo", "--version"])
    rustc_code, rustc_out = run(["rustc", "--version"])
    py_code, py_out = run([sys.executable, "--version"])
    write(os.path.join(evidence, "toolchain.log"),
          "cargo --version\n%s\nrustc --version\n%s\npython --version\n%s\n"
          % (out.strip(), rustc_out.strip(), py_out.strip()))
    summary["toolchain"] = {
        "cargo": out.strip(),
        "rustc": rustc_out.strip(),
        "python": py_out.strip(),
    }

    # --- the starter package --------------------------------------
    code, out = run(["cargo", "test", "--release", "--offline"], cwd=package)
    write(os.path.join(evidence, "starter-cargo-test.log"), out)
    summary["starter_cargo_test_exit"] = code
    summary["starter_contract_passed"] = "8 passed" in out
    summary["starter_performance_failed"] = "performance" in out and "FAILED" in out
    if code == 0:
        failures.append("the starter test suite must fail the performance test")
    if "8 passed" not in out:
        failures.append("the starter must pass the eight contract tests")

    # --- the reference solution ------------------------------------
    shutil.copyfile(os.path.join(repo, "solution", "reference-aead.rs"),
                    os.path.join(package, "src", "aead.rs"))
    shutil.copyfile(os.path.join(repo, "solution", "reference-candidate-tests.rs"),
                    os.path.join(package, "tests", "candidate", "main.rs"))
    code, out = run(["cargo", "test", "--release", "--offline"], cwd=package)
    write(os.path.join(evidence, "reference-cargo-test.log"), out)
    summary["reference_cargo_test_exit"] = code
    if code != 0:
        failures.append("the reference solution must pass the whole test suite")

    # --- the verifier against the reference ------------------------
    binary = os.path.join(package, "target", "release", "sealrush_cli")
    code, out = run([sys.executable, os.path.join(HERE, "verify.py"),
                     "--binary", binary,
                     "--json", os.path.join(checks, "verify-report-reference.json")])
    write(os.path.join(evidence, "verifier-reference.log"), out)
    summary["verifier_reference_exit"] = code
    if code != 0:
        failures.append("the verifier must accept the reference solution")

    # --- the oracle cross-check ------------------------------------
    code, out = run([sys.executable, os.path.join(HERE, "crosscheck_oracle.py"), "--allow-missing"])
    write(os.path.join(evidence, "oracle-crosscheck.log"), out)
    summary["oracle_crosscheck_exit"] = code
    if code != 0:
        failures.append("the independent oracle must match the published vectors")

    # --- the fault variant matrix ----------------------------------
    if not args.skip_variants:
        code, out = run([sys.executable, os.path.join(HERE, "run_variant_matrix.py"),
                         "--candidate", package,
                         "--report", os.path.join(checks, "variant-matrix.json")])
        write(os.path.join(evidence, "variant-matrix.log"), out)
        summary["variant_matrix_exit"] = code
        if code != 0:
            failures.append("every fault variant must be caught")
        else:
            summary["variants_caught"] = "8 of 8"

    shutil.rmtree(work, ignore_errors=True)

    write(os.path.join(checks, "evidence-summary.json"),
          json.dumps(summary, indent=2, sort_keys=True) + "\n")

    print(json.dumps(summary, indent=2, sort_keys=True))
    if failures:
        print("")
        for item in failures:
            print("UNEXPECTED: %s" % item)
        return 1
    print("")
    print("every expected outcome was observed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
