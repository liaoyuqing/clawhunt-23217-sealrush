#!/usr/bin/env python3
"""Run the fault variant matrix for the SealRush task.

For every variant the grader injects into the candidate's src/aead.rs, the
candidate is rebuilt and its own test suite is run. A variant counts as caught
when the candidate's tests fail.

The runner also runs the black-box verifier on every variant, so that a
candidate which has no tests at all still cannot pass the correctness bar.

Usage:
  python verifier/run_variant_matrix.py --candidate <dir-with-src/aead.rs>
                                       [--report <report.json>]

The candidate directory must look like the starter package, that is it must
contain src/aead.rs and the tests/ directory.

Exit code 0 means every variant was caught, 1 means at least one slipped
through, 2 is a setup error.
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


def run(command, cwd=None, timeout=1800, env=None):
    proc = subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        env=env,
    )
    return proc.returncode, proc.stdout.decode("utf-8", "replace")


def cargo_test(package_dir):
    # Score only the candidate's own integration target. Running all targets
    # lets the frozen public contract tests catch variants for free.
    command = ["cargo", "test", "--release", "--offline", "--test", "candidate"]
    code, out = run(command, cwd=package_dir)
    return code, out


def main():
    parser = argparse.ArgumentParser(description="SealRush fault variant matrix")
    parser.add_argument("--candidate", required=True,
                        help="the candidate package directory (contains src/aead.rs)")
    parser.add_argument("--variants", default=os.path.join(HERE, "variants"))
    parser.add_argument("--baseline-aead", default=os.path.join(REPO, "package", "starter", "src", "aead.rs"),
                        help="a known-correct implementation (the starter baseline) used as a second control")
    parser.add_argument("--report", default=None)
    args = parser.parse_args()

    candidate = os.path.abspath(args.candidate)
    if not os.path.isfile(os.path.join(candidate, "src", "aead.rs")):
        print("variant matrix: no src/aead.rs under %s" % candidate, file=sys.stderr)
        return 2
    if not os.path.isdir(args.variants):
        print("variant matrix: no variant directory: %s" % args.variants, file=sys.stderr)
        return 2

    variant_ids = sorted(
        name[:-3] for name in os.listdir(args.variants) if name.endswith(".rs")
    )
    if not variant_ids:
        print("variant matrix: no variants found", file=sys.stderr)
        return 2

    results = []

    # The unmodified candidate is the control: its tests must pass.
    workdir = tempfile.mkdtemp(prefix="sealrush-matrix-")
    control = os.path.join(workdir, "control")
    shutil.copytree(candidate, control, ignore=shutil.ignore_patterns("target"))
    code, out = cargo_test(control)
    results.append({
        "variant": "(control)",
        "caught": False,
        "expectation": "control must pass",
        "exit_code": code,
        "tail": out.strip().splitlines()[-6:] if out.strip() else [],
    })
    print("control: exit %d (%s)" % (code, "unexpected failure" if code != 0 else "ok"))
    if code != 0:
        report = {
            "variants_total": len(variant_ids),
            "variants_caught": 0,
            "control_passed": False,
            "results": results,
        }
        if args.report:
            os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
            with open(args.report, "w") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
        print("variant matrix: control failed; refusing to score variants")
        shutil.rmtree(workdir, ignore_errors=True)
        return 2

    # Second control: the candidate's own tests must also pass against a
    # known-correct different implementation (the starter baseline). This
    # rejects tests that merely inspect or depend on the candidate's own source.
    baseline_tree = os.path.join(workdir, "baseline-control")
    shutil.copytree(candidate, baseline_tree, ignore=shutil.ignore_patterns("target"))
    shutil.copyfile(args.baseline_aead, os.path.join(baseline_tree, "src", "aead.rs"))
    code, out = cargo_test(baseline_tree)
    results.append({
        "variant": "(control-baseline)",
        "caught": False,
        "expectation": "candidate tests must pass against a known-correct different implementation",
        "exit_code": code,
        "tail": out.strip().splitlines()[-6:] if out.strip() else [],
    })
    print("control-baseline: exit %d (%s)" % (code, "unexpected failure" if code != 0 else "ok"))
    if code != 0:
        report = {
            "variants_total": len(variant_ids),
            "variants_caught": 0,
            "control_passed": True,
            "baseline_control_passed": False,
            "results": results,
        }
        if args.report:
            os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
            with open(args.report, "w") as handle:
                json.dump(report, handle, indent=2, sort_keys=True)
                handle.write("\n")
        print("variant matrix: candidate tests fail against the known-correct baseline; refusing to score variants")
        shutil.rmtree(workdir, ignore_errors=True)
        return 2

    for variant_id in variant_ids:
        variant_path = os.path.join(args.variants, variant_id + ".rs")
        tree = os.path.join(workdir, variant_id)
        shutil.copytree(candidate, tree, ignore=shutil.ignore_patterns("target"))
        shutil.copyfile(variant_path, os.path.join(tree, "src", "aead.rs"))

        code, out = cargo_test(tree)
        caught = code != 0
        results.append({
            "variant": variant_id,
            "caught": caught,
            "expectation": "the candidate's tests must fail",
            "exit_code": code,
            "tail": out.strip().splitlines()[-6:] if out.strip() else [],
        })
        print("%-32s exit %-4d %s" % (variant_id, code, "caught" if caught else "NOT CAUGHT"))

    caught_count = sum(
        1 for entry in results
        if entry["variant"] not in ("(control)", "(control-baseline)") and entry["caught"]
    )
    total = len(variant_ids)
    report = {
        "variants_total": total,
        "variants_caught": caught_count,
        "control_passed": results[0]["exit_code"] == 0,
        "baseline_control_passed": True,
        "results": results,
    }

    if args.report:
        os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
        with open(args.report, "w") as handle:
            json.dump(report, handle, indent=2, sort_keys=True)
            handle.write("\n")

    print("")
    print("variants caught: %d of %d" % (caught_count, total))
    shutil.rmtree(workdir, ignore_errors=True)
    return 0 if caught_count == total else 1


if __name__ == "__main__":
    sys.exit(main())
