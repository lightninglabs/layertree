#!/usr/bin/env python3
"""Compile the P models and check every test case's outcome.

A tc* test must survive every schedule. A fail* test has one rule removed and
must break the assertion named for it here: any other failure, or none, means
that the model does not test the rule. A test case that is not listed, or a
listed one that is missing, is an error.

Needs the P tool (dotnet tool install --global P). Run: python3 formal/p/check.py
[--schedules N] [test case ...]
"""
import argparse
import glob
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))

EXPECT = {
    # Time.p: 15 and 27. The sequence rule is not what keeps the latest state
    # final, so removing it alone must not break anything here.
    "tcTimeSafe": None,
    "tcTimeNoSequence": None,
    "failTimeNoHeightOnly": r"HTLC accepted at \d+ with cltv \d+ timed out",
    "failTimeNoFinalCheck": r"state \d+ cannot be broadcast",
    "failTimeNoStateRules": r"state \d+ cannot be broadcast",
    # Signing.p: 33.
    "tcSigningSafe": None,
    "failSigningLate": r"nonce \d+ signed sessions \d+ and \d+",
    "failSigningMemory": r"nonce \d+ signed sessions \d+ and \d+",
    # Tower.p: 23.
    "tcTowerSafe": None,
    "failTowerNoOptions": r"the tower cannot exit: unknown taptree",
    "failTowerOneStep": r"the tower cannot exit: stale path",
    "failTowerNoDetach": r"the tower cannot exit: wrong outpoint",
    # Pin.p: 24.
    "tcPinSafe": None,
    "tcPinReplaced": None,
    "failPinBetaZero": r"\d+ admitted exits unconfirmed",
    "failPinShortDelta": r"\d+ admitted exits unconfirmed",
    "failPinPoor": r"\d+ admitted exits unconfirmed",
    # Sighash.p: 28.
    "tcSighashSafe": None,
    "failSighashCurrentOnly": r"claim of \d+ accepted over other inputs",
    # Anchor.p: 29.
    "tcAnchorSafe": None,
    "failAnchorNoDustCap": r"\d+ of \d+ left to anyone",
    "failAnchorNoAnchorCap": r"\d+ of \d+ left to anyone",
}


def run(args, cwd):
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--schedules", type=int, default=20_000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("tests", nargs="*")
    args = ap.parse_args()
    if not shutil.which("p"):
        sys.exit("the P tool is not on PATH (dotnet tool install --global P)")

    declared = set()
    for path in glob.glob(os.path.join(HERE, "src", "*.p")):
        with open(path) as f:
            declared |= set(re.findall(r"^test (\w+)", f.read(), re.M))
    if declared != set(EXPECT):
        sys.exit(f"test cases and expectations differ: {sorted(declared ^ set(EXPECT))}")

    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "p")
        shutil.copytree(HERE, work, ignore=shutil.ignore_patterns("PGenerated", "PCheckerOutput"))
        out = run(["p", "compile"], work)
        if out.returncode != 0 or "Compilation succeeded" not in out.stdout:
            sys.exit(out.stdout + out.stderr)
        for name in args.tests or EXPECT:
            want = EXPECT[name]
            logs = os.path.join(work, "PCheckerOutput")
            shutil.rmtree(logs, ignore_errors=True)
            out = run(["p", "check", "-tc", name, "-s", str(args.schedules), "--seed", str(args.seed)], work)
            bugs = re.search(r"Found (\d+) bug", out.stdout)
            explored = re.search(r"Explored (\d+) schedule", out.stdout)
            if not bugs or not explored:
                print(f"FAIL {name}: the checker did not finish\n{out.stdout[-2000:]}{out.stderr[-500:]}")
                failures += 1
                continue
            errors = []
            for path in glob.glob(os.path.join(logs, "**", "*.txt"), recursive=True):
                with open(path) as f:
                    errors += re.findall(r"<ErrorLog> (.*)", f.read())
            error = errors[0] if errors else ""
            if want is None:
                ok = bugs.group(1) == "0" and int(explored.group(1)) >= args.schedules
            else:
                ok = bugs.group(1) != "0" and re.search(want, error) is not None
            failures += not ok
            print(f"{'ok  ' if ok else 'FAIL'} {name}: {explored.group(1)} schedules"
                  + (f", {error}" if error else ""))
    print(f"{len(args.tests or EXPECT)} test cases, {failures} unexpected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
