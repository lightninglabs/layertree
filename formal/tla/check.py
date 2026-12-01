#!/usr/bin/env python3
"""Run TLC on every configuration and check its outcome.

A configuration that should hold must be explored completely, and reach
exactly the number of states recorded here: a change that cuts off behaviour
would otherwise pass by having less to check. One with a rule removed must
violate the invariant named for it. One worker, so a counterexample is a
shortest one.

Needs Java 11 or later and tla2tools.jar v1.7.4 (TLA2TOOLS names the jar, by
default ~/tools/tla2tools.jar; JAVA the java binary).
Run: python3 formal/tla/check.py [configuration ...]
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
JAR = os.environ.get("TLA2TOOLS", os.path.expanduser("~/tools/tla2tools.jar"))
JAVA = os.environ.get("JAVA", "java")


def merge(design, carves, writes, attacker, topups=0, rotate=False, p0=4):
    return "MergeReplay", ("TypeOK", "Conserved", "OperatorSafe", "RecipientSafe"), {
        "Design": f'"{design}"', "Carves": carves, "Writes": f'"{writes}"',
        "Attacker": f'"{attacker}"', "TopUps": topups, "Rotate": rotate, "P0": p0}


def chan(no_wrap=True, open_at_zero=True, fresh=True, rotate=True):
    return "ChanIdentity", ("TypeOK", "UniqueChanId"), {
        "Nonces": "{1, 2}", "PChans": "{1, 2}", "Capacities": "{1, 2}", "MaxEpoch": 2,
        "NoWrap": no_wrap, "OpenAtZero": open_at_zero, "FreshOpen": fresh, "RotateOnMove": rotate}


def floor(invariants=("OperatorSafe", "RecipientSafe"), rule1=True, rule2=True, replace=True, quiet=True,
          from_final=True, reorgs=0):
    return "FloorRule", invariants, {
        "NoRaiseAfterSign": rule1, "NoSignAfterRaise": rule2, "Replace": replace, "Quiet": quiet,
        "FromFinal": from_final, "Reorgs": reorgs}


# The state constraint a model is explored under.
CONSTRAINT = {"FloorRule": "Bound"}

# name -> (model, expected): a state count if it holds, else the invariant
# that breaks.
CONFIGS = {
    # 19: the rule up to 0.16.0, and what a ledger of L's seq would add.
    # Without carves, only that ledger is enough. With them, the recipient needs no operator signature and it is not.
    "target-no-check": (merge("target", False, "none", "recipient"), "OperatorSafe"),
    "target-decrease-check": (merge("target", False, "decrease", "recipient"), "OperatorSafe"),
    "target-ledger": (merge("target", False, "ledger", "recipient"), 30),
    "target-ledger-carves": (merge("target", True, "ledger", "recipient"), "OperatorSafe"),
    # Advancing P's seq on each merge protects neither party.
    "target-seq-recipient": (merge("target-seq", True, "ledger", "recipient"), "OperatorSafe"),
    "target-seq-operator": (merge("target-seq", True, "ledger", "operator"), "RecipientSafe"),
    # A level on the source, with no check on any write of L.
    "source-recipient": (merge("source", True, "none", "recipient"), 63),
    "source-operator": (merge("source", True, "none", "operator"), 4),
    # The same without body(L) in the message, and both with a P that the
    # newest voucher empties, whose slot the recipient can refill.
    "source-any-recipient": (merge("source-any", True, "none", "recipient"), 63),
    "source-any-operator": (merge("source-any", True, "none", "operator"), 4),
    "source-drain-recipient": (merge("source", True, "none", "recipient", p0=2), 138),
    "source-any-drain-recipient": (merge("source-any", True, "none", "recipient", p0=2), 138),
    "source-any-drain-operator": (merge("source-any", True, "none", "operator", p0=2), 3),
    # Its cost: P may not be topped up while a voucher names its body.
    "source-topup": (merge("source", True, "none", "recipient", 1), "OperatorSafe"),
    "source-rotate-recipient": (merge("source", True, "none", "recipient", 2, True), 189),
    "source-rotate-operator": (merge("source", True, "none", "operator", 1, True), "RecipientSafe"),
    # 19: co-signed writes of P that confirm late, compete or are reorged
    # away (9.5, 9.6.3). Rule 2 of 9.5 is not needed while writes are quiet;
    # the ledger keeps it because it can enforce it without the chain.
    "floor": (floor(), 9280),
    "floor-reorg-1": (floor(reorgs=1), 7646),
    "floor-reorg-2": (floor(reorgs=2), 7222),
    "floor-no-rule-2": (floor(rule2=False, reorgs=1), 21172),
    "floor-no-rule-1": (floor(rule1=False), "OperatorSafe"),
    "floor-no-replacement": (floor(replace=False), "RecipientSafe"),
    "floor-not-quiet-operator": (floor(("OperatorSafe",), quiet=False), "OperatorSafe"),
    "floor-not-quiet-recipient": (floor(("RecipientSafe",), quiet=False), "RecipientSafe"),
    "floor-not-final": (floor(from_final=False, reorgs=1), "OperatorSafe"),
    # 30: each rule of Appendix C that keeps chan_id unique. Opening at
    # epoch 0 is not one of them, given the other three.
    "chan": (chan(), 36569),
    "chan-any-opening-epoch": (chan(open_at_zero=False), 136665),
    "chan-wraps": (chan(no_wrap=False), "UniqueChanId"),
    "chan-reused-identity": (chan(fresh=False), "UniqueChanId"),
    "chan-move-keeps-epoch": (chan(rotate=False), "UniqueChanId"),
}


def check(name, work):
    (module, invariants, constants), want = CONFIGS[name]
    cfg = os.path.join(work, f"{name}.cfg")
    with open(cfg, "w") as f:
        f.write("SPECIFICATION Spec\nCHECK_DEADLOCK FALSE\n")
        if module in CONSTRAINT:
            f.write(f"CONSTRAINT {CONSTRAINT[module]}\n")
        f.write("INVARIANTS " + " ".join(invariants) + "\nCONSTANTS\n")
        for key, value in constants.items():
            f.write(f"  {key} = {str(value).upper() if isinstance(value, bool) else value}\n")
    out = subprocess.run(
        [JAVA, "-XX:+UseParallelGC", "-cp", JAR, "tlc2.TLC", "-workers", "1", "-metadir",
         os.path.join(work, f"meta-{name}"), "-config", cfg, f"{module}.tla"],
        cwd=work, capture_output=True, text=True).stdout
    broken = re.search(r"Invariant (\w+) is violated", out)
    states = re.search(r"([\d,]+) distinct states found, 0 states left on queue", out)
    if isinstance(want, int):
        got = states and int(states.group(1).replace(",", ""))
        ok = "No error has been found" in out and got == want
        result = f"{got} states, complete" if ok else f"want {want} states and no error"
    else:
        ok = broken is not None and broken.group(1) == want
        result = f"{want} breaks in {len(re.findall(r'^State [0-9]+:', out, re.M)) - 1} steps" if ok \
            else f"want {want} to break"
    print(f"{'ok  ' if ok else 'FAIL'} {name}: {result}")
    if not ok:
        print(out[-1500:])
    return ok


def main():
    if not os.path.exists(JAR):
        sys.exit(f"no TLC at {JAR} (set TLA2TOOLS)")
    names = sys.argv[1:] or list(CONFIGS)
    with tempfile.TemporaryDirectory() as work:
        for name in os.listdir(HERE):
            if name.endswith(".tla"):
                shutil.copy(os.path.join(HERE, name), work)
        failures = sum(not check(name, work) for name in names)
    print(f"{len(names)} configurations, {failures} unexpected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
