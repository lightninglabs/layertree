"""Every consent-related option set of every compiler, checked as a *set* of
scripts against spec 7.9 rule 7.

A script can be right on its own and still be unsafe beside another one: the
covenant is the union of the taptree's leaves, so a plain REWRITE_h next to
UPDATE^x, CLAIM^x or CLAIM^hx hands back the authority those remove. The
expected result is worked out here from the options, not read from the
compilers' rewrite_consent property, so a mistake there is caught.

Run: python3 tools/test_options.py. script/options_test.go is the Go half.
"""
import itertools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layertree_ccv as C  # noqa: E402
import layertree_mid as M  # noqa: E402
import layertree_scripts as F  # noqa: E402

OP, TID, RK = b"\x11" * 32, b"\xaa" * 32, b"\x22" * 32
FLAGS = ("update_x", "claim", "claim_h", "claim_x", "claim_hx", "rewrite_x")
DEPTH, HEIGHTS = 3, (0, 1, 2, 3, 4)

COMPILERS = {
    "FULL": lambda **k: F.TreeOptions(OP, TID, **k),
    "MID": lambda **k: M.TreeOptions(OP, TID, **k),
    "CCV": lambda **k: C.CCVTreeOptions(OP, "c2", tree_id=TID, **k),
    "CCV0": lambda **k: C.CCVTreeOptions(OP, "c0", tree_id=TID, **k),
}


def expected_rewrites(flags, reclaim):
    """The REWRITE members 7.9 allows: one per height 1 <= h <= D, with
    consent exactly when some member of the taptree demands it."""
    consent = flags["update_x"] or flags["claim_x"] or flags["claim_hx"] or flags["rewrite_x"]
    tag = ("X" if consent else "") + ("R" if reclaim else "")
    return {f"REWRITE_{tag}_{h}" if tag else f"REWRITE_{h}" for h in HEIGHTS if 1 <= h <= DEPTH}


def violations(compile_set):
    """The option sets whose compiled rewrites differ from 7.9's."""
    bad, n = [], 0
    for vals in itertools.product((False, True), repeat=len(FLAGS)):
        flags = dict(zip(FLAGS, vals))
        for reclaim in (None, RK):
            names = compile_set(flags, reclaim)
            n += 1
            got = {x for x in names if x.startswith("REWRITE_")}
            if got != expected_rewrites(flags, reclaim):
                bad.append((flags, reclaim is not None, sorted(got)))
    return n, bad


def main():
    checks = failures = 0
    for tier, make in COMPILERS.items():
        n, bad = violations(lambda fl, rk: set(
            make(rewrite_heights=HEIGHTS, reclaim_key=rk, **fl).at_depth(DEPTH)))
        checks += n
        failures += len(bad)
        for b in bad[:3]:
            print(f"FAIL {tier}: {b}")

        # The guard removed: choose the form by rewrite_x alone, as the
        # compilers did before. The sweep must notice, or it proves nothing.
        def unguarded(fl, rk):
            forced = dict(fl, update_x=False, claim_x=False, claim_hx=False)
            rewrites = make(rewrite_heights=HEIGHTS, reclaim_key=rk, **forced).at_depth(DEPTH)
            return {x for x in rewrites if x.startswith("REWRITE_")}
        _, caught = violations(unguarded)
        checks += 1
        # Some consent option on, rewrite_x off: 7 of 8 consent settings,
        # times claim, claim_h and the two reclaim settings.
        if len(caught) != 7 * 2 * 2 * 2:
            failures += 1
            print(f"FAIL {tier}: guard removal caught {len(caught)} sets, want 56")
    print(f"{checks} checks, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
