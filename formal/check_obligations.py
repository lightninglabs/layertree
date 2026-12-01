#!/usr/bin/env python3
"""Check formal/obligations.json against formal/README.md and the tree.

Every gap in the README's two gap sections has one entry, and every entry one
gap. An entry says who enforces the rule (`enforced_by`), who loses if it is
broken (`harmed`), the evidence and, where a risk is taken, why
(`accepted_risk`).

* All evidence must exist: a Lean theorem in the axiom audit, a Python file or
  function, a Go test, a TLA+ configuration or a P test case.
* If someone who loses is not among those who enforce the rule, the entry needs
  executable evidence (anything but Lean) or an accepted risk. A theorem cannot
  stand in: these are the assumptions the theorems make.

It checks that the evidence exists, not that it covers the rule. That is a
reviewer's job. Run: python3 formal/check_obligations.py
"""
import ast
import glob
import importlib.util
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SECTIONS = ("## What is not modelled, and why", "## Where the model is weaker than the spec")
PARTIES = {"script", "creator", "operator", "owner", "member", "issuer", "recipient",
           "channel party", "tower", "holder", "tooling", "nobody"}
KEYS = {"gap", "rule", "enforced_by", "harmed", "evidence", "accepted_risk"}


def read(*path):
    with open(os.path.join(*path)) as f:
        return f.read()


def gaps(text):
    """The bold titles of the two gap sections' bullets, on one line each."""
    out = []
    for section in SECTIONS:
        start = text.index(section + "\n")
        end = text.index("\n## ", start + 1)
        titles = re.findall(r"^\* \*\*(.+?)\.\*\*", text[start:end], re.M | re.S)
        # A bullet with no bold title would be a gap this check cannot see.
        if len(titles) != len(re.findall(r"^\* ", text[start:end], re.M)):
            raise SystemExit(f"FAIL: a bullet under {section!r} is not written as '* **Title.** ...'")
        out += [" ".join(t.split()) for t in titles]
    return out


def table(path, name):
    """A module-level dict of a checker script, read without running main."""
    spec = importlib.util.spec_from_file_location("checker", os.path.join(HERE, path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return set(getattr(mod, name))


def python_exists(ref):
    path, _, func = ref.partition("::")
    full = os.path.join(ROOT, path)
    if not os.path.isfile(full):
        return False
    return not func or any(isinstance(n, ast.FunctionDef) and n.name == func
                           for n in ast.parse(read(full)).body)


def evidence_kinds():
    go = set()
    for path in glob.glob(os.path.join(ROOT, "*", "*_test.go")):
        go |= set(re.findall(r"^func ((?:Test|Fuzz)\w+)\(", read(path), re.M))
    lean = set(re.findall(r"^#print axioms (\S+)", read(HERE, "LayerTree", "Axioms.lean"), re.M))
    return {"lean": lean.__contains__, "python": python_exists, "go": go.__contains__,
            "tla": table("tla/check.py", "CONFIGS").__contains__,
            "p": table("p/check.py", "EXPECT").__contains__}


def check(entries, readme, kinds):
    """The problems found, as a list of lines."""
    problems = []
    titles, named = gaps(readme), [e.get("gap") for e in entries]
    for t in titles:
        if named.count(t) != 1:
            problems.append(f"README gap {t!r} has {named.count(t)} entries, want 1")
    problems += [f"entry {n!r} names no README gap" for n in named if n not in titles]
    for e in entries:
        gap = e.get("gap")
        if set(e) - KEYS or KEYS - {"accepted_risk"} - set(e) or not e.get("rule"):
            problems.append(f"{gap}: wrong or missing fields")
            continue
        enforced, harmed = set(e["enforced_by"]), set(e["harmed"])
        if not enforced or not harmed or (enforced | harmed) - PARTIES:
            problems.append(f"{gap}: enforced_by and harmed must name known parties")
        executable = False
        for ref in e["evidence"]:
            kind, _, name = ref.partition(":")
            if kind not in kinds or not kinds[kind](name):
                problems.append(f"{gap}: no such evidence: {ref}")
            elif kind != "lean":
                executable = True
        if harmed - enforced - {"nobody"} and not executable and not e.get("accepted_risk"):
            problems.append(f"{gap}: {sorted(harmed - enforced)} can lose by a rule others enforce, "
                            "with no executable evidence and no accepted risk")
    return problems


def selftest(entries, readme, kinds):
    """Each rule of check() must catch the mistake it is there for."""
    import copy

    def broken(change, text=readme):
        e = copy.deepcopy(entries)
        change(e)
        return bool(check(e, text, kinds))

    def unsupported(e):
        e[0].update(enforced_by=["operator"], harmed=["member"], evidence=["lean:payable"])
        e[0].pop("accepted_risk", None)

    cases = {
        "a missing entry": broken(lambda e: e.pop()),
        "a repeated entry": broken(lambda e: e.append(e[0])),
        "an entry for no gap": broken(lambda e: e[0].update(gap="none")),
        "a gap with no entry": broken(lambda e: None, readme.replace(
            SECTIONS[1] + "\n", SECTIONS[1] + "\n\n* **A new gap.** Text.\n")),
        "evidence that does not exist": broken(lambda e: e[0]["evidence"].append("go:TestNothing")),
        "an unknown party": broken(lambda e: e[0].update(harmed=["someone"])),
        "only a theorem for someone else's loss": broken(unsupported),
    }
    return [f"the checker does not catch {name}" for name, caught in cases.items() if not caught]


def main():
    entries = json.loads(read(HERE, "obligations.json"))
    readme, kinds = read(HERE, "README.md"), evidence_kinds()
    problems = check(entries, readme, kinds)
    if not problems:
        problems = selftest(entries, readme, kinds)
    for p in problems:
        print("FAIL:", p)
    risks = sum(bool(e.get("accepted_risk")) for e in entries)
    print(f"{len(entries)} obligations, {risks} with an accepted risk, {len(problems)} problems")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
