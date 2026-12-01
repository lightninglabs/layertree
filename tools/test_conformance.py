"""Reference code and simulator against independent statements of the rules.

Each check compares an implementation with something that does not share its
code: the rule as formal/LayerTree/Script.lean or Voucher.lean states it, a
compiled script, or a brute-force search.

  pos_ok           Script.posOk_iff (4.5)
  reclaim branch   Script.branch, run as compiled scripts in four tiers (7.9 rule 8)
  apply_claim      Voucher.full_drain_same_slot and claimedSource (7.5)
  PAD8, fee floor  exact boundaries (10.6, spec/fee-analysis.md)
  opcodes          edge semantics pinned in spec 4.3, and the key-tweak cases
                   no real hash reaches, with the hash mocked (6.1)
  hash types       spec/sighash-types.json, which txn/sighash_types_test.go
                   recomputes with btcd (7.2, 10.7)

Run: python3 tools/test_conformance.py [--write]
--write rewrites spec/sighash-types.json; without it the file must match.
"""
import itertools
import json
import os
import random
import sys
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import fee_analysis as FA  # noqa: E402
import layertree_mid as M  # noqa: E402
import layertree_ref as lt  # noqa: E402
import test_ccv as TC  # noqa: E402
import test_mid as TM  # noqa: E402
import test_scripts as TS  # noqa: E402
from script_sim import (Interp, ScriptError, TxContext, assemble, pubkey_x,  # noqa: E402
                        schnorr_sign)
from test_scripts import check, expect_fail, sk  # noqa: E402

VECTORS = os.path.join(HERE, "..", "spec", "sighash-types.json")


def run(tokens, mode="c2", ctx=None, stack=()):
    ctx = ctx or TxContext([(1, b"\x51")], [(1, b"\x51")])
    it = Interp(ctx, mode=mode)
    it.run(assemble(tokens, mode), list(stack))
    return it


def accepts(fn):
    try:
        fn()
        return True
    except ScriptError:
        return False


# ------------------------------------------------------------- pos_ok (25) --
def test_pos_ok():
    """Every value around every edge of the rule, at every depth, with the
    hash mocked so the edges can be reached."""
    edges = {0, 1, 0xffffffff}
    for bit in (7, 8, 15, 16, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31):
        edges |= {(1 << bit) + d for d in (-2, -1, 0, 1, 2)}
    leaf = TM.mk_leaf("pos", 1_000)
    for n in sorted(edges):
        le = n.to_bytes(4, "little")
        with mock.patch.object(lt, "tagged_hash", return_value=le + bytes(28)):
            got = [d for d in range(20, 35) if M.pos_ok(leaf, d)]
        want = [d for d in range(20, 32) if n < 1 << d and M.scriptnum(n) == le]
        check(got == want, f"pos_ok({n:#x}): depths {got}, want {want}")


# ---------------------------------------------- reclaim-form branches (34) --
def branch(even, old, new, final):
    """Script.branch, in its order of tests. It never looks at the lock time."""
    if new is None or new.serialize()[8:] != old.serialize()[8:]:
        return "reclaim"
    if old.amount <= new.amount:
        return "reclaim" if old.seq == final else "increase"
    return "transfer" if even else "reclaim"


def test_reclaim_branches():
    """Every kind of change to a pending leaf, on both sides of a pair, before
    and after its deadline, run through REWRITE_R_1 in each tier."""
    T = 700_000
    tiers = {
        "FULL": (lambda: TS.PendingWorld(4, rewrite_x=False), TS.ls.SEQ_FINAL,
                 lambda pw, old, new, lock, due: TS._pending_rewrite(
                     pw, "REWRITE_R_1", 2, 1, old, new, locktime=lock)),
        "MID": (lambda: TM.PendingMidWorld(4, rewrite_x=False), M.SEQ_FINAL,
                lambda pw, old, new, lock, due: TM._pending_rewrite_mid(
                    pw, "REWRITE_R_1", 2, 1, old, new, locktime=lock, reclaim=due)),
        "CCV": (lambda: TC.PendingWorldCCV(4, "c2", rewrite_x=False), TS.ls.SEQ_FINAL,
                lambda pw, old, new, lock, due: TC._pending_rewrite_ccv(
                    pw, "REWRITE_R_1", 2, 1, old, new, locktime=lock)),
        "CCV0": (lambda: TC.PendingWorldCCV(4, "c0", rewrite_x=False), M.SEQ_FINAL,
                 lambda pw, old, new, lock, due: TC._pending_rewrite_ccv(
                     pw, "REWRITE_R_1", 2, 1, old, new, locktime=lock)),
    }
    for tier, (make, final, rewrite) in tiers.items():
        pw = make()
        seen = set()
        for even, seq, lock in itertools.product((True, False), (0, final), (T - 1, T)):
            p = 0 if even else 1
            P, L = pw.pending(20_000, T, seq=seq), pw.landing(10_000)
            old = {p: P, 1 - p: L}
            other = P.with_amount_seq(13_000, seq)
            other.nonce += 1
            raised = L.with_amount_seq(17_000, L.seq)
            for label, new_p, new_l in (
                    ("increase", P.with_amount_seq(21_000, seq), L),
                    ("absorbed decrease", P.with_amount_seq(13_000, seq), raised),
                    ("bare decrease", P.with_amount_seq(13_000, seq), L),
                    ("another body", other, L),
                    ("full drain", None, L)):
                # The sibling's own rule: only an absorbed decrease pairs
                # with a raise, and a raise alone is always allowed (rule 3).
                took = branch(even, P, new_p, final)
                want = {"increase": True, "transfer": new_l is raised, "reclaim": lock >= T}[took]
                due = (p,) if took == "reclaim" else ()
                got = accepts(lambda: rewrite(pw, old, {p: new_p, 1 - p: new_l}, lock, due))
                seen.add((took, want))
                check(got == want, f"{tier} REWRITE_R_1 {'even' if even else 'odd'} seq={seq:#x} lock={lock} "
                                   f"{label}: took {took}, accepted={got}, want {want}")
        check(len(seen) == 5, f"{tier}: every branch both accepts and, where it can, rejects: {sorted(seen)}")


# -------------------------------------------------------- apply_claim (35) --
def test_apply_claim():
    """apply_claim against a model of 7.5 rules 2, 3 and 5 on a plain dict,
    over every pair of slots, including the same one."""
    rng = random.Random(35)
    applied = refused = same_slot = 0
    for _ in range(4_000):
        tree = lt.Tree(2)
        for pos in range(4):
            if rng.random() < 0.6:
                tree.leaves[pos] = lt.Leaf(rng.randint(330, 2_000), b"\x01" * 32, bytes([pos + 2]) * 32,
                                           b"\x09" * 32, 500, pos, rng.randint(0, 9))
        if not tree.leaves:
            continue
        s, c = rng.choice(sorted(tree.leaves)), rng.randrange(4)
        src = tree.leaves[s]
        amount = rng.choice((src.amount, src.amount, src.amount - 1, 330, src.amount + 1))
        claim = lt.Leaf(amount, b"\x05" * 32, b"\x06" * 32,
                        rng.choice((src.evictor_key, src.evictor_key, b"\x08" * 32)),
                        src.evict_after + rng.choice((-1, 0, 0, 1)), 77, rng.randint(0, 9))
        # Step 1, then step 2 against the state step 1 leaves.
        after = dict(tree.leaves)
        if amount == src.amount:
            del after[s]
        elif amount < src.amount:
            after[s] = src.with_amount_seq(src.amount - amount, src.seq + 1)
        ok = (amount <= src.amount and claim.evictor_key == src.evictor_key and
              claim.evict_after <= src.evict_after and c not in after)
        after[c] = claim
        try:
            lt.apply_claim(tree, s, c, claim)
            done = True
        except AssertionError:
            done = False
        same = done == ok
        if ok and done:
            want = lt.Tree(2); want.leaves = after
            def flat(leaves):                     # Leaf compares by identity
                return {pos: leaf.serialize() for pos, leaf in leaves.items()}
            same = flat(tree.leaves) == flat(after) and tree.root() == want.root()
            same_slot += s == c
        applied += ok
        refused += not ok
        if not same:
            check(False, f"apply_claim({s} -> {c}, {amount} of {src.amount}): done={done}, want {ok}")
    check(applied > 500 and refused > 500 and same_slot > 50,
          f"apply_claim coverage: {applied} applied, {refused} refused, {same_slot} into their own slot")


# ------------------------------------------------- PAD8 and fee floor (34) --
def test_numeric_boundaries():
    two64 = 1 << 64
    for n, size, last in ((0, 9, 1), (two64 - 1, 9, 1), (two64, 9, 2), (255 * two64 - 1, 9, 255),
                          (255 * two64, 10, 1), (255 * two64 + 1, 10, 1)):
        enc = n.to_bytes((n.bit_length() + 7) // 8, "little")
        pad = two64.to_bytes(9, "little")
        out = (n + two64).to_bytes(((n + two64).bit_length() + 7) // 8, "little")
        check(len(out) == size and out[-1] == last, f"PAD8({n:#x}) is {len(out)} bytes ending {out[-1]:#x}")
        run([pad, "OP_ADD", out, "OP_EQUAL"], stack=[enc])
        if n >= two64:
            check(out != lt.enc64(n % two64), f"PAD8({n:#x}) is not enc64 of the low 64 bits")
    for fee, spend, endo, dust in itertools.product((0, 1, 329, 330, 331, 1_000), (0, 57, 400), (False, True),
                                                    (330, 546)):
        def worth(leaf):
            payout = leaf - fee if endo else leaf
            return payout >= dust and leaf - fee - spend > 0
        want = next(a for a in range(1, 10_000) if worth(a))
        got = FA.min_economical_leaf(fee, spend, endo, dust)
        check(got == want, f"min_economical_leaf({fee}, {spend}, {endo}, {dust}) = {got}, want {want}")


# ------------------------------------------------------------ opcodes (36) --
def test_opcode_edges():
    """The semantics spec 4.3 pins, stated without slices."""
    data = bytes(range(1, 6))
    for n in range(8):
        left = bytes(data[i] for i in range(5) if i < n)
        right = bytes(data[i] for i in range(5) if i >= 5 - n)
        run([data, n, "OP_LEFT", left, "OP_EQUAL"])
        run([data, n, "OP_RIGHT", right, "OP_EQUAL"])
        for k in range(8):
            mid = bytes(data[i] for i in range(5) if n <= i < n + k)
            run([data, n, k, "OP_SUBSTR", mid, "OP_EQUAL"])
    check(True, "OP_LEFT, OP_RIGHT and OP_SUBSTR clamp at both ends (4.3)")
    for op in ("OP_PICK", "OP_ROLL"):
        drop = ["OP_2DROP"] if op == "OP_PICK" else ["OP_DROP"]
        run([b"\xaa", b"\xbb", 1, op, b"\xaa", "OP_EQUALVERIFY"] + drop + [1], "c0")
        for n in (-1, -2, 2, 3):
            # -1 and -2 index from the wrong end of a Python list. The rest
            # of the script accepts what they would have found.
            found = {-1: b"\xaa", -2: b"\xbb"}.get(n, b"\xaa")
            expect_fail(lambda: run([b"\xaa", b"\xbb", n, op, found, "OP_EQUALVERIFY"] + drop + [1], "c0"),
                        f"{op} with index {n} of 2")


def test_key_tweak_edges():
    """The scalars no SHA-256 output is known to reach (6.1). The key has a
    known discrete logarithm, so one tweak takes it to infinity."""
    secret = 12345
    point = lt.point_mul(lt.G, secret)
    key = lt.xonly(point)
    d = secret if point[1] % 2 == 0 else lt.N - secret
    cases = ((0, True, "0"), (1, True, "1"), (lt.N - 1, True, "n - 1"), (lt.N, False, "n"),
             (2 ** 256 - 1, False, "2^256 - 1"), (lt.N - d, False, "the key's negation"))
    for t, ok, label in cases:
        tweak = t.to_bytes(32, "big")
        want = key
        if ok and t:
            want = lt.xonly(lt.point_add(lt.lift_x(int.from_bytes(key, "big")), lt.point_mul(lt.G, t)))
        got = accepts(lambda: run([tweak, key, "OP_TWEAKADD", want, "OP_EQUAL"], "c0"))
        check(got == ok, f"OP_TWEAKADD by {label}: accepted={got}, want {ok}")

        # The same scalar as each of OP_CHECKCONTRACTVERIFY's two tweaks.
        spk = b"\x51\x20" + want
        for which, data, taptree, name in (("data", b"\x01" * 32, b"", "sha256"),
                                           ("tap", b"", b"\x02" * 32, "tagged_hash")):
            ctx = TxContext([(1_000, spk)], [(1_000, spk)], internal_key=key, taptree_root=bytes(32))
            script = [data, 0, key, taptree, b"\x81", "OP_CHECKCONTRACTVERIFY", "OP_1"]
            with mock.patch.object(lt, name, return_value=tweak):
                got = accepts(lambda: run(script, "c0", ctx))
            check(got == ok, f"CCV {which} tweak of {label}: accepted={got}, want {ok}")


# --------------------------------------------------------- hash types (26) --
HASH_TYPES = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)


def sighash_vectors():
    out = []
    for n_in, n_out, index, locktime in ((1, 1, 0, 0), (2, 3, 0, 800_000), (3, 3, 2, 500_000_001)):
        ctx = TxContext(
            [(1_000 + i, bytes([0x51, 0x20]) + bytes([i + 1]) * 32) for i in range(n_in)],
            [(700 + i, bytes([0x00, 0x14]) + bytes([i + 9]) * 20) for i in range(n_out)],
            locktime=locktime, input_index=index, sequences=[0xfffffffd - i for i in range(n_in)],
            tapleaf_hash=lt.sha256(b"leaf"))
        out.append({
            "version": ctx.version, "locktime": locktime, "index": index,
            "tapleaf_hash": ctx.tapleaf_hash.hex(),
            "inputs": [{"txid": t.hex(), "vout": v, "sequence": s, "amount": a, "spk": p.hex()}
                       for (t, v), s, (a, p) in zip(ctx.prevouts, ctx.sequences, ctx.inputs)],
            "outputs": [{"amount": a, "spk": p.hex()} for a, p in ctx.outputs],
            "sighash": {f"{ht:02x}": ctx.sighash(ht).hex() for ht in HASH_TYPES},
        })
    return out


def test_hash_types(write):
    vectors = sighash_vectors()
    if write:
        with open(VECTORS, "w") as f:
            json.dump(vectors, f, indent=2)
            f.write("\n")
    with open(VECTORS) as f:
        check(json.load(f) == vectors, "spec/sighash-types.json is up to date (run with --write)")

    # Which hash types the interpreter takes, and that each covers exactly
    # the outputs Script.committed says it does.
    secret = sk("signer")
    script = [pubkey_x(secret), "OP_CHECKSIG"]
    outs = [(700, b"\x51\x20" + b"\x01" * 32), (800, b"\x51\x20" + b"\x02" * 32)]

    def ctx_with(changed=None):
        o = list(outs)
        if changed is not None:
            o[changed] = (o[changed][0] - 1, o[changed][1])
        return TxContext([(2_000, b"\x51\x20" + b"\x03" * 32)], o)

    for ht in range(256):
        valid = ht in HASH_TYPES and ht != 0
        if not valid:
            sig = schnorr_sign(ctx_with().sighash(), secret) + bytes([ht])
            expect_fail(lambda: run(script, "c0", ctx_with(), [sig]), f"65-byte signature with hash type {ht:#04x}")
            continue
        sig = schnorr_sign(ctx_with().sighash(ht), secret) + bytes([ht])
        run(script, "c0", ctx_with(), [sig])
        covered = {1: {0, 1}, 2: set(), 3: {0}}[ht & 3]
        for out in (0, 1):
            got = not accepts(lambda: run(script, "c0", ctx_with(out), [sig]))
            check(got == (out in covered), f"hash type {ht:#04x} covers output {out}: {got}")
    sig = schnorr_sign(ctx_with().sighash(), secret)
    for out in (0, 1):
        check(not accepts(lambda: run(script, "c0", ctx_with(out), [sig])),
              f"a 64-byte signature covers output {out}")


def main():
    test_pos_ok()
    test_reclaim_branches()
    test_apply_claim()
    test_numeric_boundaries()
    test_opcode_edges()
    test_key_tweak_edges()
    test_hash_types("--write" in sys.argv[1:])
    print(f"{TS.CHECKS} checks, {TS.FAILS} failures")
    return 1 if TS.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
