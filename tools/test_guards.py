"""Remove one check from a compiled script and require the attack to work.

formal/LayerTree/Script.lean proves, for each check below, that the rule
follows from it and that without it there is a counterexample. This file is
the other half. It runs the same counterexample, complete and correctly
signed, against two scripts that differ only in that check: the script
without it MUST accept, and the script as compiled MUST reject.

The first half is the part that matters. A negative test can fail for some
other reason (a stale signature, a root that does not match) and go on
failing after the check it names is gone.

| Lean                                  | Check removed here              |
|---------------------------------------|---------------------------------|
| seqStep_unguarded_resets, _decrements | NONNEG on seq_num               |
| join_unguarded_insolvent              | input 0 prologue, CCV and CCV0  |
| Msg.splice                            | OP_SIZE checks in sighash_tail  |
| mergeStep_negative_zero_drains        | NONNEG on the merge level Y     |
| (none: lock times are numbers there)  | NONNEG before each lock time    |

Run: python3 tools/test_guards.py
"""
import os
import sys
from functools import partial
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layertree_ccv as C  # noqa: E402
import layertree_mid as M  # noqa: E402
import layertree_min as N  # noqa: E402
import layertree_ref as lt  # noqa: E402
import layertree_scripts as F  # noqa: E402
import script_sim  # noqa: E402
import test_ccv as TC  # noqa: E402
import test_mid as TM  # noqa: E402
import test_scripts as TS  # noqa: E402
from script_sim import (Interp, ScriptError, SEL_CURR_INPUT, TxContext, assemble,  # noqa: E402
                        pubkey_x, schnorr_sign)
from test_ccv import World, WorldC0  # noqa: E402
from test_mid import carve_of, mk_leaf  # noqa: E402
from test_scripts import P2WPKH, TREE_ID, check, sk  # noqa: E402

DEPTH = 4
OP_PK = pubkey_x(sk("operator"))
PROLOGUE = [SEL_CURR_INPUT, "OP_TX", "OP_0", "OP_NUMEQUALVERIFY"]


def find(toks, pattern):
    return [i for i in range(len(toks) - len(pattern) + 1) if toks[i:i + len(pattern)] == pattern]


def without(toks, pattern, guard):
    """toks with `guard` cut out of its one occurrence inside `pattern`."""
    at = find(toks, pattern)
    assert len(at) == 1, f"guard site found {len(at)} times"
    inner = find(pattern, guard)
    assert len(inner) == 1
    i = at[0] + inner[0]
    return toks[:i] + toks[i + len(guard):]


def pair(label, attack, guarded, unguarded):
    """The attack succeeds without the check and fails with it."""
    try:
        attack(unguarded)
        check(True, f"{label}: accepted once the check is removed")
    except ScriptError as e:
        check(False, f"{label}: still rejected without the check, so nothing tests it: {str(e)[:90]}")
    try:
        attack(guarded)
        check(False, f"{label}: accepted by the script as compiled")
    except ScriptError:
        check(True, f"{label}: rejected by the script as compiled")


# ------------------------------------------------- NONNEG on seq_num (14) --
SEQ_GUARD = M.nonneg()
SEQ_SITE = [20, "OP_PICK", 7, "OP_PICK"] + SEQ_GUARD + M.roll(7, 2) + M.padz()


def carve_attack(kind, old_seq, seq_num, new_seq, new_pad):
    """A carve of 1,000 sat whose witness gives seq_num for old_seq."""
    src = lt.Leaf(100_000, pubkey_x(sk("src-exit")), pubkey_x(sk("src-owner")), OP_PK, 800_000, 1, old_seq)
    claim = carve_of(src, "recipient", 1_000)
    t0 = lt.Tree(DEPTH); t0.leaves = {0: src}
    r0 = t0.root()
    forged = src.with_amount_seq(99_000, new_seq)
    t1 = lt.Tree(DEPTH); t1.leaves = {0: forged}
    cpath = t1.path(1)
    t1.leaves[1] = claim
    r1 = t1.root()

    def attack(toks):
        script = assemble(toks, "c0")
        lh = lt.tapleaf_hash(script, 0xc0)
        m = lt.taptree_root([lh, lt.sha256(b"other leaf")])
        ctx = TxContext([(r0[1], lt.tree_spk(r0[0], m)), (5_000, P2WPKH)],
                        [(r1[1], lt.tree_spk(r1[0], m))], tapleaf_hash=lh)
        extras = M.w_carve_extras(src, claim)
        extras[:5] = [seq_num, bytes(4 - len(seq_num)), bytes(len(seq_num)), *new_pad]
        wit = (list(M.pad(r1[1])) + M.w_levels(cpath, lt.EMPTY_NODE, claim.node()) +
               list(M.pad(r0[1])) + M.w_levels(t0.path(0), src.node(), forged.node()) +
               M.w_leaf(src) + M.w_leaf(claim) + extras)
        if kind == "CLAIM":
            msg = lt.tagged_hash(lt.TAG_VOUCHER, TREE_ID + src.serialize()[8:] + claim.serialize())
            wit += [schnorr_sign(msg, sk("src-owner"))]
        else:
            e31, _ = N.grind(ctx, lambda c, i: c.sequences.__setitem__(1, 0xfffffffd - i))
            wit = N.raw_pieces(ctx, e31, 1) + wit + [schnorr_sign(ctx.sighash(), sk("src-owner"))]
        Interp(ctx, mode="c0").run(script, wit + [r0[0], m])
    return attack


def test_seq_nonneg():
    scripts = {"MID CLAIM": ("CLAIM", M.claim_script(DEPTH, TREE_ID)), "MIN SPLIT": ("SPLIT", N.split_script(DEPTH))}
    for name, (kind, toks) in scripts.items():
        bare = without(toks, SEQ_SITE, SEQ_GUARD)
        pair(f"{name} seq 129 -> 0", carve_attack(kind, 129, b"\x81", 0, (bytes(4), b"")), toks, bare)
        pair(f"{name} seq 130 -> 129", carve_attack(kind, 130, b"\x82", 129, (bytes(3), bytes(1))), toks, bare)
    # Every 0xC0 carve shares the site; each must carry the check once.
    mid = M.TreeOptions(OP_PK, TREE_ID, claim=True, claim_h=True, claim_x=True, claim_hx=True, split=True)
    ccv0 = C.CCVTreeOptions(OP_PK, "c0", tree_id=TREE_ID, claim=True, claim_h=True, claim_x=True,
                            claim_hx=True, split=True)
    for tier, opts in (("MID", mid), ("CCV0", ccv0)):
        carves = {k: v for k, v in opts.at_depth(DEPTH).items() if k.startswith("CLAIM") or k == "SPLIT"}
        check(len(carves) == 5, f"{tier}: five carve scripts")
        for name, toks in carves.items():
            check(len(find(toks, SEQ_SITE)) == 1, f"{tier} {name}: NONNEG guards seq_num")


# ------------------------------------------------ input 0 prologue (16) --
def overlap_attack(world_cls, mode):
    """Two trees of 175,000 sat run the same JOIN_0 of 175,000 in one
    transaction with no other input, sharing a 350,000-sat output 0."""
    def attack(toks):
        w = world_cls(DEPTH, "D")
        lv = 0xc0 if mode == "c0" else 0xc2
        w.compiled = dict(w.compiled, JOIN_0=assemble(toks, mode))
        w.m = lt.taptree_root([lt.tapleaf_hash(c, lv) for c in w.compiled.values()])
        w.tree.leaves = {0: mk_leaf("alice", 50_000), 5: mk_leaf("bob", 125_000)}
        r0 = w.tree.root()
        joined = mk_leaf("operator-own", r0[1])
        t1 = w.clone(); t1.leaves[1] = joined
        r1 = t1.root()
        tree_in = (r0[1], w.spk(r0))
        ctx = TxContext([tree_in, tree_in], [(r1[1], w.spk(r1))],
                        internal_key=lt.ccv_internal_key(r0[0]), taptree_root=w.m)
        assert sum(a for a, _ in ctx.inputs) == sum(a for a, _ in ctx.outputs)
        for idx in (0, 1):
            ctx.input_index = idx
            sig = schnorr_sign(ctx.sighash(), w.op_sk)
            if mode == "c0":
                wit = (list(M.pad(r1[1])) + list(M.pad(r0[1])) +
                       M.w_levels(w.tree.path(1), lt.EMPTY_NODE, joined.node()) +
                       [joined.hash(), M.scriptnum(joined.amount), sig])
            else:
                wit = w.path_witness(w.tree.path(1)) + [joined.hash(), lt.le64(joined.amount), sig]
            w.run("JOIN_0", wit, ctx)
    return attack


def test_input_zero():
    for label, cls, mode in (("CCV", World, "c2"), ("CCV0", WorldC0, "c0")):
        toks = cls(DEPTH, "D").scripts["JOIN_0"]
        check(toks[:4] == PROLOGUE, f"{label} JOIN_0 starts with the prologue")
        pair(f"{label} two trees share one JOIN_0 output", overlap_attack(cls, mode), toks, toks[4:])
    # The theorem covers any transition, so every script needs the prologue.
    # The reclaim key switches on RECLAIM_1 and the R rewrites, so each set
    # is compiled with and without it.
    common = dict(join_heights=(0, 2), exit_ks=(1, 2), claim=True, claim_h=True, split=True,
                  claim_m=True, claim_hm=True, evict_heights=(1, 2), rewrite_heights=(1, 2), detach_heights=(1, 2))
    for label, make in (("FULL", lambda **k: F.TreeOptions(OP_PK, TREE_ID, **k)),
                        ("MID", lambda **k: M.TreeOptions(OP_PK, TREE_ID, **k)),
                        ("CCV", lambda **k: C.CCVTreeOptions(OP_PK, "c2", tree_id=TREE_ID, **k)),
                        ("CCV0", lambda **k: C.CCVTreeOptions(OP_PK, "c0", tree_id=TREE_ID, **k))):
        seen = set()
        for consent in (False, True):
            for rk in (None, pubkey_x(TS.RECLAIM_SK)):
                x = dict(update_x=consent, claim_x=consent, claim_hx=consent)
                for name, toks in make(reclaim_key=rk, **common, **x).at_depth(DEPTH).items():
                    seen.add(name)
                    check(toks[:4] == PROLOGUE, f"{label} {name}: starts with the input 0 prologue")
        for prefix in ("EXIT_", "JOIN_", "JOINK_", "UPDATE", "CLAIM", "CLAIM_M", "SPLIT", "EVICT_SUBTREE_",
                       "REWRITE_", "REWRITE_X", "RECLAIM_1", "DETACH_"):
            check(any(n.startswith(prefix) for n in seen), f"{label}: the prologue sweep covers {prefix}")


# ------------------------------------------- OP_SIZE in sighash_tail (18) --
def size_checks(toks):
    """Positions of `OP_SIZE <n> OP_EQUALVERIFY` in MIN SPLIT's tail."""
    tail = N.sighash_tail()
    start = len(toks) - len(tail)
    assert toks[start:] == tail
    return [(i, toks[i + 1]) for i in range(start, len(toks) - 2)
            if toks[i] == "OP_SIZE" and toks[i + 2] == "OP_EQUALVERIFY"]


def drop_sizes(toks, keep=()):
    """toks without the tail's size checks, except those numbered in keep."""
    out = list(toks)
    for n, (i, _) in reversed(list(enumerate(size_checks(toks)))):
        if n not in keep:
            del out[i:i + 3]
    return out


def split_fixture(m):
    alice = mk_leaf("alice", 500_000)
    claim = carve_of(alice, "mallory", 1_000)
    t0 = lt.Tree(DEPTH); t0.leaves = {0: alice, 7: mk_leaf("victim", 1_000_000)}
    r0 = t0.root()
    src2 = alice.with_amount_seq(alice.amount - claim.amount, 1)
    t1 = lt.Tree(DEPTH); t1.leaves = {0: src2, 7: t0.leaves[7]}
    cpath = t1.path(3)
    t1.leaves[3] = claim
    r1 = t1.root()
    body = (list(M.pad(r1[1])) + M.w_levels(cpath, lt.EMPTY_NODE, claim.node()) +
            list(M.pad(r0[1])) + M.w_levels(t0.path(0), alice.node(), src2.node()) +
            M.w_leaf(alice) + M.w_leaf(claim) + M.w_carve_extras(alice, claim))
    return r0, r1, body


def theft_attack(toks):
    """Msg.splice: an 11-input transaction that pays the whole tree away.
    alice, a member with 500,000 of the tree's 1,500,000, signs it."""
    script = assemble(toks, "c0")
    lh = lt.tapleaf_hash(script, 0xc0)
    m = lt.taptree_root([lh, lt.sha256(b"other leaf")])
    r0, r1, body = split_fixture(m)
    # What the script will hash as "the outputs": its own output 0 plus one
    # byte. As eleven sequences it is the transaction's sequence preimage.
    fake_outs = lt.le64(r1[1]) + b"\x22" + lt.tree_spk(r1[0], m) + b"\x00"
    assert len(fake_outs) == 44
    seqs = [int.from_bytes(fake_outs[i:i + 4], "little") for i in range(0, 44, 4)]
    fees = [(1_000, P2WPKH)] * 10
    thief = [(r0[1], lt.p2tr_spk(pubkey_x(sk("thief"))))]
    ctx = TxContext([(r0[1], lt.tree_spk(r0[0], m))] + fees, thief, version=1,
                    sequences=seqs, tapleaf_hash=lh)
    # The only thing not computed: the attacker's 2^40 search for outputs
    # whose digest starts 02 00 00 00 00. Both the signature check and the
    # witness use this digest, as they would the one the search finds.
    rest = ctx.sha_outputs()[5:]
    ctx.sha_outputs = lambda: b"\x02\x00\x00\x00\x00" + rest
    e31, _ = N.grind(ctx, lambda c, i: setattr(c, "locktime", i))
    raw = [e31, b"", rest + b"\x02\x00\x00\x00\x00" + lh, ctx.sha_prevouts(),
           ctx.version.to_bytes(4, "little"), ctx.locktime.to_bytes(4, "little"),
           b"".join(lt.compact_size(len(s)) + s for _, s in fees),
           b"".join(lt.le64(a) for a, _ in fees), b"\x00"]
    Interp(ctx, mode="c0").run(
        script, raw + body + [schnorr_sign(ctx.sighash(), sk("alice-owner")), r0[0], m])


def boundary_attack(i, j):
    """An honest two-input SPLIT whose witness moves one byte between the
    adjacent raw pieces i and j, so the joined message is unchanged."""
    def attack(toks):
        script = assemble(toks, "c0")
        lh = lt.tapleaf_hash(script, 0xc0)
        m = lt.taptree_root([lh, lt.sha256(b"other leaf")])
        r0, r1, body = split_fixture(m)
        ctx = TxContext([(r0[1], lt.tree_spk(r0[0], m)), (5_000, P2WPKH)],
                        [(r1[1], lt.tree_spk(r1[0], m))], tapleaf_hash=lh)
        e31, _ = N.grind(ctx, lambda c, n: c.sequences.__setitem__(1, 0xfffffffd - n))
        raw = N.raw_pieces(ctx, e31, 1)
        raw[i], raw[j] = raw[i] + raw[j][:1], raw[j][1:]
        Interp(ctx, mode="c0").run(
            script, raw + body + [schnorr_sign(ctx.sighash(), sk("alice-owner")), r0[0], m])
    return attack


def test_message_sizes():
    toks = N.split_script(DEPTH)
    found = [n for _, n in size_checks(toks)]
    check(found == [8, 4, 4, 32, 32, 32], f"sighash_tail size checks, in script order: {found}")
    amt, lock, ver, prev, seqs, leaf = range(6)
    pair("MIN SPLIT pays the whole tree to a member", theft_attack, toks, drop_sizes(toks))
    # Raw pieces 4, 5 and 3 are ver, lock and sha_prevouts. Widths fix each
    # other through the total, so one check of a pair can do for both; the
    # checks are removed together and each is then shown to suffice.
    pair("MIN SPLIT moves a byte from lock to ver", boundary_attack(4, 5), toks, drop_sizes(toks))
    pair("MIN SPLIT moves a byte from sha_prevouts to lock", boundary_attack(5, 3), toks, drop_sizes(toks))
    for label, attack, alone in (("theft", theft_attack, (amt, seqs, leaf)),
                                 ("ver/lock", boundary_attack(4, 5), (ver, lock)),
                                 ("lock/prevouts", boundary_attack(5, 3), (lock, prev))):
        for n in range(6):
            try:
                attack(drop_sizes(toks, keep=(n,)))
                stopped = False
            except ScriptError:
                stopped = True
            check(stopped == (n in alone), f"MIN SPLIT {label}: size check {n} alone stops it: {n in alone}")


# ---------------------------------------- NONNEG on the merge level (19) --
def lenient_scriptnum(b, max_size=4):
    """CScriptNum as consensus reads it. MINIMALDATA, which the simulator
    applies to every number, is relay policy that a miner can ignore."""
    if len(b) > max_size:
        raise ScriptError("script number too long")
    if not b:
        return 0
    n = int.from_bytes(b[:-1] + bytes([b[-1] & 0x7f]), "little")
    return -n if b[-1] & 0x80 else n


def negative_zero_attack(tier):
    """The operator signs a draw from 50,000 down to Y = 32,768. The witness
    gives Y as 00 80: the number 0, whose padded bytes are le64(32,768). The
    tree the transaction claims has the source emptied."""
    def attack(toks):
        P = lt.Leaf(50_000, pubkey_x(sk("rcpt-exit")), pubkey_x(sk("operator-owner")), pubkey_x(TS.RECLAIM_SK),
                    700_000, 1, 0)
        L = lt.Leaf(10_000, P.exit_key, P.exit_key, OP_PK, 900_000, 2, 0)
        t0 = lt.Tree(DEPTH); t0.leaves = {2: P, 3: L, 0: mk_leaf("alice", 50_000)}
        t1 = lt.Tree(DEPTH); t1.leaves = {3: L.with_amount_seq(60_000, 0), 0: t0.leaves[0]}
        r0, r1 = t0.root(), t1.root()
        script = assemble(toks, "c0")
        lh = lt.tapleaf_hash(script, 0xc0)
        m = lt.taptree_root([lh, lt.sha256(b"other leaf")])
        spk = lt.tree_spk if tier == "MID" else lt.tree_spk_ccv
        ctx = TxContext([(r0[1], spk(r0[0], m)), (600, P2WPKH)], [(r1[1], spk(r1[0], m))], tapleaf_hash=lh,
                        internal_key=lt.ccv_internal_key(r0[0]), taptree_root=m)
        vsig = schnorr_sign(lt.voucher_m_msg(TREE_ID, P, 32_768), sk("operator-owner"))
        wit = (list(M.pad(r1[1])) + list(M.pad(r0[1])) +
               M.w_levels(t0.path(2, height=1), t0.subtree(1, 1), t1.subtree(1, 1), False, 1) +
               [b"\x01", *M.pad(60_000), b"\x00\x80", bytes(2), bytes(2)] + M.w_leaf(P) + M.w_leaf(L) + [vsig])
        with mock.patch.object(script_sim, "scriptnum_decode", lenient_scriptnum):
            Interp(ctx, mode="c0").run(script, wit + ([r0[0], m] if tier == "MID" else []))
    return attack


def test_merge_level_nonneg():
    for tier, toks, site in (
            ("MID", M.merge_script(DEPTH, TREE_ID), [23, "OP_PICK"] + M.nonneg() + [23, "OP_PICK"]),
            ("CCV0", C._merge_script_ccv0(DEPTH, TREE_ID), M.roll(9, 3) + [2, "OP_PICK"] + M.nonneg() + ["OP_TOALTSTACK"])):
        pair(f"{tier} CLAIM_M reads Y = 32,768 as zero and empties the source",
             negative_zero_attack(tier), toks, without(toks, site, M.nonneg()))


# ----------------------------------- negative zero in evict_after (10.6) --
HEIGHT = 1 << 23
LOCK_GUARD = M.nonneg() + ["OP_CHECKLOCKTIMEVERIFY"]


def no_lock_guard(toks):
    """toks without the NONNEG in front of each lock-time check."""
    out, i = [], 0
    while i < len(toks):
        if toks[i:i + len(LOCK_GUARD)] == LOCK_GUARD:
            i += len(M.nonneg())
        out.append(toks[i])
        i += 1
    return out


def use_scripts(w, name, toks, cut):
    """Put `name` in the world's taptree, its lock-time guards cut if asked."""
    if cut:
        assert find(toks, LOCK_GUARD), f"{name} has no lock-time guard"
        toks = no_lock_guard(toks)
    w.compiled = dict(w.compiled)
    w.compiled[name] = assemble(toks, "c0")
    w.m = lt.taptree_root([lt.tapleaf_hash(c, 0xc0) for c in w.compiled.values()])


def is_mid(w):
    return isinstance(w, TM.MidWorld)


def late_exit(world, height, locktime, cut):
    """An eviction through MID or CCV0 EXIT_1."""
    w = world()
    use_scripts(w, "EXIT_1", w.scripts["EXIT_1"], cut)
    bob = mk_leaf("bob", 125_000, w.op_pk, height)
    w.tree.leaves = {0: mk_leaf("alice", 50_000), 5: bob}
    r0, t1 = w.tree.root(), w.clone()
    del t1.leaves[5]
    r1 = t1.root()
    ctx = w.ctx([(r1[1], w.spk(r1)), (bob.amount, lt.p2tr_spk(bob.exit_key))], (600, P2WPKH), locktime=locktime)
    w.run("EXIT_1", list(M.pad(r1[1])) + list(M.pad(r0[1])) +
          M.w_levels(w.tree.path(5), bob.node(), lt.EMPTY_NODE, False) + M.w_leaf_exit(bob) +
          [schnorr_sign(ctx.sighash(), w.op_sk), b"\x01"] + ([r0[0], w.m] if is_mid(w) else []), ctx)


def late_min_exit(height, locktime, cut):
    """The same through MIN EXIT_1, whose witness rebuilds the sighash."""
    toks = N.exit_script(DEPTH)
    if cut:
        assert find(toks, LOCK_GUARD), "MIN EXIT_1 has no lock-time guard"
        toks = no_lock_guard(toks)
    script = assemble(toks, "c0")
    lh = lt.tapleaf_hash(script, 0xc0)
    m = lt.taptree_root([lh, lt.sha256(b"other leaf")])
    bob = mk_leaf("bob", 125_000, OP_PK, height)
    t0 = lt.Tree(DEPTH); t0.leaves = {0: mk_leaf("alice", 50_000), 5: bob}
    t1 = lt.Tree(DEPTH); t1.leaves = {0: t0.leaves[0]}
    r0, r1 = t0.root(), t1.root()
    ctx = TxContext([(r0[1], lt.tree_spk(r0[0], m)), (5_000, P2WPKH)],
                    [(r1[1], lt.tree_spk(r1[0], m)), (bob.amount, lt.p2tr_spk(bob.exit_key))],
                    locktime=locktime, tapleaf_hash=lh)

    def mutate(c, i):
        c.sequences[1] = 0xfffffffd - i

    e31, _ = N.grind(ctx, mutate)
    Interp(ctx, mode="c0").run(
        script, N.raw_pieces(ctx, e31) + list(M.pad(r1[1])) + list(M.pad(r0[1])) +
        M.w_levels(t0.path(5), bob.node(), lt.EMPTY_NODE, False) + M.w_leaf_exit(bob) +
        [schnorr_sign(ctx.sighash(), sk("operator")), b"\x01", r0[0], m])


def late_sweep(world, script, height, locktime, cut):
    """EVICT_SUBTREE_1 over two leaves due at the same height."""
    w = world()
    use_scripts(w, "EVICT_SUBTREE_1", script(DEPTH, 1, w.op_pk), cut)
    cohort = {2 + i: mk_leaf(f"c{i}", 10_000 + i, w.op_pk, height) for i in range(2)}
    alice = mk_leaf("alice", 50_000)
    w.tree.leaves = {0: alice, **cohort}
    t1 = w.clone(); t1.leaves = {0: alice}
    r0, r1 = w.tree.root(), t1.root()
    ctx = w.ctx([(r1[1], w.spk(r1))] + [(lf.amount, lt.p2tr_spk(lf.exit_key)) for lf in cohort.values()],
                (5_000, P2WPKH), locktime=locktime)
    w.run("EVICT_SUBTREE_1", M.w_evict_subtree(w.tree, DEPTH, 1, 1) +
          [schnorr_sign(ctx.sighash(), w.op_sk)] + ([r0[0], w.m] if is_mid(w) else []), ctx)


def late_reclaim(pending, height, locktime, cut):
    """RECLAIM_1: the operator keeps the pending leaf's value."""
    pw = pending()
    w = pw.w
    use_scripts(w, "RECLAIM_1", w.scripts["RECLAIM_1"], cut)
    P = pw.pending(20_000, height)
    w.tree.leaves = {0: mk_leaf("alice", 50_000), 2: P, 3: pw.landing(10_000)}
    r0, t1 = w.tree.root(), w.clone()
    del t1.leaves[2]
    r1 = t1.root()
    ctx = w.ctx([(r1[1], w.spk(r1)), (20_000, P2WPKH)], (600, P2WPKH), locktime=locktime)
    w.run("RECLAIM_1", list(M.pad(r1[1])) + list(M.pad(r0[1])) +
          M.w_levels(w.tree.path(2), P.node(), lt.EMPTY_NODE, False) + M.w_leaf_exit(P) +
          [schnorr_sign(ctx.sighash(), TS.RECLAIM_SK)] + ([r0[0], w.m] if is_mid(w) else []), ctx)


def late_rewrite(pending, side, height, locktime, cut):
    """The reclaim branch of REWRITE_R_1, for a pending leaf on either side."""
    pw = pending(rewrite_x=False)
    use_scripts(pw.w, "REWRITE_R_1", pw.w.scripts["REWRITE_R_1"], cut)
    P, L = pw.pending(20_000, height), pw.landing(10_000)
    old, new = {side: P, 1 - side: L}, {side: None, 1 - side: L}
    if is_mid(pw.w):
        TM._pending_rewrite_mid(pw, "REWRITE_R_1", 2, 1, old, new, locktime=locktime, reclaim=(side,))
    else:
        TC._pending_rewrite_ccv(pw, "REWRITE_R_1", 2, 1, old, new, locktime=locktime)


def lock_time_sites():
    mid, ccv0 = (lambda: TM.MidWorld(DEPTH, False)), (lambda: WorldC0(DEPTH, "D"))
    pending = {"MID": lambda **kw: TM.PendingMidWorld(DEPTH, **kw),
               "CCV0": lambda **kw: TC.PendingWorldCCV(DEPTH, "c0", **kw)}
    yield "MIN EXIT_1", late_min_exit
    for tier, world, sweep in (("MID", mid, M.evict_subtree_script),
                               ("CCV0", ccv0, C._evict_subtree_script_ccv0)):
        yield f"{tier} EXIT_1", partial(late_exit, world)
        yield f"{tier} EVICT_SUBTREE_1", partial(late_sweep, world, sweep)
        yield f"{tier} RECLAIM_1", partial(late_reclaim, pending[tier])
        for side in (0, 1):
            yield f"{tier} REWRITE_R_1, pending leaf at {side}", partial(late_rewrite, pending[tier], side)


def accepted(spend, *args):
    try:
        spend(*args)
        return True
    except ScriptError:
        return False


def early(spend, height, cut):
    """spend at lock time 1, every witness helper giving `height` as a
    negative zero, under the number rules consensus applies."""
    raw = lt.le32(height).rstrip(b"\x00")
    scriptnum, pad = M.scriptnum, M.pad
    with mock.patch.object(M, "scriptnum", lambda n: raw if n == height else scriptnum(n)), \
            mock.patch.object(M, "pad", lambda n: (bytes(4 - len(raw)), bytes(len(raw))) if n == height else pad(n)), \
            mock.patch.object(script_sim, "scriptnum_decode", lenient_scriptnum):
        return accepted(spend, height, 1, cut)


def test_evict_after_negative_zero():
    """evict_after is read as a number by the lock-time check and as bytes by
    PADZ. At three heights a negative zero satisfies both."""
    for label, spend in lock_time_sites():
        check(early(spend, HEIGHT, True), f"{label}: accepted at lock time 1 once NONNEG is removed")
        check(not early(spend, HEIGHT, False), f"{label}: rejected at lock time 1 as compiled")
        check(accepted(spend, HEIGHT, HEIGHT, False), f"{label}: accepted on time as compiled")
        check(not accepted(spend, HEIGHT, 1, False), f"{label}: an honest witness is rejected early")
    for height in (1 << 7, 1 << 15):
        check(early(late_min_exit, height, True), f"MIN EXIT_1: {height} accepted early once NONNEG is removed")
        check(not early(late_min_exit, height, False), f"MIN EXIT_1: {height} rejected early as compiled")
    check(not early(late_min_exit, HEIGHT + 1, True), "a height with no negative-zero form is rejected early")


def test_every_lock_time_is_guarded():
    """The attacks above cover each kind of site. This covers the scripts they
    do not run, such as EXIT_2, EXIT_K^t and REWRITE_XR_h."""
    common = dict(exit_ks=(1, 2), claim=True, claim_m=True, claim_hm=True, evict_heights=(1, 2),
                  rewrite_heights=(1, 2), detach_heights=(1, 2), reclaim_key=pubkey_x(TS.RECLAIM_SK))
    sets = [("MIN", {"EXIT_1": N.exit_script(DEPTH)})]
    for tier, make in (("MID", lambda **k: M.TreeOptions(OP_PK, TREE_ID, **k)),
                       ("CCV0", lambda **k: C.CCVTreeOptions(OP_PK, "c0", tree_id=TREE_ID, **k))):
        for tower in (False, True):
            for x in (False, True):
                sets.append((tier, make(tower=tower, update_x=x, claim_x=x, **common).at_depth(DEPTH)))
    seen = set()
    for tier, scripts in sets:
        for name, toks in scripts.items():
            sites = find(toks, ["OP_CHECKLOCKTIMEVERIFY"])
            if sites:
                seen.add(f"{tier} {name}")
                check(len(find(toks, LOCK_GUARD)) == len(sites), f"{tier} {name}: NONNEG before every lock time")
    for tier in ("MID", "CCV0"):
        for prefix in ("EXIT_1", "EXIT_2", "EVICT_SUBTREE_2", "RECLAIM_1", "REWRITE_R_2", "REWRITE_XR_2"):
            check(any(n.startswith(f"{tier} {prefix}") for n in seen), f"the lock-time sweep covers {tier} {prefix}")


def main():
    test_seq_nonneg()
    test_evict_after_negative_zero()
    test_every_lock_time_is_guarded()
    test_merge_level_nonneg()
    test_input_zero()
    test_message_sizes()
    print(f"{TS.CHECKS} checks, {TS.FAILS} failures")
    return 1 if TS.FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
