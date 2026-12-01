#!/usr/bin/env python3
"""End-to-end test of the MIN tier EXIT_1 (0xC0 + OP_CAT + OP_TWEAKADD only)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layertree_ref as lt  # noqa: E402
import layertree_mid as M  # noqa: E402
import layertree_min as N  # noqa: E402
import test_scripts as TS  # noqa: E402
from script_sim import Interp, ScriptError, TxContext, assemble, pubkey_x, schnorr_sign  # noqa: E402
from test_scripts import BIP342_OPS, sk, check, expect_fail, P2WPKH  # noqa: E402
from test_mid import NEG_LEASE_EA, carve_of, mk_leaf  # noqa: E402

MIN_OPCODES = BIP342_OPS | N.EXTRA_OPCODES | {"OP_BOOLOR", "OP_GREATERTHANOREQUAL"}


def test_min(depth, verbose=True):
    toks = N.exit_script(depth)
    bad = {t for t in toks if isinstance(t, str)} - MIN_OPCODES
    check(not bad, f"MIN EXIT_1 uses opcodes outside the MIN set: {sorted(bad)}")
    script = assemble(toks, "c0")
    leaf_hash = lt.tapleaf_hash(script, 0xc0)
    # taptree: this script plus a dummy sibling so m is non-trivial
    m = lt.taptree_root([leaf_hash, lt.sha256(b"other leaf")])
    op_sk = sk("operator"); op_pk = pubkey_x(op_sk)
    alice = mk_leaf("alice", 50_000)
    bob = mk_leaf("bob", 125_000, op_pk, 800_000)
    oper = mk_leaf("operator", 1_000_000)
    tree = lt.Tree(depth); tree.leaves = {0: alice, 5: bob, (1 << depth) - 1: oper}
    root = tree.root()
    t1 = lt.Tree(depth); t1.leaves = {k: v for k, v in tree.leaves.items() if k != 5}
    r1 = t1.root()
    path = tree.path(5)

    def make_ctx(payout, locktime=0, extra=((400, P2WPKH),)):
        outs = [(r1[1], lt.tree_spk(r1[0], m)), (payout, lt.p2tr_spk(bob.exit_key))] + list(extra)
        return TxContext([(root[1], lt.tree_spk(root[0], m)), (5_000, P2WPKH)], outs,
                         locktime=locktime, tapleaf_hash=leaf_hash)

    def mutate(ctx, i):
        ctx.sequences[1] = 0xfffffffd - i

    def witness(ctx, leaf, sig, is_evict, e31):
        return (N.raw_pieces(ctx, e31) + list(M.pad(r1[1])) + list(M.pad(root[1])) +
                M.w_levels(path, leaf.node(), lt.EMPTY_NODE, False) + M.w_leaf_exit(leaf) +
                [sig, is_evict, root[0], m])

    def run(ctx, wit):
        it = Interp(ctx, mode="c0")
        it.run(script, wit)
        return it

    # owner exit
    ctx = make_ctx(bob.amount)
    e31, tries = N.grind(ctx, mutate)
    sig = schnorr_sign(ctx.sighash(), sk("bob-owner"))
    wit = witness(ctx, bob, sig, b"", e31)
    it = run(ctx, wit)
    # eviction
    ctx_e = make_ctx(bob.amount, locktime=800_000, extra=())
    e31e, tries_e = N.grind(ctx_e, mutate)
    esig = schnorr_sign(ctx_e.sighash(), op_sk)
    run(ctx_e, witness(ctx_e, bob, esig, b"\x01", e31e))
    # negatives
    ctx_b = make_ctx(bob.amount - 1)                      # tx pays less than the leaf says
    e31b, _ = N.grind(ctx_b, mutate); sigb = schnorr_sign(ctx_b.sighash(), sk("bob-owner"))
    expect_fail(lambda: run(ctx_b, witness(ctx_b, bob, sigb, b"", e31b)), "min: payout mismatch")
    ctx_t = make_ctx(bob.amount)                          # tree output underfunded
    ctx_t.outputs[0] = (r1[1] - 1, ctx_t.outputs[0][1])
    e31t, _ = N.grind(ctx_t, mutate); sigt = schnorr_sign(ctx_t.sighash(), sk("bob-owner"))
    expect_fail(lambda: run(ctx_t, witness(ctx_t, bob, sigt, b"", e31t)), "min: tree output underfunded")
    fake = bob.with_amount_seq(bob.amount + 1, 0)
    expect_fail(lambda: run(ctx, witness(ctx, fake, sig, b"", e31)), "min: forged leaf")
    wbad = list(wit); wbad[-1] = lt.sha256(b"evil")
    expect_fail(lambda: run(ctx, wbad), "min: wrong m")
    wbad = list(wit); wbad[0] = bytes(31)                 # wrong e31
    expect_fail(lambda: run(ctx, wbad), "min: wrong e31")
    # every raw introspection piece is bound by the signature: flip one byte of each
    for i, label in enumerate(("sha_seqs", "tapleaf", "sha_prevouts", "ver", "lock", "spk_in1", "amt_in1", "extra_outs"), 1):
        wraw = list(wit); wraw[i] = bytes([wraw[i][0] ^ 1]) + wraw[i][1:]
        expect_fail(lambda: run(ctx, wraw), f"min: raw piece {label} substituted")
    ctx_early = make_ctx(bob.amount, locktime=799_999, extra=())
    e31x, _ = N.grind(ctx_early, mutate); esx = schnorr_sign(ctx_early.sighash(), op_sk)
    expect_fail(lambda: run(ctx_early, witness(ctx_early, bob, esx, b"\x01", e31x)), "min: early evict")
    if verbose:
        print(f"MIN EXIT_1 D={depth}: script {len(script)} B, witness {sum(len(x) for x in wit)} B, "
              f"grind attempts {tries}/{tries_e}, maxdepth {it.max_depth}")
    return script, wit, it


def test_split(depth, verbose=True):
    """MIN SPLIT (spec 7.5.2), dense: the MID carve with the OP_TX reads
    replaced by the constructive signature message of EXIT_1."""
    toks = N.split_script(depth)
    bad = {t for t in toks if isinstance(t, str)} - MIN_OPCODES
    check(not bad, f"MIN SPLIT uses opcodes outside the MIN set: {sorted(bad)}")
    check("OP_CHECKSIGFROMSTACK" not in toks and "OP_TX" not in toks,
          "min: SPLIT needs neither OP_CHECKSIGFROMSTACK nor OP_TX")
    script = assemble(toks, "c0")
    leaf_hash = lt.tapleaf_hash(script, 0xc0)
    m = lt.taptree_root([leaf_hash, lt.sha256(b"other leaf")])
    op_sk = sk("operator"); op_pk = pubkey_x(op_sk)
    alice = mk_leaf("alice", 500_000)
    oper = mk_leaf("operator", 1_000_000)
    s_a, s_o = 0, (1 << depth) - 1
    tree = lt.Tree(depth); tree.leaves = {s_a: alice, s_o: oper}
    root = tree.root()

    def mutate(ctx, i):
        ctx.sequences[1] = 0xfffffffd - i

    def build(new, s_new, signer=None, amount=None, stale=False, base=None, sig=None, claim_ea=None):
        """Grind and sign a SPLIT of `new` off alice's leaf into s_new.
        Returns ((ctx, e31, sig), witness). `base` reuses another build's
        transaction and signature for a different witness; `sig` replaces
        the owner's signature with one made for some other transaction;
        `claim_ea` is passed to w_carve_extras. The destination is always
        presented as empty, as a cheat would."""
        spath = tree.path(s_a)
        src2 = alice.with_amount_seq(max(alice.amount - new.amount, 0), alice.seq + 1)
        t1 = lt.Tree(depth); t1.leaves = dict(tree.leaves); t1.leaves[s_a] = src2
        drained = new.amount == alice.amount
        if drained:                                     # 7.5 rule 2: the position becomes E_0
            del t1.leaves[s_a]
        cpath = t1.path(s_new)
        t1.leaves[s_new] = new
        r1 = t1.root()
        if base is None:
            out0 = amount if amount is not None else r1[1]
            ctx = TxContext([(root[1], lt.tree_spk(root[0], m)), (5_000, P2WPKH)],
                            [(out0, lt.tree_spk(r1[0], m)), (400, P2WPKH)], tapleaf_hash=leaf_hash)
            e31, _ = N.grind(ctx, mutate)
            sig = sig or schnorr_sign(ctx.sighash(), signer or sk("alice-owner"))
        else:
            ctx, e31, sig = base
        extras = M.w_carve_extras(alice, new, amt_new=max(alice.amount - new.amount, 0), claim_ea=claim_ea)
        wit = (N.raw_pieces(ctx, e31, 1) + list(M.pad(r1[1])) + M.w_levels(cpath, lt.EMPTY_NODE, new.node(), False) +
               list(M.pad(root[1])) + M.w_levels(spath, alice.node(), lt.EMPTY_NODE if drained else src2.node(), False) +
               M.w_leaf(alice) + M.w_leaf(new) + extras + [sig, (r1 if stale else root)[0], m])
        return (ctx, e31, sig), wit

    def run(ctx, wit):
        it = Interp(ctx, mode="c0")
        it.run(script, wit)
        return it

    bob = carve_of(alice, "bob", 200_000)
    good, wit = build(bob, 3)
    it = run(good[0], wit)
    check(True, "min: SPLIT authorised by the source owner")
    # a full drain: the source position becomes E_0
    whole = carve_of(alice, "whole", alice.amount)
    g2, w2 = build(whole, 3)
    run(g2[0], w2)
    check(True, "min: SPLIT draining the source leaf")
    # negatives
    g, w_ = build(bob, 3, signer=op_sk)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT signed by the operator")
    g, w_ = build(bob, 3, signer=sk("bob-owner"))
    expect_fail(lambda: run(g[0], w_), "min: SPLIT signed by the recipient")
    greedy = carve_of(alice, "greedy", alice.amount + 1)
    g, w_ = build(greedy, 3)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT over-split underflow")
    # 7.5 rule 6: the new leaf is at least DUST_MIN and the residual is zero
    # (the full drain above) or at least DUST_MIN
    for label, amt in (("one satoshi", 1), ("zero satoshis", 0), ("a one-satoshi residual", alice.amount - 1)):
        g, w_ = build(carve_of(alice, f"dust{amt}", amt), 3)
        expect_fail(lambda: run(g[0], w_), f"min: SPLIT of {label} (7.5 rule 6)")
    g, w_ = build(carve_of(alice, "floor", lt.DUST_MIN), 3)
    run(g[0], w_)
    check(True, "min: SPLIT of exactly DUST_MIN succeeds")
    # 7.5 rule 5: the new leaf keeps alice's evictor (NUMS) and lease (0)
    g, w_ = build(mk_leaf("escape", 200_000, op_pk, alice.evict_after), 3)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT into a leaf with another evictor key than its source")
    g, w_ = build(mk_leaf("later", 200_000, None, alice.evict_after + 1), 3)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT into a leaf with a later evict_after than its source")
    # NONNEG on the claim lease (7.5 rule 5, 10.6): `01 00 00 81` is the
    # negative CScriptNum -16,777,217 with an empty pad, which the compare
    # alone would accept against alice's lease of 0.
    planted = mk_leaf("planted", 200_000, None, 0)
    planted.evict_after = 0x81000001
    g, w_ = build(planted, 3, claim_ea=NEG_LEASE_EA)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT into a leaf with evict_after 01 00 00 81 (a negative CScriptNum lease)")
    g, w_ = build(bob, s_o)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT into an occupied position")
    _, w_ = build(bob, 3, base=good, stale=True)
    expect_fail(lambda: run(good[0], w_), "min: SPLIT against a stale root")
    mallory = carve_of(alice, "mallory", 200_000)
    g, w_ = build(mallory, 3, sig=good[2])
    expect_fail(lambda: run(g[0], w_), "min: SPLIT recipient swapped under the owner's signature")
    g, w_ = build(bob, 3, amount=root[1] - 1)
    expect_fail(lambda: run(g[0], w_), "min: SPLIT tree output underfunded")
    wbad = list(wit); wbad[0] = bytes(31)
    expect_fail(lambda: run(good[0], wbad), "min: SPLIT wrong e31")
    # NONNEG (spec 4.5, 10.6): a claim leaf amount of 2^31 + 2^24 is the
    # negative CScriptNum -2^24, so the source would gain 2^24 with output
    # 0 unchanged; the tree output is built as the script would fold it
    from test_mid import big_leaf, fold_signed, levels_signed, leaf10_signed, snum
    BIG = (1 << 31) + (1 << 24)
    claim = big_leaf("claim", BIG, alice.evictor_key, alice.evict_after, 11)
    amt_new = alice.amount + (1 << 24)
    src2 = alice.with_amount_seq(amt_new, alice.seq + 1)
    spath = tree.path(s_a)
    t1 = lt.Tree(depth); t1.leaves = dict(tree.leaves); t1.leaves[s_a] = src2
    cpath = t1.path(3)
    r1 = fold_signed(claim.hash(), -(1 << 24), cpath)
    check(r1[1] == root[1], "min: the signed carve conserves the script's total while the source gains 2^24")
    ctx_n = TxContext([(root[1], lt.tree_spk(root[0], m)), (5_000, P2WPKH)],
                      [(root[1], lt.tree_spk(r1[0], m)), (400, P2WPKH)], tapleaf_hash=leaf_hash)
    e31n, _ = N.grind(ctx_n, mutate)
    sig_n = schnorr_sign(ctx_n.sighash(), sk("alice-owner"))
    extras = ([M.scriptnum(alice.seq)] + list(M.pad(alice.seq)) + list(M.pad(alice.seq + 1)) + list(M.pad(amt_new)) +
              [M.scriptnum(alice.evict_after)] + list(M.pad(alice.evict_after)) +
              [M.scriptnum(claim.evict_after)] + list(M.pad(claim.evict_after)))
    wit_n = (N.raw_pieces(ctx_n, e31n, 1) + list(M.pad(root[1])) + levels_signed(cpath, 0, -(1 << 24)) +
             list(M.pad(root[1])) + M.w_levels(spath, alice.node(), src2.node(), False) +
             M.w_leaf(alice) + leaf10_signed(claim, snum(-(1 << 24))) + extras + [sig_n, root[0], m])
    expect_fail(lambda: run(ctx_n, wit_n), "min: SPLIT with a claim leaf amount of 2^31 + 2^24")
    if verbose:
        print(f"MIN SPLIT D={depth}: script {len(script)} B, witness {sum(len(x) for x in wit)} B, "
              f"maxdepth {it.max_depth}")
    return script, wit, it


def test_covenant_hardening_min(depth=4):
    """Regression checks for MIN:
      * NONNEG on seq_num in 0xC0 carve_source (honest seq=129 -> 130 passes,
        negative seq_num 0x81 [129 -> 0] and 0x82 [130 -> 129] rejected);
      * OP_SIZE checks in sighash_tail rejecting cross-field 32-byte splicing,
        1-input / 3-input witness slices, and 11-input output-unbinding."""
    split_script = assemble(N.split_script(depth), "c0")
    split_lh = lt.tapleaf_hash(split_script, 0xc0)
    m = lt.taptree_root([split_lh, lt.sha256(b"other leaf")])
    op_pk = pubkey_x(sk("operator"))

    def mutate(ctx, i):
        ctx.sequences[1] = 0xfffffffd - i

    def run_split(ctx, wit):
        Interp(ctx, mode="c0").run(split_script, wit)

    # Honest seq=129 -> 130 on MIN SPLIT.
    src129 = lt.Leaf(50_000, pubkey_x(sk("src-exit")), pubkey_x(sk("src-owner")), op_pk, 800_000, 1, 129)
    claim = carve_of(src129, "bob", 10_000)
    tree = lt.Tree(depth); tree.leaves = {0: src129, 7: mk_leaf("operator", 100_000)}
    root = tree.root()
    src130 = src129.with_amount_seq(40_000, 130)
    t_ok = lt.Tree(depth); t_ok.leaves = {0: src130, 7: tree.leaves[7]}
    cpath = t_ok.path(3); t_ok.leaves[3] = claim; r_ok = t_ok.root()
    spath = tree.path(0)
    ctx_ok = TxContext([(root[1], lt.tree_spk(root[0], m)), (5_000, P2WPKH)],
                       [(r_ok[1], lt.tree_spk(r_ok[0], m)), (400, P2WPKH)], tapleaf_hash=split_lh)
    e31_ok, _ = N.grind(ctx_ok, mutate)
    sig_ok = schnorr_sign(ctx_ok.sighash(), sk("src-owner"))
    wit_ok = (N.raw_pieces(ctx_ok, e31_ok, 1) + list(M.pad(r_ok[1])) +
              M.w_levels(cpath, lt.EMPTY_NODE, claim.node(), False) +
              list(M.pad(root[1])) + M.w_levels(spath, src129.node(), src130.node(), False) +
              M.w_leaf(src129) + M.w_leaf(claim) + M.w_carve_extras(src129, claim) +
              [sig_ok, root[0], m])
    run_split(ctx_ok, wit_ok)
    check(True, "min: honest SPLIT at seq=129 -> 130 succeeds")

    # Negative seq_num on MIN SPLIT: 129 -> 0 (0x81) and 130 -> 129 (0x82).
    for old_seq, neg_seq_num, forged_new_seq in ((129, b"\x81", 0), (130, b"\x82", 129)):
        src_b = lt.Leaf(50_000, pubkey_x(sk("src-exit")), pubkey_x(sk("src-owner")), op_pk, 800_000, 1, old_seq)
        tb0 = lt.Tree(depth); tb0.leaves = {0: src_b, 7: tree.leaves[7]}
        rt = tb0.root()
        forged_src2 = src_b.with_amount_seq(40_000, forged_new_seq)
        tb1 = lt.Tree(depth); tb1.leaves = {0: forged_src2, 7: tree.leaves[7]}
        cp = tb1.path(3); tb1.leaves[3] = claim; rb = tb1.root()
        sp = tb0.path(0)
        ctx_b = TxContext([(rt[1], lt.tree_spk(rt[0], m)), (5_000, P2WPKH)],
                          [(rb[1], lt.tree_spk(rb[0], m)), (400, P2WPKH)], tapleaf_hash=split_lh)
        e31_b, _ = N.grind(ctx_b, mutate)
        sig_b = schnorr_sign(ctx_b.sighash(), sk("src-owner"))
        z_new, w_new = (bytes(4), b"") if forged_new_seq == 0 else (bytes(3), bytes(1))
        forged_extras = ([neg_seq_num, bytes(3), bytes(1), z_new, w_new] +
                         list(M.pad(40_000)) + [M.scriptnum(src_b.evict_after), *M.pad(src_b.evict_after),
                                                M.scriptnum(claim.evict_after), *M.pad(claim.evict_after)])
        wit_b = (N.raw_pieces(ctx_b, e31_b, 1) + list(M.pad(rb[1])) +
                 M.w_levels(cp, lt.EMPTY_NODE, claim.node(), False) +
                 list(M.pad(rt[1])) + M.w_levels(sp, src_b.node(), forged_src2.node(), False) +
                 M.w_leaf(src_b) + M.w_leaf(claim) + forged_extras + [sig_b, rt[0], m])
        expect_fail(lambda c=ctx_b, w_=wit_b: run_split(c, w_),
                    f"min: SPLIT rejects negative seq_num ({old_seq} -> {forged_new_seq})")

    # sighash_tail OP_SIZE checks on raw_pieces:
    # raw_pieces layout (indices 0..8):
    # [0: e31, 1: sha_seqs(32), 2: tapleaf(32), 3: sha_prevouts(32),
    #  4: ver(4), 5: lock(4), 6: spk_in1_ser(non-empty), 7: amt_in1(8), 8: extra_outs]
    # (a) Cross-field splice preserving concatenation: sha_seqs=b"" + 64B tapleaf (11-input splice shape).
    w_splice_seq = list(wit_ok)
    w_splice_seq[1] = b""
    w_splice_seq[2] = wit_ok[1][-27:] + b"\x02\x00\x00\x00\x00" + wit_ok[2]
    expect_fail(lambda: run_split(ctx_ok, w_splice_seq),
                "min: sighash_tail rejects sha_seqs=empty + 64-byte tapleaf splice")

    # (b) Cross-field splice on ver / lock (0B ver + 8B lock, or 3B ver + 5B lock).
    for v_len in (0, 3, 5):
        w_vl = list(wit_ok)
        joined = wit_ok[4] + wit_ok[5]
        w_vl[4], w_vl[5] = joined[:v_len], joined[v_len:]
        expect_fail(lambda w_=w_vl: run_split(ctx_ok, w_),
                    f"min: sighash_tail rejects ver len {v_len} / lock len {8 - v_len} splice")

    # (c) Wrong-width sha_prevouts (31B / 33B), amt_in1 (0B 1-input / 16B 3-input), and empty spk_in1_ser.
    for idx, bad_val, label in ((3, bytes(31), "31-byte sha_prevouts"),
                                (3, bytes(33), "33-byte sha_prevouts"),
                                (6, b"", "empty spk_in1_ser (1-input splice)"),
                                (7, b"", "empty amt_in1 (1-input splice)"),
                                (7, bytes(16), "16-byte amt_in1 (3-input splice)")):
        w_bad = list(wit_ok)
        w_bad[idx] = bad_val
        expect_fail(lambda w_=w_bad: run_split(ctx_ok, w_),
                    f"min: sighash_tail rejects {label}")

    # (d) 11-input MIN SPLIT transaction attempting output-unbinding witness splice.
    ins_11 = [(root[1], lt.tree_spk(root[0], m))] + [(1_000, P2WPKH)] * 10
    ctx_11 = TxContext(ins_11, [(1, P2WPKH)], version=1, tapleaf_hash=split_lh)
    w_11 = list(wit_ok)
    w_11[1] = b""
    w_11[2] = lt.sha256(b"".join(lt.le64(a) + lt.compact_size(len(s)) + s for a, s in ctx_11.outputs))[5:] + b"\x02\x00\x00\x00\x00" + split_lh
    w_11[6] = b"".join(lt.compact_size(len(s)) + s for _, s in ins_11[1:])
    w_11[7] = b"".join(lt.le64(a) for a, _ in ins_11[1:])   # 80 bytes != 8 bytes
    expect_fail(lambda: run_split(ctx_11, w_11),
                "min: 11-input SPLIT output-unbinding splice rejected by OP_SIZE checks")


if __name__ == "__main__":
    test_min(16)
    test_split(4, verbose=False)
    test_split(16)
    test_covenant_hardening_min(4)
    print(f"\n{TS.CHECKS} checks, {TS.FAILS} failures")
    sys.exit(1 if TS.FAILS else 0)
