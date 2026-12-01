#!/usr/bin/env python3
"""LayerTree transition script templates (spec section 8).

Two profiles share every macro except how a proof level obtains its
direction bit and sibling:

* dense  ("D"): positions are operator-assigned; the witness supplies
  `dir sc` per level.
* sparse ("S"): positions are derived from the leaf (H_pos(owner_key||nonce));
  the witness supplies only `sc` per level, with the empty string standing
  for an empty sibling (compressed proof). The script derives each
  direction bit and computes the empty node for each level itself.

Each template is a list of assembler tokens (see script_sim.assemble):
strings are opcodes, ints are minimally-encoded numbers, bytes are data.
Run tools/test_scripts.py to execute them against the reference tree.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import layertree_ref as lt  # noqa: E402
from script_sim import (SEL_CURR_INPUT, SEL_IN_AMOUNT, SEL_IN_SPK,  # noqa: E402
                        SEL_OUT_SINGLE)

LEAF_PREFIX = lt.tag_prefix(lt.TAG_LEAF)
NODE_PREFIX = lt.tag_prefix(lt.TAG_NODE)
STATE_PREFIX = lt.tag_prefix(lt.TAG_STATE)
VOUCHER_PREFIX = lt.tag_prefix(lt.TAG_VOUCHER)
VOUCHER_H_PREFIX = lt.tag_prefix(lt.TAG_VOUCHER_H)
EXIT_PREFIX = lt.tag_prefix(lt.TAG_EXIT)
VOUCHER_M_PREFIX = lt.tag_prefix(lt.TAG_VOUCHER_M)
VOUCHER_HM_PREFIX = lt.tag_prefix(lt.TAG_VOUCHER_HM)
POS_PREFIX = lt.tag_prefix(lt.TAG_POS)
TAPTWEAK_PREFIX = lt.tag_prefix(lt.TAG_TAPTWEAK)
NUMS33 = lt.compress(lt.NUMS)
ZERO8 = bytes(8)
ZERO4 = bytes(4)
P2TR_PREFIX = bytes([0x51, 0x20])

# Leaf field offsets (spec section 5.2).
OFF_AMOUNT, LEN_AMOUNT = 0, 8
OFF_EXIT_KEY = 8
OFF_OWNER_KEY = 40
OFF_EVICTOR_KEY = 72
OFF_EVICT_AFTER, LEN_EVICT_AFTER = 104, 4
OFF_NONCE, LEN_NONCE = 108, 4
OFF_SEQ, LEN_SEQ = 112, 4
LEAF_LEN = lt.LEAF_LEN
LEAF_BODY_LEN = lt.LEAF_BODY_LEN
# [leaf] -> [body]: the 108 bytes after the amount field (spec 5.2), the
# part of a leaf that vouchers (7.5) and exit authorisations (7.2 rule 7)
# bind, so that an amount-only increase by REWRITE_h rule 3 voids neither.
LEAF_BODY = [LEAF_BODY_LEN, "OP_RIGHT"]
# The FULL tier's non-claimable marker (spec 5.2): REWRITE_h's amount-only
# exemption (7.9 rule 3) does not reach a leaf whose seq is this value.
SEQ_FINAL = 0xFFFFFFFF
SEQ_FINAL_BYTES = lt.le32(SEQ_FINAL)

CONST_NAMES = {
    LEAF_PREFIX: "<TAG_LEAF>", NODE_PREFIX: "<TAG_NODE>", STATE_PREFIX: "<TAG_STATE>",
    VOUCHER_PREFIX: "<TAG_VOUCHER>", VOUCHER_H_PREFIX: "<TAG_VOUCHER_H>",
    EXIT_PREFIX: "<TAG_EXIT>", POS_PREFIX: "<TAG_POS>",
    VOUCHER_M_PREFIX: "<TAG_VOUCHER_M>", VOUCHER_HM_PREFIX: "<TAG_VOUCHER_HM>",
    TAPTWEAK_PREFIX: "<TAG_TAPTWEAK>", NUMS33: "<NUMS>", ZERO8: "<ZERO8>",
    ZERO4: "<ZERO4>", P2TR_PREFIX: "<0x5120>", lt.EMPTY_LEAF_HASH: "<EMPTY_LEAF>",
    (1 << 64).to_bytes(9, "little"): "<2^64>", lt.enc64(0): "<ENC0>",
    bytes([0x02]): "<0x02>", lt.le32(0xFFFFFFFF): "<SEQ_FINAL>",
}


def tagged(prefix):
    """[msg] -> [tagged_hash]"""
    return [prefix, "OP_SWAP", "OP_CAT", "OP_SHA256"]


TWO64 = (1 << 64).to_bytes(9, "little")   # minimal encoding of 2^64
ENC0 = lt.enc64(0)                           # 9-byte encoding of a zero sum
PAD8 = [TWO64, "OP_ADD"]                     # [n] -> [enc64(n)] = le64(n)||01   (n < 2^64)
LE64 = PAD8 + [8, "OP_LEFT"]                 # [n] -> [le64(n)]  (leaf amount field)
PAD4 = [ZERO4, "OP_CAT", 4, "OP_LEFT"]  # [n] -> [le32(n)]   (n < 2^32)


def tree_spk():
    """[root_hash m] -> [scriptPubKey of the tree output committing to root_hash]

    Uses OP_EC_POINT_MUL ([point scalar], empty point = G), OP_EC_POINT_ADD
    and OP_EC_POINT_X_COORD from the EC ops draft BIP.
    """
    return (["OP_SWAP"] + tagged(STATE_PREFIX) +            # m t
            ["OP_0", "OP_SWAP", "OP_EC_POINT_MUL",           # m tG
             NUMS33, "OP_EC_POINT_ADD",                      # m P
             "OP_EC_POINT_X_COORD",                          # m x(P)
             "OP_TUCK", "OP_SWAP", "OP_CAT"] +               # x(P) (x(P)||m)
            tagged(TAPTWEAK_PREFIX) +                        # x(P) t2
            ["OP_0", "OP_SWAP", "OP_EC_POINT_MUL",           # x(P) t2G
             "OP_SWAP", bytes([0x02]), "OP_SWAP", "OP_CAT",  # t2G (02||x(P))
             "OP_EC_POINT_ADD", "OP_EC_POINT_X_COORD",       # x(Q)
             P2TR_PREFIX, "OP_SWAP", "OP_CAT"])              # spk


def leaf_acc():
    """[leaf] -> [H_leaf(leaf) amount]"""
    return ["OP_DUP", 8, "OP_LEFT", "OP_SWAP"] + tagged(LEAF_PREFIX) + ["OP_SWAP"]


def leaf_pos():
    """[leaf] -> [leaf pos_hash]   pos_hash = H_pos(owner_key || nonce)"""
    return ["OP_DUP", OFF_OWNER_KEY, 32, "OP_SUBSTR",
            "OP_OVER", OFF_NONCE, LEN_NONCE, "OP_SUBSTR", "OP_CAT"] + tagged(POS_PREFIX)


def prologue():
    """Common prologue: current input is #0; (root, m) match the input spk.

    Witness top: ... root m.  Leaves alt = [m root] (root on top) and
    removes root, m from the main stack.
    """
    return ([SEL_CURR_INPUT, "OP_TX", "OP_0", "OP_NUMEQUALVERIFY",
             "OP_2DUP"] + tree_spk() +
            [SEL_IN_SPK, "OP_TX", "OP_EQUALVERIFY",
             "OP_TOALTSTACK", "OP_TOALTSTACK"])


def level_body():
    """Shared per-level body. Stack: T oh os nh ns dir sc -> T oh' os' nh' ns'"""
    return [
        "OP_SIZE", 41, "OP_EQUALVERIFY",
        "OP_DUP", 32, 8, "OP_SUBSTR",                  # ... dir sc ss8   (raw le64, usable as a number)
        "OP_DUP", "OP_TOALTSTACK",
        3, "OP_ROLL", "OP_TUCK", "OP_ADD",             # T oh os nh dir sc ns ns'
        "OP_TOALTSTACK"] + PAD8 + [                    # T oh os nh dir sc ns8
        3, "OP_ROLL", "OP_SWAP", "OP_CAT",             # T oh os dir sc nc
        "OP_OVER", "OP_SWAP", 3, "OP_PICK",            # T oh os dir sc sc nc dir
        "OP_NOTIF", "OP_SWAP", "OP_ENDIF", "OP_CAT",   # T oh os dir sc pre_n
        5, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",  # T oh os dir sc nh'
        "OP_TOALTSTACK",
        "OP_FROMALTSTACK", "OP_FROMALTSTACK", "OP_FROMALTSTACK",  # T oh os dir sc nh' ns' ss8
        5, "OP_ROLL", "OP_TUCK", "OP_ADD",             # T oh dir sc nh' ns' os os'
        "OP_TOALTSTACK"] + PAD8 + [                    # T oh dir sc nh' ns' os8
        5, "OP_ROLL", "OP_SWAP", "OP_CAT",             # T dir sc nh' ns' oc
        3, "OP_ROLL", "OP_SWAP", 4, "OP_ROLL",         # T nh' ns' sc oc dir
        "OP_NOTIF", "OP_SWAP", "OP_ENDIF", "OP_CAT",   # T nh' ns' pre_o
        3, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",  # T nh' ns' oh'
        "OP_FROMALTSTACK", "OP_2SWAP",                 # T oh' os' nh' ns'
    ]


def level_dense():
    """Dense profile. Stack: dir sc T oh os nh ns -> T oh' os' nh' ns'"""
    return [6, "OP_ROLL", 6, "OP_ROLL"] + level_body()


def level_sparse(k):
    """Sparse profile, level k, "empty-element" compression.
    Stack: sc T oh os nh ns | ... pos E_k  ->  T oh' os' nh' ns' | ... pos E_{k+1}

    `sc` empty means "sibling is the empty node of this level".
    """
    return ([5, "OP_ROLL",                              # T oh os nh ns sc
             "OP_FROMALTSTACK",                         # ... sc E            | pos
             "OP_SWAP", "OP_SIZE", "OP_0NOTEQUAL",
             "OP_NOTIF", "OP_DROP", "OP_DUP", ENC0, "OP_CAT", "OP_ENDIF",  # ... E sc
             "OP_SWAP", ENC0, "OP_CAT", "OP_DUP", "OP_CAT",   # ... sc (E||0||E||0)
             6, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",  # ... sc E'
             "OP_FROMALTSTACK",                         # ... sc E' pos       |
             "OP_DUP", "OP_TOALTSTACK",                 #                     | pos
             "OP_SWAP", "OP_TOALTSTACK",                # ... sc pos          | pos E'
             k, "OP_DOWNSHIFT", bytes([1]), "OP_AND", "OP_0NOTEQUAL",  # ... sc dir
             "OP_SWAP"]                                 # T oh os nh ns dir sc
            + level_body())


def level_sparse_bitmap(k):
    """Sparse profile, level k, MS-SMT-style bitmap compression.
    Stack: [sc] T oh os nh ns | ... pos bm E_k  ->  T oh' os' nh' ns' | ... pos bm E_{k+1}

    Bit k of `bm` set means "sibling at level k is empty; no witness element".
    Otherwise the 40-byte sibling is the next witness element.
    """
    return (["OP_FROMALTSTACK", "OP_FROMALTSTACK", "OP_FROMALTSTACK",  # T oh os nh ns E bm pos
             "OP_DUP", k, "OP_DOWNSHIFT", bytes([1]), "OP_AND", "OP_0NOTEQUAL",  # ... E bm pos dir
             "OP_SWAP", "OP_TOALTSTACK",                             # ... E bm dir   | pos
             "OP_OVER", k, "OP_DOWNSHIFT", bytes([1]), "OP_AND", "OP_0NOTEQUAL",  # ... E bm dir empty?
             "OP_IF", 2, "OP_PICK", ENC0, "OP_CAT",                 # ... E bm dir (E||0)
             "OP_ELSE", 8, "OP_ROLL", "OP_ENDIF",                    # ... E bm dir sc
             3, "OP_ROLL", ENC0, "OP_CAT", "OP_DUP", "OP_CAT",      # ... bm dir sc (E||0||E||0)
             8, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",         # ... bm dir sc E'
             3, "OP_ROLL", "OP_TOALTSTACK", "OP_TOALTSTACK"]         # T oh os nh ns dir sc | pos bm E'
            + level_body())


# Module-level switch for the sparse profile's proof compression:
#   "empty"  : empty siblings are zero-length witness elements (default)
#   "bitmap" : MS-SMT-style bitmap; implemented for EXIT_K and JOIN_0 only,
#              as a measured comparison (see spec section 5.5).
COMPRESSION = {"S": "empty"}


def levels(profile, depth, height=0):
    out = []
    for k in range(height, depth):
        if profile == "D":
            out += level_dense()
        elif COMPRESSION["S"] == "bitmap":
            out += level_sparse_bitmap(k)
        else:
            out += level_sparse(k)
    return out


def sparse_setup():
    """Sparse: [pos_hash] -> [] ; alt gets pos [bm] E_0.

    With bitmap compression the witness supplies the bitmap as the element
    directly below the leaf; it is expected on top of the stack under pos.
    """
    if COMPRESSION["S"] == "bitmap":
        # stack: bm leaf pos -> leaf ; alt: pos bm E_0   (single-path scripts only)
        return ["OP_ROT", "OP_SWAP", "OP_TOALTSTACK", "OP_TOALTSTACK",
                lt.EMPTY_LEAF_HASH, "OP_TOALTSTACK"]
    return ["OP_TOALTSTACK", lt.EMPTY_LEAF_HASH, "OP_TOALTSTACK"]


def sparse_teardown():
    """Drop the sparse bookkeeping from the altstack (above m / m r)."""
    n = 3 if COMPRESSION["S"] == "bitmap" else 2
    return ["OP_FROMALTSTACK", "OP_DROP"] * n


def check_old_root_from_alt(profile):
    """[T oh os nh ns] -> [T nh ns]; requires os == input amount, oh == alt root."""
    return (["OP_2SWAP", SEL_IN_AMOUNT, "OP_TX", "OP_NUMEQUALVERIFY"] +
            (sparse_teardown() if profile == "S" else []) +
            ["OP_FROMALTSTACK", "OP_EQUALVERIFY"])


def check_prev_root_from_alt(profile):
    """[T oh os nh ns] | ... nh_prev ns_prev -> [T nh ns]; chained steps."""
    return (["OP_2SWAP"] + (sparse_teardown() if profile == "S" else []) +
            ["OP_FROMALTSTACK", "OP_NUMEQUALVERIFY",
             "OP_FROMALTSTACK", "OP_EQUALVERIFY"])


def final_output(depth):
    """[T nh ns] (alt: m) -> [1]; output 0 is (ns, tree_spk(nh, m)) unless nh == E_D."""
    e_d = lt.empty_node(depth)[0]
    return (["OP_ROT", "OP_DROP",
             "OP_OVER", e_d, "OP_EQUAL",
             "OP_IF", "OP_2DROP", "OP_FROMALTSTACK", "OP_DROP", "OP_1",
             "OP_ELSE", "OP_SWAP", "OP_FROMALTSTACK"] + tree_spk() +
            ["OP_0", SEL_OUT_SINGLE, "OP_TX", "OP_ROT", "OP_EQUALVERIFY",
             "OP_NUMEQUAL", "OP_ENDIF"])


def tower_auth(tree_id):
    """The owner branch of EXIT_K^t (spec 7.2 rule 7), shared with the CCV
    tier's 0xC2 scripts: [leaf sig] -> [leaf], where sig MUST be a BIP-340
    signature by leaf.owner_key over H_exit(tree_id || body(leaf)), checked
    with OP_CHECKSIGFROMSTACK. The message names the leaf without its
    amount (LEAF_BODY) and the lineage, not the transaction, so whoever
    holds the signature can assemble the exit against any later root, and
    an amount-only increase by REWRITE_h rule 3 leaves it valid; the
    covenant fixes everything else (the leaf against the root, output 0,
    the exact payout of the leaf's current amount). tree_id is a constant
    of the script, as in CLAIM."""
    assert len(tree_id) == 32
    return (["OP_OVER"] + LEAF_BODY +                        # leaf sig body
            [tree_id, "OP_SWAP", "OP_CAT"] +                 # leaf sig (tree_id||body)
            tagged(EXIT_PREFIX) +                            # leaf sig msg
            [2, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR",   # leaf sig msg owner_key
             "OP_CHECKSIGFROMSTACK", "OP_VERIFY"])           # leaf


def exit_auth(tower=False, tree_id=None):
    """The authorisation of one exit block: [leaf sig is_evict] -> [leaf].

    The eviction branch checks a transaction signature by evictor_key
    under the lock time; the owner branch checks a transaction signature
    by owner_key, or with tower=True (EXIT_K^t, spec 7.2 rule 7) the
    off-chain authorisation of tower_auth. The plain form is byte for
    byte the one every tier shipped before 0.12.1."""
    s = ["OP_DUP", "OP_TOALTSTACK",                     # | ... is_evict
         "OP_IF",
         "OP_OVER", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
         "OP_CHECKLOCKTIMEVERIFY", "OP_DROP",
         "OP_OVER", OFF_EVICTOR_KEY, 32, "OP_SUBSTR"]
    if tower:
        s += ["OP_CHECKSIGVERIFY",                      # leaf
              "OP_ELSE"] + tower_auth(tree_id) + ["OP_ENDIF"]
    else:
        s += ["OP_ELSE",
              "OP_OVER", OFF_OWNER_KEY, 32, "OP_SUBSTR",
              "OP_ENDIF",
              "OP_CHECKSIGVERIFY"]                      # leaf
    return s


def exit_block(profile, depth, out_index, exact=False, tower=False, tree_id=None):
    """One exit. Stack: [path] leaf sig is_evict | ... -> T oh os nh ns (after levels).

    exact=True is the EXIT_K^= variant (spec 7.2 rule 6): the payout must
    equal leaf.amount for owner exits as well as evictions, which trees
    hosting channel leaves use (Appendix C.6.1). tower=True is EXIT_K^t
    (7.2 rule 7): the owner's authorisation is the off-chain signature of
    tower_auth over tree_id, and the payout is exact (the variant implies
    exact; there is no transaction signature to consent to a shortfall)."""
    if tower:
        exact = True
    s = exit_auth(tower, tree_id) + [                   # leaf
         "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",
         out_index, SEL_OUT_SINGLE, "OP_TX",            # leaf out_amt out_spk
         P2TR_PREFIX, 3, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_CAT",
         "OP_EQUALVERIFY",                              # leaf out_amt
         "OP_OVER", 8, "OP_LEFT",                       # leaf out_amt leaf_amt
         "OP_FROMALTSTACK"]                             # ... is_evict
    if exact:
        s += ["OP_DROP", "OP_NUMEQUALVERIFY"]           # leaf   (exact for both)
    else:
        s += ["OP_IF", "OP_NUMEQUALVERIFY",
              "OP_ELSE", "OP_LESSTHANOREQUAL", "OP_VERIFY", "OP_ENDIF"]  # leaf
    if profile == "S":
        s += leaf_pos() + sparse_setup()                # leaf              | pos E_0
    s += leaf_acc() + [                                 # oh os
         NODE_PREFIX, "OP_ROT", "OP_ROT",               # T oh os
         lt.EMPTY_LEAF_HASH, "OP_0"]                    # T oh os nh ns
    return s + levels(profile, depth)


def exit_script(depth, k=1, profile="D", exact=False, tower=False, tree_id=None):
    """EXIT_K: K sequential exits paying outputs 1..K.

    witness (bottom..top) = [block_K] ... [block_1] root m
    block_i = [dir sc]*D (dense) or [sc]*D (sparse), then leaf_i sig_i is_evict_i
    exact=True selects the exact-payout variant (spec 7.2 rule 6).
    tower=True selects EXIT_K^t (7.2 rule 7), the exact-payout exit whose
    owner branch takes the off-chain authorisation over tree_id (a
    constant of the script) in place of a transaction signature; one
    authorisation per block, so anyone holding K of them assembles the
    transaction.
    """
    assert not tower or tree_id is not None
    s = prologue()
    s += exit_block(profile, depth, 1, exact, tower, tree_id) + check_old_root_from_alt(profile)   # T nh ns | m
    for i in range(2, k + 1):
        s += ["OP_SWAP", "OP_TOALTSTACK", "OP_TOALTSTACK", "OP_DROP"]  # | m nh ns
        s += exit_block(profile, depth, i, exact, tower, tree_id) + check_prev_root_from_alt(profile)
    return s + final_output(depth)


def join_block(profile, depth, height):
    """One join step. Stack (dense): [path] new_hash new_sum8 -> T oh os nh ns after levels.
    Stack (sparse, height 0): [sc*D] leaf -> T oh os nh ns after levels."""
    if profile == "D":
        e_h = lt.empty_node(height)[0]
        s = ["OP_SIZE", 8, "OP_EQUALVERIFY",
             "OP_OVER", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",
             NODE_PREFIX, "OP_ROT", "OP_ROT",           # T new_h new_s8
             e_h, "OP_0", "OP_2SWAP"]                   # T E_h 0 new_h new_s8
        return s + levels("D", depth, height)
    assert height == 0
    s = ["OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY"]
    s += leaf_pos() + sparse_setup()                    # leaf               | pos E_0
    s += leaf_acc() + [NODE_PREFIX, "OP_ROT", "OP_ROT",  # T nh ns
          lt.EMPTY_LEAF_HASH, "OP_0", "OP_2SWAP"]       # T E_0 0 nh ns
    return s + levels("S", depth)


def join_script(depth, height, operator_key, profile="D", k=1):
    """JOIN_h (k = 1): graft one subtree of height h (dense) or insert one leaf
    (sparse, h = 0).  JOINK_k (h = 0): k sequential single-leaf insertions.

    witness (bottom..top) = [block_k] ... [block_1] sig root m
      dense block  = [dir sc]*(D-h) new_hash new_sum8
      sparse block = [sc]*D leaf
    """
    s = prologue()                                       # ... sig | m r
    s += [operator_key, "OP_CHECKSIGVERIFY"]
    s += join_block(profile, depth, height) + check_old_root_from_alt(profile)
    for _ in range(2, k + 1):
        s += ["OP_SWAP", "OP_TOALTSTACK", "OP_TOALTSTACK", "OP_DROP"]  # | m nh ns
        s += join_block(profile, depth, height) + check_prev_root_from_alt(profile)
    return s + final_output(depth)


def update_script(depth, operator_key, profile="D", exit_consent=False):
    """UPDATE: witness = [path] old_leaf new_leaf owner_sig op_sig root m

    exit_consent=True is the UPDATE^x variant (spec 7.4 rule 5): the witness
    carries one more signature directly above op_sig,
    [path] old_leaf new_leaf owner_sig op_sig exit_sig root m,
    which MUST be valid over the same transaction by old_leaf.exit_key.
    """
    s = prologue()                                       # old new osig opsig [xsig] | m r
    if exit_consent:
        s += [4, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR",
              "OP_CHECKSIGVERIFY"]                       # old new osig opsig
    s += [operator_key, "OP_CHECKSIGVERIFY",             # old new osig
          2, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR", "OP_CHECKSIGVERIFY",  # old new
          "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",
          "OP_SWAP", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY"]  # new old
    if profile == "S":
        # both leaves must derive the same position
        s += leaf_pos() + ["OP_ROT"] + leaf_pos() + ["OP_ROT", "OP_EQUALVERIFY", "OP_SWAP"]  # new old  (pos on alt below)
        # stack now: new old ; re-derive pos for the alt from old
        s += leaf_pos() + sparse_setup()                 # new old            | pos E_0
    s += [NODE_PREFIX, "OP_ROT", "OP_ROT"]               # T new old
    s += leaf_acc() + [                                  # T new oh os
          "OP_ROT"] + leaf_acc()                         # T oh os nh ns
    s += levels(profile, depth)
    return s + check_old_root_from_alt(profile) + final_output(depth)


def claim_script(depth, tree_id, profile="D", hashlock=False, exit_consent=False,
                 dust_min=lt.DUST_MIN):
    """CLAIM (spec 7.5), or CLAIM^h (7.5.1) with hashlock=True.

    Witness: [claim path] [source path] src_leaf claim_leaf voucher_sig
    [preimage] [exit_sig] root m. The voucher message binds `tree_id`, a
    32-byte constant of the script fixed at tree creation (6.2), never a
    witness element: H_voucher(tree_id || src || claim). With hashlock=True
    the witness carries a 32-byte preimage below root and the signed
    message gains SHA256(preimage) as a fourth field under a separate tag.
    The script never compares the payment hash to a witness copy: it
    computes it from the preimage and feeds it to the message, so a wrong
    preimage fails as a bad signature.

    exit_consent=True is the CLAIM^x variant (spec 7.5.3): the element
    directly below root is one more signature, exit_sig, which MUST be valid
    over the transaction by src_leaf.exit_key, exactly as UPDATE^x (7.4 rule
    5) adds exit-key consent to UPDATE. Both flags together give CLAIM^hx.

    dust_min is the tree's DUST_MIN (6.2), a constant of the script: the
    claim leaf's amount and a non-zero residual are at least it (7.5 rule 6).
    """
    return _carve_script(depth, profile, "hashlock" if hashlock else "voucher",
                         exit_consent, tree_id, dust_min)


def split_script(depth, profile="D", dust_min=lt.DUST_MIN):
    """SPLIT (spec 7.5.2): CLAIM authorised by the owner's transaction
    signature instead of a voucher.

    Witness: [claim path] [source path] src_leaf new_leaf owner_sig root m.
    The steps, the seq increment, the drained-source rule and conservation
    are exactly CLAIM's; only the authorisation differs, which is why this
    shares CLAIM's body. It needs no OP_CHECKSIGFROMSTACK, so unlike CLAIM
    it is not barred from the MIN tier on opcode grounds.
    """
    return _carve_script(depth, profile, "owner", dust_min=dust_min)


def voucher_auth(tree_id, hashlock=False):
    """The voucher check of CLAIM and CLAIM^h (spec 7.5 rule 1, 7.5.1 rule
    1), shared with the CCV tier: [src claim vsig] -> [src claim], with
    SHA256(preimage) parked on the altstack beforehand under hashlock.

    The message is H_voucher(tree_id || body(src) || claim), tree_id a
    constant of the script, so the check needs no copy of m: the prologue
    parks m and r as every other script does. The source leaf enters the
    message without its amount (LEAF_BODY), so an amount-only increase by
    REWRITE_h rule 3 does not void an outstanding voucher; the carve body
    still checks the claim against the leaf's current amount, and seq,
    which every redemption advances, keeps the voucher single-use. The
    claim leaf is bound in full.
    """
    assert len(tree_id) == 32
    s = [2, "OP_PICK"] + LEAF_BODY + [2, "OP_PICK", "OP_CAT",    # src claim vsig (body||claim)
         tree_id, "OP_SWAP", "OP_CAT"]                           # src claim vsig (tree_id||body||claim)
    if hashlock:
        s += ["OP_FROMALTSTACK", "OP_CAT"]                       # ... (tree_id||body||claim||phash)
    s += tagged(VOUCHER_H_PREFIX if hashlock else VOUCHER_PREFIX)  # src claim vsig msg
    return s + [3, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR",
                "OP_CHECKSIGFROMSTACK", "OP_VERIFY"]             # src claim


def _carve_script(depth, profile, auth, exit_consent=False, tree_id=None, dust_min=lt.DUST_MIN):
    """Shared body of CLAIM, CLAIM^h and SPLIT: carve a new leaf out of an
    existing one. `auth` selects the authorisation and nothing else.

    exit_consent=True (CLAIM^x, CLAIM^hx; spec 7.5.3) consumes one more
    witness element, exit_sig, directly below root, before anything else,
    checked against src_leaf.exit_key, so every stack depth below is as in
    the plain form. Seven bytes over the plain script in either form, as
    UPDATE^x over UPDATE.
    """
    assert auth in ("voucher", "hashlock", "owner")
    hashlock = auth == "hashlock"
    s = prologue()                                               # src claim sig [pre] [xsig] | m r
    if exit_consent:
        # src is 3 deep under xsig (4 with the preimage in between)
        s += [4 if hashlock else 3, "OP_PICK",
              OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_CHECKSIGVERIFY"]  # src claim sig [pre]
    if auth == "owner":
        # the owner signs the transaction, so no message is rebuilt
        s += [2, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR",      # src claim sig owner_key
              "OP_CHECKSIGVERIFY"]                               # src claim
        return s + _carve_body(depth, profile, dust_min)
    if hashlock:
        # park SHA256(preimage) on the altstack so every depth below is as in CLAIM
        s += ["OP_SIZE", 32, "OP_EQUALVERIFY", "OP_SHA256",
              "OP_TOALTSTACK"]                                   # src claim vsig | m r phash
    return s + voucher_auth(tree_id, hashlock) + _carve_body(depth, profile, dust_min)


def carve_leaf_rules(dust_min=lt.DUST_MIN):
    """Opens every carve body: [src claim] -> [src claim]. Both leaves are
    116 bytes, and the claim leaf is no easier to keep than the source
    (spec 7.5 rule 5): its evictor_key equals the source's and its
    evict_after is no later. Without this an owner facing eviction could
    move its balance into a leaf with a NUMS evictor or a far lease, and
    anyone could plant a NUMS leaf in a cohort's empty slot and block
    EVICT_SUBTREE_h on it for good. The claim leaf's amount is at least
    DUST_MIN (7.5 rule 6): a leaf below the dust threshold can be removed
    only by a transaction no default node relays, so it would block its
    cohort's sweep and every graft over it for the life of the tree.
    Shared with the CCV tier."""
    return ["OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",
            "OP_SWAP", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY", "OP_SWAP",   # src claim
            "OP_2DUP", OFF_EVICTOR_KEY, 32, "OP_SUBSTR",
            "OP_SWAP", OFF_EVICTOR_KEY, 32, "OP_SUBSTR", "OP_EQUALVERIFY",  # claim.evk == src.evk
            "OP_2DUP", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
            "OP_SWAP", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
            "OP_LESSTHANOREQUAL", "OP_VERIFY",                               # claim.ea <= src.ea
            dust_min, "OP_OVER", 8, "OP_LEFT", "OP_LESSTHANOREQUAL", "OP_VERIFY"]   # DUST_MIN <= claim.amt


def drain_rule(dust_min=lt.DUST_MIN):
    """[T oh os nh ns] -> [T oh os nh' ns]: the drained-source rule of spec
    7.5 rule 2 with the residual floor of rule 6. A residual of zero makes
    the new node E_0; any other residual is at least DUST_MIN. The tokens
    are numerics-neutral (ns is a number in every tier), so the MID, MIN
    and CCV carves share them."""
    return ["OP_DUP", "OP_NOT", "OP_IF", "OP_SWAP", "OP_DROP", lt.EMPTY_LEAF_HASH, "OP_SWAP",
            "OP_ELSE", dust_min, "OP_OVER", "OP_LESSTHANOREQUAL", "OP_VERIFY", "OP_ENDIF"]


def _carve_body(depth, profile, dust_min=lt.DUST_MIN):
    """Everything after the authorisation check: both steps and FINAL.
    Stack on entry: src claim ; altstack: m r."""
    s = carve_leaf_rules(dust_min) + [                                # src claim
          # new_src = le64(src.amt - claim.amt) || src[8:112] || le32(src.seq + 1)
          "OP_OVER", 8, "OP_LEFT", "OP_OVER", 8, "OP_LEFT", "OP_SUB"] + LE64 + [
          2, "OP_PICK", OFF_EXIT_KEY, OFF_SEQ - OFF_EXIT_KEY, "OP_SUBSTR", "OP_CAT",
          2, "OP_PICK", OFF_SEQ, LEN_SEQ, "OP_SUBSTR", "OP_1ADD",
          "OP_SIZE", 4, "OP_LESSTHANOREQUAL", "OP_VERIFY"] + PAD4 + ["OP_CAT",  # src claim new_src
          # park claim_leaf on the altstack underneath root: alt = m claim root
          "OP_FROMALTSTACK", "OP_ROT", "OP_TOALTSTACK", "OP_TOALTSTACK"]  # src new_src
    if profile == "S":
        s += ["OP_OVER"] + leaf_pos() + ["OP_NIP"] + sparse_setup()  # src new_src | .. pos E_0
    s += [NODE_PREFIX, "OP_ROT", "OP_ROT",                       # T src new_src
          "OP_SWAP"] + leaf_acc() + [                            # T new_src oh os
          "OP_ROT"] + leaf_acc()                                 # T oh os nh ns
    s += drain_rule(dust_min)                                    # drained -> E_0, else ns >= DUST_MIN
    s += levels(profile, depth)
    s += check_old_root_from_alt(profile)                        # T nh1 ns1 | m claim
    s += ["OP_FROMALTSTACK",                                     # T nh1 ns1 claim
          2, "OP_ROLL", 2, "OP_ROLL",                            # T claim nh1 ns1
          "OP_SWAP", "OP_TOALTSTACK", "OP_TOALTSTACK"]           # T claim | m nh1 ns1
    if profile == "S":
        s += leaf_pos() + sparse_setup()                         # T claim | m nh1 ns1 pos E_0
    s += leaf_acc() + [                                          # T ch cs
          lt.EMPTY_LEAF_HASH, "OP_0", "OP_2SWAP"]                # T E_0 0 ch cs
    s += levels(profile, depth)
    s += check_prev_root_from_alt(profile)                       # T nh2 ns2 | m
    return s + final_output(depth)


# ---------------------------------------------------------------------------
# Pending-leaf receive (design/pending-receive.md): the merge claim CLAIM^m
# and CLAIM^hm (R2) and the reclaim RECLAIM_1 (R1). A tree that carries
# R1 names RECLAIM_KEY at creation, the operator's and distinct from
# OPERATOR_KEY; a leaf is reclaimable when its evictor_key is RECLAIM_KEY.
# ---------------------------------------------------------------------------
def merge_script(depth, tree_id, hashlock=False, reclaim_key=None, dust_min=lt.DUST_MIN):
    """CLAIM^m (R2), or CLAIM^hm with hashlock=True: lower the source to an
    absolute amount Y and give the difference to its sibling. Dense profile
    only.

    witness (bottom..top) = [dir sc]*(D-1)  left right src_is_left Y vsig [preimage] r m

    left and right are the two leaves of an aligned pair, its node proven
    at height 1; src_is_left (empty or 0x01) names the source; Y is the
    source's new amount as le64. The voucher is a signature by
    src.owner_key over H_voucher_m(tree_id || body(src) ||
    Y [|| SHA256(preimage)]), checked with OP_CHECKSIGFROMSTACK. The
    script requires tgt.owner_key == tgt.exit_key == src.exit_key, neither leaf at
    SEQ_FINAL, tgt not reclaimable (when the tree has a RECLAIM_KEY),
    Y < src.amount, and Y zero (the position becomes E_0) or at least
    DUST_MIN. Both leaves change in their amounts only, so a merge voids
    no voucher, and a replayed or older voucher moves nothing once the
    source holds Y or less.

    What has been paid is recorded in the source. The target's owner can
    carve the target without the operator and write any body at any
    amount back into its slot, so nothing about the target can carry that
    record, and the message does not name the target's body.
    """
    assert len(tree_id) == 32 and depth >= 1
    s = prologue()                                                   # L R f Y v [pre] | m r
    if hashlock:
        s += ["OP_SIZE", 32, "OP_EQUALVERIFY", "OP_SHA256", "OP_TOALTSTACK"]   # | m r ph
    s += [2, "OP_ROLL", "OP_DUP", "OP_TOALTSTACK",                  # L R Y v f | .. f
          "OP_NOTIF", "OP_2SWAP", "OP_SWAP", "OP_2SWAP", "OP_ENDIF",  # S T Y v
          3, "OP_PICK", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY", "OP_DROP",
          2, "OP_PICK", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY", "OP_DROP",
          "OP_OVER", "OP_SIZE", 8, "OP_EQUALVERIFY", "OP_DROP",      # S T Y v (sizes)
          3, "OP_PICK"] + LEAF_BODY + [
          2, "OP_PICK", "OP_CAT", tree_id, "OP_SWAP", "OP_CAT"]      # S T Y v (tid||bS||Y)
    if hashlock:
        s += ["OP_FROMALTSTACK", "OP_FROMALTSTACK", "OP_SWAP", "OP_TOALTSTACK",  # .. ph | .. f
              "OP_CAT"]
    s += tagged(VOUCHER_HM_PREFIX if hashlock else VOUCHER_M_PREFIX) + [      # S T Y v msg
          4, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR",
          "OP_CHECKSIGFROMSTACK", "OP_VERIFY",                       # S T Y
          # the target is owned by and exits to the source's exit key (one
          # compare of tgt[8:72] = exit_key||owner_key), and neither leaf is final
          "OP_OVER", OFF_EXIT_KEY, 64, "OP_SUBSTR",
          3, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_DUP", "OP_CAT", "OP_EQUALVERIFY",
          "OP_OVER", 4, "OP_RIGHT", SEQ_FINAL_BYTES, "OP_EQUAL", "OP_NOT", "OP_VERIFY",
          2, "OP_PICK", 4, "OP_RIGHT", SEQ_FINAL_BYTES, "OP_EQUAL", "OP_NOT", "OP_VERIFY"]
    if reclaim_key is not None:
        s += ["OP_OVER", OFF_EVICTOR_KEY, 32, "OP_SUBSTR", reclaim_key,
              "OP_EQUAL", "OP_NOT", "OP_VERIFY"]                     # target not reclaimable
    s += [2, "OP_PICK", 8, "OP_LEFT", "OP_OVER", "OP_SUB",           # S T Y d   (d = src.amt - Y; OP_SUB fails below 0)
          "OP_1", "OP_OVER", "OP_LESSTHANOREQUAL", "OP_VERIFY",      # d >= 1
          2, "OP_PICK", 8, "OP_LEFT", "OP_ADD"] + LE64 + [           # S T Y le64(tgt.amt + d)
          2, "OP_PICK"] + LEAF_BODY + ["OP_CAT",                     # S T Y newT
          "OP_SWAP", 3, "OP_PICK"] + LEAF_BODY + ["OP_CAT",          # S T newT newS
          "OP_SWAP",                                                 # S T newS newT
          NODE_PREFIX, 4, "OP_ROLL", 4, "OP_ROLL", 4, "OP_ROLL", 4, "OP_ROLL"]  # P S T newS newT
    s += leaf_acc() + ["OP_ROT"] + leaf_acc() + drain_rule(dust_min) + [   # P S T nT nS
          4, "OP_ROLL"] + leaf_acc() + [                             # P S nT nS oT
          6, "OP_ROLL"] + leaf_acc() + [                             # P nT nS oT oS
          "OP_FROMALTSTACK",
          "OP_IF", 5, "OP_ROLL", 5, "OP_ROLL", 5, "OP_ROLL", 5, "OP_ROLL",
          7, "OP_ROLL", 7, "OP_ROLL",                                # P oS nS oT nT  (source left)
          "OP_ELSE", 3, "OP_ROLL", 3, "OP_ROLL", 7, "OP_ROLL", 7, "OP_ROLL",
          5, "OP_ROLL", 5, "OP_ROLL", 7, "OP_ROLL", 7, "OP_ROLL",    # P oT nT oS nS  (source right)
          "OP_ENDIF"] + _hash_step2(8)                               # P poh pos pnh pns
    s += levels("D", depth, 1)
    return s + check_old_root_from_alt("D") + final_output(depth)


def reclaim_script(depth, reclaim_key, profile="D"):
    """RECLAIM_1 (R1): the operator removes a reclaimable leaf after its
    deadline with no payout. witness (bottom..top) = [path] leaf sig r m.

    The leaf's evictor_key MUST be RECLAIM_KEY, the lock time at least its
    evict_after, and sig a transaction signature by RECLAIM_KEY. The new
    node is E_0 and output 0 carries S - leaf.amount; nothing else is
    constrained, so the leaf's value is the transaction's to spend. It is
    EXIT_1's eviction branch with the payout check removed."""
    assert len(reclaim_key) == 32
    s = prologue() + ["OP_OVER", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",   # leaf sig leaf
         OFF_EVICTOR_KEY, 32, "OP_SUBSTR", reclaim_key, "OP_EQUALVERIFY",  # leaf sig
         "OP_OVER", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
         "OP_CHECKLOCKTIMEVERIFY", "OP_DROP",
         reclaim_key, "OP_CHECKSIGVERIFY"]                           # leaf
    if profile == "S":
        s += leaf_pos() + sparse_setup()
    s += leaf_acc() + [NODE_PREFIX, "OP_ROT", "OP_ROT", lt.EMPTY_LEAF_HASH, "OP_0"]
    return s + levels(profile, depth) + check_old_root_from_alt(profile) + final_output(depth)


# ---------------------------------------------------------------------------
# Channel-leaf HTLC outputs (Appendix C.4.1). These are not covenants and not
# part of a tree's taptree: they are the two leaves of an HTLC output in a
# settlement transaction, resolved by one ordinary transaction at spend time
# (C.4.2). They live here because spec 13.9 composes an HTLC_SUCCESS with a
# hash-locked voucher (7.5.1) over one payment hash, and the preimage
# discipline has to be identical on both legs for that to work.
# ---------------------------------------------------------------------------

def htlc_success_script(payment_hash, claim_key):
    """HTLC_SUCCESS (C.4.1). Witness: <claim_sig> <preimage>.

    The 32-byte size check is the same one CLAIM^h applies (7.5.1), which is
    what lets one preimage settle both legs of a swap.
    """
    assert len(payment_hash) == 32 and len(claim_key) == 32
    return ["OP_SIZE", 32, "OP_EQUALVERIFY", "OP_SHA256",
            payment_hash, "OP_EQUALVERIFY",
            claim_key, "OP_CHECKSIG"]


def htlc_timeout_script(cltv_expiry, claim_key):
    """HTLC_TIMEOUT (C.4.1). Witness: <claim_sig>."""
    assert len(claim_key) == 32 and 0 <= cltv_expiry < 500_000_000
    return [cltv_expiry, "OP_CHECKLOCKTIMEVERIFY", "OP_DROP",
            claim_key, "OP_CHECKSIG"]


def all_scripts(depth, operator_key, join_heights=(0,), exit_ks=(1,), profile="D", join_ks=(2,),
                tree_id=None, dust_min=lt.DUST_MIN):
    """Return ordered dict name -> token list for a tree's reference script
    set (spec 6.2). tree_id is the tree's 32-byte voucher binding (6.2),
    which CLAIM carries as a constant, and dust_min its DUST_MIN."""
    out = {f"EXIT_{k}": exit_script(depth, k, profile) for k in exit_ks}
    for h in (join_heights if profile == "D" else (0,)):
        out[f"JOIN_{h}"] = join_script(depth, h, operator_key, profile)
    for k in join_ks:
        out[f"JOINK_{k}"] = join_script(depth, 0, operator_key, profile, k)
    out["UPDATE"] = update_script(depth, operator_key, profile)
    out["CLAIM"] = claim_script(depth, tree_id, profile, dust_min=dust_min)
    return out


# ---------------------------------------------------------------------------
# Minimal opcode inventory variant (spec section 4.5): BIP-342 base ops,
# BIP-441 numeric semantics, OP_CAT, OP_TX and BIP-449 OP_TWEAKADD only.
# No OP_SUBSTR/LEFT/RIGHT (fields arrive separately and are re-joined with
# OP_CAT under OP_SIZE checks), no padding opcode (PAD8 is `2^64 OP_ADD`),
# no EC point opcodes (OP_TWEAKADD does both taproot-style tweaks).
# ---------------------------------------------------------------------------
NUMS_X = lt.NUMS_X
CONST_NAMES[NUMS_X] = "<NUMS_X>"


def tree_spk_min():
    """[r m] -> [spk]   using OP_TWEAKADD ([tweak32 pubkey32] -> x(P + t*G))."""
    return (["OP_SWAP"] + tagged(STATE_PREFIX) +            # m t
            [NUMS_X, "OP_TWEAKADD",                          # m x(P)
             "OP_TUCK", "OP_SWAP", "OP_CAT"] +               # x(P) (x(P)||m)
            tagged(TAPTWEAK_PREFIX) +                        # x(P) t2
            ["OP_SWAP", "OP_TWEAKADD",                       # x(Q)
             P2TR_PREFIX, "OP_SWAP", "OP_CAT"])              # spk


def level_min():
    """Dense level with the sibling as two elements. Stack:
    dir sh ss8 T oh os nh ns  ->  T oh' os' nh' ns'
    """
    return [
        7, "OP_ROLL", 7, "OP_ROLL", 7, "OP_ROLL",      # T oh os nh ns dir sh ss8
        "OP_SIZE", 8, "OP_EQUALVERIFY",
        "OP_OVER", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",
        "OP_DUP", "OP_TOALTSTACK",                     # | ss8
        "OP_SWAP", "OP_OVER"] + PAD8 + ["OP_CAT",      # ... dir ss8 sc      (sc = sh||enc64(ss))
        "OP_SWAP",                                     # T oh os nh ns dir sc ss8
        3, "OP_ROLL", "OP_TUCK", "OP_ADD",             # T oh os nh dir sc ns ns'
        "OP_TOALTSTACK"] + PAD8 + [                    # T oh os nh dir sc ns9
        3, "OP_ROLL", "OP_SWAP", "OP_CAT",             # T oh os dir sc nc
        "OP_OVER", "OP_SWAP", 3, "OP_PICK",
        "OP_NOTIF", "OP_SWAP", "OP_ENDIF", "OP_CAT",   # T oh os dir sc pre_n
        5, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",
        "OP_TOALTSTACK",
        "OP_FROMALTSTACK", "OP_FROMALTSTACK", "OP_FROMALTSTACK",  # T oh os dir sc nh' ns' ss8
        5, "OP_ROLL", "OP_TUCK", "OP_ADD",             # T oh dir sc nh' ns' os os'
        "OP_TOALTSTACK"] + PAD8 + [
        5, "OP_ROLL", "OP_SWAP", "OP_CAT",             # T dir sc nh' ns' oc
        3, "OP_ROLL", "OP_SWAP", 4, "OP_ROLL",
        "OP_NOTIF", "OP_SWAP", "OP_ENDIF", "OP_CAT",
        3, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",
        "OP_FROMALTSTACK", "OP_2SWAP",
    ]


def exit_script_min(depth):
    """EXIT_1 with the minimal inventory.

    witness (bottom..top) = [dir sh ss8]*D  amount8 exit_key owner_key
                            evictor_key evict_after4 nonce4 seq4  sig is_evict  r m
    """
    e_d = lt.empty_node(depth)[0]
    s = [SEL_CURR_INPUT, "OP_TX", "OP_0", "OP_NUMEQUALVERIFY",
         "OP_2DUP"] + tree_spk_min() + [SEL_IN_SPK, "OP_TX", "OP_EQUALVERIFY",
         "OP_TOALTSTACK", "OP_TOALTSTACK"]                    # ...fields sig is_evict | m r
    s += ["OP_DUP", "OP_TOALTSTACK",                          # | m r is_evict
          "OP_IF",                                             # amt ek ok evk ea nonce seq sig
          3, "OP_PICK", "OP_CHECKLOCKTIMEVERIFY", "OP_DROP",
          4, "OP_PICK",                                        # ... sig evk
          "OP_ELSE",
          5, "OP_PICK",                                        # ... sig ok
          "OP_ENDIF",
          "OP_CHECKSIGVERIFY",                                 # amt ek ok evk ea nonce seq
          # field sizes
          "OP_SIZE", 4, "OP_EQUALVERIFY",                      # seq
          "OP_OVER", "OP_SIZE", 4, "OP_EQUALVERIFY", "OP_DROP",  # nonce
          2, "OP_PICK", "OP_SIZE", 4, "OP_EQUALVERIFY", "OP_DROP",  # ea
          3, "OP_PICK", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",  # evk
          4, "OP_PICK", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",  # ok
          5, "OP_PICK", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",  # ek
          6, "OP_PICK", "OP_SIZE", 8, "OP_EQUALVERIFY", "OP_DROP",   # amt
          # keep amount and exit_key, join the rest
          6, "OP_PICK", "OP_TOALTSTACK", 5, "OP_PICK", "OP_TOALTSTACK",  # | m r is_evict amt ek
          "OP_CAT", "OP_CAT", "OP_CAT", "OP_CAT", "OP_CAT", "OP_CAT",   # leaf
          ] + tagged(LEAF_PREFIX) + [                          # oh
          # payout output 1
          1, SEL_OUT_SINGLE, "OP_TX",                          # oh amt1 spk1
          P2TR_PREFIX, "OP_FROMALTSTACK", "OP_CAT", "OP_EQUALVERIFY",  # oh amt1     | m r is_evict amt
          "OP_FROMALTSTACK", "OP_FROMALTSTACK",                 # oh amt1 amt is_evict | m r
          ]
    # want (amt1 == amt) if evicting, else (amt1 <= amt)
    s += ["OP_IF", "OP_2DUP", "OP_NUMEQUALVERIFY",
          "OP_ELSE", "OP_2DUP", "OP_LESSTHANOREQUAL", "OP_VERIFY", "OP_ENDIF",  # oh amt1 amt
          "OP_NIP",                                             # oh os        | m r
          NODE_PREFIX, "OP_ROT", "OP_ROT",                      # T oh os
          lt.EMPTY_LEAF_HASH, "OP_0"]                           # T oh os nh ns
    for _ in range(depth):
        s += level_min()
    s += ["OP_2SWAP", SEL_IN_AMOUNT, "OP_TX", "OP_NUMEQUALVERIFY",
          "OP_FROMALTSTACK", "OP_EQUALVERIFY",                  # T nh ns | m
          "OP_ROT", "OP_DROP",
          "OP_OVER", e_d, "OP_EQUAL",
          "OP_IF", "OP_2DROP", "OP_FROMALTSTACK", "OP_DROP", "OP_1",
          "OP_ELSE", "OP_SWAP", "OP_FROMALTSTACK"] + tree_spk_min() + [
          "OP_0", SEL_OUT_SINGLE, "OP_TX", "OP_ROT", "OP_EQUALVERIFY",
          "OP_NUMEQUAL", "OP_ENDIF"]
    return s


# ---------------------------------------------------------------------------
# Shape-specialised multiproof: EVICT_SUBTREE_h (dense profile).
#
# Sweeps every leaf of an aligned subtree of height h whose leaves name
# OPERATOR_KEY as evictor and whose evict_after has passed. The subtree's
# 2^h - 1 internal hashes are computed once (a fixed post-order program),
# the new node is the constant E_h, and one operator signature covers the
# transaction. Positions that are already empty are supplied as an empty
# witness element and produce no payout. Payouts fill outputs 1.. in leaf
# order; the running output index lives on the altstack so OP_TX can take
# it dynamically.
# ---------------------------------------------------------------------------
def _leaf_step(operator_key):
    """[T ... leaf_or_empty] | .. m r idx  ->  [T ... oh os] | .. m r idx'"""
    return ["OP_SIZE", "OP_0NOTEQUAL",
            "OP_IF",
            "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",
            "OP_DUP", OFF_EVICTOR_KEY, 32, "OP_SUBSTR", operator_key, "OP_EQUALVERIFY",
            "OP_DUP", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
            "OP_CHECKLOCKTIMEVERIFY", "OP_DROP",
            "OP_FROMALTSTACK", "OP_DUP", "OP_1ADD", "OP_TOALTSTACK",   # leaf idx
            SEL_OUT_SINGLE, "OP_TX",                                    # leaf amt spk
            P2TR_PREFIX, 3, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_CAT",
            "OP_EQUALVERIFY",                                           # leaf amt
            "OP_OVER", 8, "OP_LEFT", "OP_NUMEQUALVERIFY",               # leaf   (exact payout)
            ] + leaf_acc() + [                                          # oh os
            "OP_ELSE",
            "OP_DROP", lt.EMPTY_LEAF_HASH, "OP_0",                      # E_0
            "OP_ENDIF"]


def _hash_step(t_depth):
    """[T ... lh ls rh rs] -> [T ... ph ps]; T is t_depth elements below rs."""
    return [2, "OP_PICK", "OP_OVER", "OP_ADD", "OP_TOALTSTACK",         # lh ls rh rs | ps
            ] + PAD8 + ["OP_CAT",                                       # lh ls rc
            "OP_SWAP"] + PAD8 + ["OP_ROT", "OP_SWAP", "OP_CAT",          # rc (lh||ls9)
            "OP_SWAP", "OP_CAT",                                        # pre
            t_depth - 3, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256",    # ph
            "OP_FROMALTSTACK"]                                          # ph ps


def evict_subtree_script(depth, height, operator_key):
    """witness (bottom..top) = [dir sc]*(D-h)  leaf_{2^h-1} ... leaf_0  sig  r  m
    (leaf_0 on top; each leaf element is 116 bytes or empty)."""
    assert 1 <= height <= depth
    s = prologue() + [operator_key, "OP_CHECKSIGVERIFY"]     # ...leaves | m r
    s += ["OP_1", "OP_TOALTSTACK", NODE_PREFIX]               # T          | m r 1
    # fixed post-order program over a complete tree of height h; `d` tracks
    # the number of machine elements above T so PICK depths are static.
    d = [0]
    def gen(h):
        if h == 0:
            # the next leaf sits below T and the machine stack: roll it up
            s.extend([d[0] + 1, "OP_ROLL"])
            s.extend(_leaf_step(operator_key))
            d[0] += 2
        else:
            gen(h - 1); gen(h - 1)
            s.extend(_hash_step(d[0]))
            d[0] -= 2
    gen(height)                                              # T oh os   | m r idx
    s += ["OP_FROMALTSTACK", "OP_DROP",                      # drop idx
          lt.empty_node(height)[0], "OP_0"]                  # T oh os E_h 0
    s += levels("D", depth, height)
    return s + check_old_root_from_alt("D") + final_output(depth)


# ---------------------------------------------------------------------------
# Cohort rewrite: REWRITE_h (dense profile, spec 7.9, 8.9).
#
# The post-order fold of EVICT_SUBTREE_h run over two subtrees at once: for
# every position the witness supplies an old element and a new element (a
# 116-byte leaf or the empty string for E_0), the old elements fold to the
# old node, the new elements to the new node, and both fold up the shared
# path. A position whose old element is a leaf and whose new element differs
# needs a signature by the old leaf's owner_key, except when the only change
# is an increase of amount; a position whose new element is empty is an
# exit and pays the old leaf to its exit key from the next unused output.
# The operator signs once. Under the ^x creation parameter the old leaf's
# exit_key signs wherever the owner does.
#
# Signatures are consumed only where the rules require them, so an
# unchanged position costs its two elements of witness and nothing else:
# the next witness element is always directly below T, and every roll depth
# is a constant, so a branch that needs a signature rolls one more element
# and a branch that does not leaves the witness untouched. A new element of
# one byte is the "unchanged" marker (REWRITE_SAME): the step replaces it
# with a copy of the old element, so an unchanged leaf is published once. A
# new element of eight bytes is an amount-only element le64(a): the step
# replaces it with the old leaf carrying the amount a (spec 7.9, 8.9), so a
# position whose only change is its amount publishes 8 bytes in place of 116.
# Both are expanded before any rule reads the new element.
# ---------------------------------------------------------------------------
REWRITE_SAME = b"\x01"
def _elem_node(k_leaf, k_empty):
    """[elem] -> [h s]: a 116-byte leaf gives (H_leaf, amount), the empty
    element E_0. The TAG_LEAF prefix and E_0 are not pushed inline: the
    rewrite keeps one copy of each below T and picks them, at depth k_leaf
    (measured with `amt leaf` on top) and k_empty (with the element dropped)."""
    return ["OP_SIZE", "OP_0NOTEQUAL",
            "OP_IF", "OP_SIZE", LEAF_LEN, "OP_EQUALVERIFY",
            "OP_DUP", 8, "OP_LEFT", "OP_SWAP",                                   # amt leaf
            k_leaf, "OP_PICK", "OP_SWAP", "OP_CAT", "OP_SHA256", "OP_SWAP",       # h amt
            "OP_ELSE", "OP_DROP", k_empty, "OP_PICK", "OP_0", "OP_ENDIF"]        # E_0 0


def _owner_auth(k, exit_consent):
    """[... old new] -> [... old new], consuming the next witness element
    (at depth k) as a signature by old.owner_key, and under ^x one more by
    old.exit_key."""
    s = [k, "OP_ROLL", 2, "OP_PICK", OFF_OWNER_KEY, 32, "OP_SUBSTR", "OP_CHECKSIGVERIFY"]
    if exit_consent:
        s += [k, "OP_ROLL", 2, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_CHECKSIGVERIFY"]
    return s


def _rewrite_pay():
    """The exit payout of _rewrite_step (7.9 rule 5): [old new] | .. idx ->
    [old new] | .. idx+1, output idx pays exactly old.amount to
    P2TR(old.exit_key). The CCV tier substitutes a CHECK_OUTPUT|DEDUCT
    call here (layertree_ccv._rewrite_pay_ccv)."""
    return ["OP_FROMALTSTACK", "OP_DUP", "OP_1ADD", "OP_TOALTSTACK",   # old new idx   | .. idx+1
            SEL_OUT_SINGLE, "OP_TX",                                    # old new amt spk
            P2TR_PREFIX, 4, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_CAT",
            "OP_EQUALVERIFY",                                           # old new amt
            2, "OP_PICK", 8, "OP_LEFT", "OP_NUMEQUALVERIFY"]            # old new   (exact payout)


def _rewrite_exempt():
    """[old new] -> [old new exempt]: 7.9 rule 3's amount-only exemption,
    for two leaves: new[8:] == old[8:], old.amount <= new.amount and
    old.seq != SEQ_FINAL."""
    return ["OP_2DUP", OFF_EXIT_KEY, LEAF_LEN - OFF_EXIT_KEY, "OP_SUBSTR",
            "OP_SWAP", OFF_EXIT_KEY, LEAF_LEN - OFF_EXIT_KEY, "OP_SUBSTR", "OP_EQUAL",  # old new same_rest
            "OP_IF", "OP_2DUP", "OP_SWAP", 8, "OP_LEFT", "OP_SWAP", 8, "OP_LEFT",
            "OP_LESSTHANOREQUAL",                                                        # old new old.amt<=new.amt
            # ... and old.seq != SEQ_FINAL (5.2): a leaf whose amount is not the
            # owner's alone keeps its signature (same_rest makes new.seq = old.seq)
            "OP_OVER", 4, "OP_RIGHT", SEQ_FINAL_BYTES, "OP_EQUAL", "OP_NOT", "OP_BOOLAND",
            "OP_ELSE", "OP_0", "OP_ENDIF"]                  # old new exempt


def _reclaim_r1():
    """[old new] -> [old new]: R1 inside the rewrite. The old leaf is
    reclaimable (its evictor_key is RECLAIM_KEY) and its deadline has
    passed: the lock time is at least old.evict_after. No signature but
    the operator's, and no payout when the position is emptied."""
    return ["OP_OVER", OFF_EVICT_AFTER, LEN_EVICT_AFTER, "OP_SUBSTR",
            "OP_CHECKLOCKTIMEVERIFY", "OP_DROP"]


def _transfer_check(d):
    """[old new delta] -> [old new]: R3's cross-check, run by the left
    step of a pair on its right sibling's elements, which are the next two
    witness elements (old_R at depth d+7, new_R below it; the transfer
    branch consumes no signature). old_R is owned by old.exit_key and not
    reclaimable, and new_R is old_R with its amount raised by exactly
    delta = old.amount - new.amount; old_R also exits to old.exit_key, so
    a transfer cannot move value to a leaf that exits elsewhere, nor run
    both ways between two leaves of different keys (spec 7.5.4 rule 2,
    Lean merge_cycle_overpays). The right step then admits the raise
    as 7.9 rule 3's amount-only increase. Sizes are not checked here: the
    ELEM_NODE of either step rejects an element that is neither a leaf nor
    empty. new_R may be an 8-byte amount-only element (7.9): its body is
    old_R's by construction, and its first eight bytes are the amount."""
    w = d + 7
    return [w, "OP_PICK", OFF_EXIT_KEY, 64, "OP_SUBSTR",
            3, "OP_PICK", OFF_EXIT_KEY, 32, "OP_SUBSTR", "OP_DUP", "OP_CAT",
            "OP_EQUALVERIFY",                                                        # old_R.exit == old_R.owner == old.exit_key
            w, "OP_PICK", OFF_EVICTOR_KEY, 32, "OP_SUBSTR", w, "OP_PICK",
            "OP_EQUAL", "OP_NOT", "OP_VERIFY",                                       # old_R not reclaimable
            w, "OP_PICK"] + LEAF_BODY + [w + 2, "OP_PICK", "OP_SIZE", 8, "OP_EQUAL",
            "OP_IF", "OP_DROP", "OP_DUP", "OP_ELSE"] + LEAF_BODY + ["OP_ENDIF",      # amount-only: body(new_R) := body(old_R)
            "OP_EQUALVERIFY",                                                        # body(new_R) == body(old_R)
            w + 1, "OP_PICK", 8, "OP_LEFT", w + 1, "OP_PICK", 8, "OP_LEFT", "OP_SUB",
            "OP_NUMEQUALVERIFY"]                                                     # new_R.amt - old_R.amt == delta


def _reclaim_rules(d, side):
    """[old new] -> [old new] for a changed position whose old element is
    a reclaimable leaf (7.9 rule 8); RECLAIM_KEY sits at depth d+5 and the
    next witness element at d+6. A new leaf with the old body and a higher
    amount is rule 3's increase (unless old.seq is SEQ_FINAL); on the left
    of a pair (side "L") a new leaf with the old body and a lower amount is
    an R3 transfer, checked against the right sibling by _transfer_check;
    every other change, a decrease on the right included, is an R1 reclaim.
    An empty new element has no body, so it falls to R1 too."""
    s = ["OP_2DUP"] + LEAF_BODY + ["OP_SWAP"] + LEAF_BODY + ["OP_EQUAL",
         "OP_IF",                                                       # same body
         "OP_OVER", 8, "OP_LEFT", "OP_OVER", 8, "OP_LEFT"]              # old new oa na
    final = ["OP_OVER", 4, "OP_RIGHT", SEQ_FINAL_BYTES, "OP_EQUAL"]     # old new old.seq==FINAL
    if side == "L":
        s += ["OP_2DUP", "OP_LESSTHANOREQUAL",
              "OP_IF", "OP_2DROP"] + final + [                          # increase: R1 only if final
              "OP_ELSE", "OP_SUB"] + _transfer_check(d) + ["OP_0",      # decrease: R3 transfer
              "OP_ENDIF"]
    else:
        s += ["OP_LESSTHANOREQUAL",
              "OP_IF"] + final + ["OP_ELSE", "OP_1", "OP_ENDIF"]        # a decrease on the right: R1
    return s + ["OP_ELSE", "OP_1", "OP_ENDIF",                          # body changed or emptied: R1
                "OP_IF"] + _reclaim_r1() + ["OP_ENDIF"]


def _rewrite_step(d, exit_consent, pay=None, reclaim=False, side=None):
    """[Z L T ...] with old, new and any signatures below Z  ->  [Z L T ... oh os nh ns]
    | .. m r idx  ->  | .. m r idx'.  `d` is the number of machine elements
    above T; Z (E_0's hash) and L (the TAG_LEAF prefix) sit directly below T,
    so the next witness element is at depth d+3. `pay` is the exit payout
    check, _rewrite_pay's by default; the CCV tier passes its own.

    reclaim=True is the reclaim form of 7.9 rule 8 (design/pending-receive.md).
    The machine then keeps RECLAIM_KEY directly below Z (rewrite_machine
    hoists it), so the witness starts one element deeper, at d+4. A changed
    position whose old leaf is reclaimable takes no owner signature and
    follows _reclaim_rules; `side` ("L" or "R") is the position's place in
    its pair, and only a left step can make an R3 transfer."""
    if pay is None:
        pay = _rewrite_pay()
    o = 1 if reclaim else 0
    old_rules = (["OP_DUP", "OP_SIZE", "OP_NIP", "OP_0NOTEQUAL", "OP_IF"] +   # new is a leaf: rewrite
                 _rewrite_exempt() +
                 ["OP_NOTIF"] + _owner_auth(d + 5 + o, exit_consent) + ["OP_ENDIF",
                  "OP_ELSE"] + _owner_auth(d + 5 + o, exit_consent) + pay + [   # new is empty: an exit, paid to old.exit_key
                  "OP_ENDIF"])
    if not reclaim:
        leaf_rules = old_rules
    else:
        assert side in ("L", "R")
        leaf_rules = (["OP_OVER", OFF_EVICTOR_KEY, 32, "OP_SUBSTR", d + 6, "OP_PICK", "OP_EQUAL",
                       "OP_IF"] + _reclaim_rules(d, side) +                # old is reclaimable
                      ["OP_ELSE"] + old_rules + ["OP_ENDIF"])
    s = [d + 3 + o, "OP_ROLL", d + 4 + o, "OP_ROLL",    # T ... old new
         "OP_SIZE", "OP_1", "OP_EQUAL",                  # old new (new is the one-byte marker?)
         "OP_IF", "OP_DROP", "OP_DUP", "OP_ENDIF",       # old new   (marker: new := old)
         "OP_SIZE", 8, "OP_EQUAL",                       # old new (new is an amount-only element?)
         "OP_IF", "OP_OVER"] + LEAF_BODY + ["OP_CAT", "OP_ENDIF"]   # old new  (new := new || old[8:])
    s += (["OP_2DUP", "OP_EQUAL", "OP_NOTIF",            # changed?
           "OP_OVER", "OP_SIZE", "OP_NIP", "OP_0NOTEQUAL", "OP_IF"] +   # old is a leaf?
          leaf_rules +
          ["OP_ENDIF",                                   # (old empty: a join, operator only)
           "OP_ENDIF"])                                  # (unchanged)
    return (s + ["OP_SWAP"] + _elem_node(d + 4, d + 3) +   # new oh os
            ["OP_ROT"] + _elem_node(d + 5, d + 4))       # oh os nh ns


def _hash_step2(d):
    """[T ... loh los lnh lns roh ros rnh rns] -> [T ... poh pos pnh pns]; d machine elements above T.
    Two HASH_STEPs: the old pair first, then the new pair. The eight nodes
    sit on top, so the roll depths are constants; only the HASH_STEP pick
    depth for T varies with d."""
    return (["OP_2SWAP", 7, "OP_ROLL", 7, "OP_ROLL", "OP_2SWAP"] +  # lnh lns rnh rns loh los roh ros
            _hash_step(d) +                                         # lnh lns rnh rns poh pos
            ["OP_2SWAP", 5, "OP_ROLL", 5, "OP_ROLL", "OP_2SWAP"] +  # poh pos lnh lns rnh rns
            _hash_step(d - 2))                                      # poh pos pnh pns


def rewrite_machine(height, exit_consent=False, pay=None, reclaim_key=None):
    """The REWRITE_h machine between the operator's signature and the
    path levels: [... blocks] | .. m r -> [T oh os nh ns] | .. m r. It
    hoists the constants Z, L and T (and, in the reclaim form, RECLAIM_KEY
    below Z), runs POSTORDER2(height) and drops the constants again. The
    CCV tier runs the same machine with its own `pay`."""
    assert height >= 1
    rk = [] if reclaim_key is None else [reclaim_key]
    s = ["OP_1", "OP_TOALTSTACK"] + rk + [                    #            | m r 1
         lt.EMPTY_LEAF_HASH, LEAF_PREFIX, NODE_PREFIX]        # [rk] Z L T (hoisted constants)
    d = [0]
    pos = [0]
    def gen(h):
        if h == 0:
            side = "L" if pos[0] % 2 == 0 else "R"
            s.extend(_rewrite_step(d[0], exit_consent, pay, reclaim=bool(rk), side=side))
            pos[0] += 1
            d[0] += 4
        else:
            gen(h - 1); gen(h - 1)
            s.extend(_hash_step2(d[0]))
            d[0] -= 4
    gen(height)                                              # [rk] Z L T oh os nh ns   | m r idx
    s += ["OP_FROMALTSTACK", "OP_DROP",                      # drop idx
          6, "OP_ROLL", "OP_DROP", 5, "OP_ROLL", "OP_DROP"]  # [rk] T oh os nh ns  (drop Z, L)
    if rk:
        s += [5, "OP_ROLL", "OP_DROP"]                       # T oh os nh ns       (drop RECLAIM_KEY)
    return s


def rewrite_script(depth, height, operator_key, exit_consent=False, reclaim_key=None):
    """REWRITE_h (spec 7.9): rewrite every position of an aligned subtree.

    witness (bottom..top) = [dir sc]*(D-h)  block_{2^h-1} ... block_0  sig_op  r  m
    block_i = [xsig_i] [sig_i] new_i old_i   (old_i on top; each element is a
    116-byte leaf or empty, and new_i may be the one-byte marker REWRITE_SAME
    for "the old element" or an 8-byte amount-only element le64(a) for "the
    old element with its amount replaced by a"; sig_i only where 7.9 rule 3
    requires it, xsig_i only under ^x and only where sig_i is present).
    With reclaim_key this is the reclaim form of 7.9 rule 8 (h >= 1).
    """
    assert 1 <= height <= depth
    s = prologue() + [operator_key, "OP_CHECKSIGVERIFY"]     # ...blocks | m r
    s += rewrite_machine(height, exit_consent, reclaim_key=reclaim_key)
    s += levels("D", depth, height)
    return s + check_old_root_from_alt("D") + final_output(depth)


# ---------------------------------------------------------------------------
# DETACH_h (dense profile, spec 7.10, 8.10): move an aligned subtree into a
# tree output of its own. The old node is the subtree root supplied by the
# witness, the new node is E_h, and output 1 is a tree output of depth h
# carrying the subtree root under m_h, the taptree root of the script set
# compiled for depth h, which is a constant of the script.
# ---------------------------------------------------------------------------
class TreeOptions:
    """A tree's creation parameters other than its depth (spec 6.2): the
    profile, OPERATOR_KEY, tree_id, DUST_MIN, the JOIN heights, EXIT_K
    sizes and JOINK sizes, and the variants a taptree may carry (7.6): exact payouts
    (7.2 rule 6, in place of EXIT_K), the tower-delegable exit EXIT_K^t
    (7.2 rule 7, in place of EXIT_K; it implies exact payouts), UPDATE^x
    (7.4 rule 5, in place of
    UPDATE), the four CLAIM forms (7.5, 7.5.1, 7.5.3), SPLIT (7.5.2),
    EVICT_SUBTREE_h (7.7), REWRITE_h and REWRITE_h^x (7.9) and DETACH_h
    (7.10). at_depth(D) compiles the set for a tree of depth D, which is
    what the parent's taptree is built from and what a DETACH_h child
    MUST be built from at depth h (7.10 rule 3): a cohort keeps its rules
    when it is detached. Heights that do not fit the depth are dropped.

    The defaults are the reference set of 6.2 at the heights and sizes
    detached_taptree_root used before 0.10.0: EXIT_1, EXIT_2, JOIN_0,
    JOINK_2, UPDATE, CLAIM."""

    def __init__(self, operator_key, tree_id, profile="D", join_heights=(0,), exit_ks=(1, 2),
                 join_ks=(2,), exact=False, tower=False, update_x=False, claim=True, claim_h=False,
                 claim_x=False, claim_hx=False, split=False, evict_heights=(),
                 rewrite_heights=(), rewrite_x=False, detach_heights=(), dust_min=lt.DUST_MIN,
                 reclaim_key=None, claim_m=False, claim_hm=False):
        self.operator_key, self.tree_id, self.profile = operator_key, tree_id, profile
        self.dust_min = dust_min
        self.join_heights, self.exit_ks, self.join_ks = tuple(join_heights), tuple(exit_ks), tuple(join_ks)
        self.exact, self.tower, self.update_x = exact or tower, tower, update_x
        self.claim, self.claim_h, self.claim_x, self.claim_hx = claim, claim_h, claim_x, claim_hx
        self.split = split
        self.evict_heights, self.rewrite_heights = tuple(evict_heights), tuple(rewrite_heights)
        self.rewrite_x, self.detach_heights = rewrite_x, tuple(detach_heights)
        # The pending-leaf receive (design/pending-receive.md): RECLAIM_KEY
        # enables RECLAIM_1 and compiles every REWRITE_h with R1 and R3;
        # claim_m and claim_hm add the merge claims (dense profile).
        self.reclaim_key, self.claim_m, self.claim_hm = reclaim_key, claim_m, claim_hm

    @property
    def rewrite_consent(self):
        """Whether REWRITE_h carries exit-key consent (7.9 rule 7). It is
        derived: UPDATE^x, CLAIM^x or CLAIM^hx forces REWRITE_h^x, so no
        option set can put a plain REWRITE_h beside them. rewrite_x only
        adds consent to a tree that has none of the three."""
        return self.rewrite_x or self.update_x or self.claim_x or self.claim_hx

    def at_depth(self, depth):
        """Ordered dict name -> token list: the set compiled for depth `depth`.
        The reference members come first in all_scripts' order, then the
        variants in a fixed order, so the taptree root is a function of the
        options and the depth alone."""
        op, prof = self.operator_key, self.profile
        out = {f"EXIT_{k}": exit_script(depth, k, prof, exact=self.exact, tower=self.tower, tree_id=self.tree_id)
               for k in self.exit_ks}
        for h in (self.join_heights if prof == "D" else (0,)):
            if h <= depth:
                out[f"JOIN_{h}"] = join_script(depth, h, op, prof)
        for k in self.join_ks:
            out[f"JOINK_{k}"] = join_script(depth, 0, op, prof, k)
        out["UPDATE_X" if self.update_x else "UPDATE"] = update_script(depth, op, prof, exit_consent=self.update_x)
        for name, hl, xc, on in (("CLAIM", False, False, self.claim), ("CLAIM_H", True, False, self.claim_h),
                                 ("CLAIM_X", False, True, self.claim_x), ("CLAIM_HX", True, True, self.claim_hx)):
            if on:
                out[name] = claim_script(depth, self.tree_id, prof, hashlock=hl, exit_consent=xc,
                                         dust_min=self.dust_min)
        if self.split:
            out["SPLIT"] = split_script(depth, prof, dust_min=self.dust_min)
        if self.reclaim_key is not None:
            out["RECLAIM_1"] = reclaim_script(depth, self.reclaim_key, prof)
        if prof == "D":
            for name, hl, on in (("CLAIM_M", False, self.claim_m), ("CLAIM_HM", True, self.claim_hm)):
                if on:
                    out[name] = merge_script(depth, self.tree_id, hashlock=hl,
                                             reclaim_key=self.reclaim_key, dust_min=self.dust_min)
            for h in self.evict_heights:
                if 1 <= h <= depth:
                    out[f"EVICT_SUBTREE_{h}"] = evict_subtree_script(depth, h, op)
            rk = self.reclaim_key
            r = "R" if rk is not None else ""
            x = self.rewrite_consent
            for h in self.rewrite_heights:
                if 1 <= h <= depth:
                    tag = f"{'X' if x else ''}{r}"
                    name = f"REWRITE_{tag}_{h}" if tag else f"REWRITE_{h}"
                    out[name] = rewrite_script(depth, h, op, exit_consent=x, reclaim_key=rk)
            for h in self.detach_heights:
                if 1 <= h < depth:
                    out[f"DETACH_{h}"] = detach_script(depth, h, op, self.taptree_root(h))
        return out

    def taptree_root(self, depth):
        """The tree identifier m of a tree of depth `depth` created with
        these options (6.2); for a DETACH_h child this is m_h."""
        from script_sim import assemble
        return lt.taptree_root([lt.tapleaf_hash(assemble(t)) for t in self.at_depth(depth).values()])


def detached_taptree_root(height, operator_key, tree_id, options=None):
    """m_h for DETACH_h (spec 7.10 rule 3): the tree identifier of the
    parent's option set compiled for depth h, with the same OPERATOR_KEY
    and the same tree_id. With no options this is the reference set of
    6.2 (EXIT_1, EXIT_2, JOIN_0, JOINK_2, UPDATE, CLAIM); a parent created
    with exact payouts, UPDATE^x, further CLAIM forms, SPLIT, sweeps,
    rewrites or detaches passes its TreeOptions, and the child keeps every
    one that fits depth h. The detached tree inherits tree_id, so vouchers
    against its leaves survive the detach."""
    assert height >= 1
    if options is None:
        options = TreeOptions(operator_key, tree_id)
    assert options.operator_key == operator_key and options.tree_id == tree_id
    return options.taptree_root(height)


def detach_script(depth, height, operator_key, m_h):
    """witness (bottom..top) = [dir sc]*(D-h)  R_h  sum_h8  sig  r  m

    m_h is the parent's option set compiled at depth h (7.10 rule 3),
    from detached_taptree_root or TreeOptions.taptree_root."""
    assert len(m_h) == 32 and 1 <= height < depth
    e_h = lt.empty_node(height)[0]
    s = prologue() + [operator_key, "OP_CHECKSIGVERIFY"]     # R_h sum8          | m r
    s += ["OP_SIZE", 8, "OP_EQUALVERIFY",
          "OP_OVER", "OP_SIZE", 32, "OP_EQUALVERIFY", "OP_DROP",   # R_h sum8
          "OP_OVER", m_h] + tree_spk() + [                   # R_h sum8 spk1     (TREE_SPK(R_h, m_h))
          "OP_1", SEL_OUT_SINGLE, "OP_TX",                   # R_h sum8 spk1 amt1 spk1'
          "OP_ROT", "OP_EQUALVERIFY",                        # R_h sum8 amt1
          "OP_OVER", "OP_NUMEQUALVERIFY",                    # R_h sum8          (output 1 pays sum_h exactly)
          NODE_PREFIX, "OP_ROT", "OP_ROT",                   # T R_h sum8
          e_h, "OP_0"]                                       # T R_h sum8 E_h 0
    s += levels("D", depth, height)
    return s + check_old_root_from_alt("D") + final_output(depth)
