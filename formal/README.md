# LayerTree formalisation (Lean 4)

This directory is a machine-checked model of the **covenant and tree**
layer of `spec/layertree.md`: the Merkle-sum tree of section 5, the
transition rules of section 7 and the security argument of section 10.2.
It proves that the rules the scripts enforce have the properties the
specification claims, and it makes explicit the cryptographic assumptions
those properties rest on.

It is deliberately small: about 5,400 lines of Lean, core library only, no
Mathlib. It builds in a few seconds from a bare toolchain.

The off-chain protocol (section 9, Appendix C) is a different kind of
object, an asynchronous state machine with an adversarial scheduler, and is
not formalised in Lean. `p/` models its timing, signing, towers and
mempool pinning in P (`design/p-model.md`), and `tla/` models identity
reuse and merge replay in TLA+. `p/check.py` and `tla/check.py` run every
case. Each rule taken out must break its own property.

## Build

```
cd formal
lake build          # compiles every module and prints the axiom audit
```

The toolchain is pinned in `lean-toolchain` (Lean 4.24.0). With `elan`
installed, `lake` picks it up automatically. There are no dependencies to
fetch.

The build prints one line per headline theorem from `LayerTree/Axioms.lean`
(105 theorems) of the form `'LayerTree.payable' depends on axioms:
[propext, Quot.sound]` (the theorems that case on a `Bool` or on `Steps`
also list `Classical.choice`). Any line naming `sorryAx` means an
unfinished proof; there are none.

## What is modelled

| Spec | Lean | Notes |
|---|---|---|
| 5.1 tagged hashes | `HashModel` class (`Hash.lean`) | Hash functions are parameters; collision resistance is stated as injectivity, tag separation as inequality. See *Assumptions*. |
| 5.2 leaf record | `Leaf`, `Leaf.WF` (`Leaf.lean`) | One field per record field, ranges in `WF`. |
| 5.2 / 5.3 leaf node, `E_0` | `leafNode`, `emptyLeafNode` | `leafNode none = E_0`. |
| 5.3 node hash, sums | `Node`, `parent`, `Tree.root`, `Tree.total` (`Tree.lean`) | `parent` hashes both children with their sums and adds the sums. |
| 5.4 tree, positions | `Tree d`, `Pos d h` | Depth is a type index. `Pos d 0` is a leaf position; `Pos d h` addresses a subtree of height `h` (used by `JOIN_h`). |
| 5.5 sibling path, `fold` | `Tree.pathSub`, `fold`, `combine` | Root-first in the model; the witness of section 8 is the reverse (leaf-first). |
| 5.3 `E_h` | `Tree.empty`, `Tree.emptyNode` | The constants the `JOIN_h` scripts hard-code. |
| 5.4 sparse positions | `Tree.Sparse`, `SparseJoin` (`Transitions.lean`) | `pos` is an arbitrary function of `(owner_key, nonce)`; the hash is not modelled. The script's derivation of `dir` from the leaf is `path.map Prod.fst = (pos …).dirs`. |
| 5.4 / 7.7 positions inside a subtree, published elements | `Pos.append`, `Pos.dirs`, `Tree.leaves` (`Tree.lean`) | A position inside the subtree at `p` is `p.append q`; `leaves` is the `2^h` elements in position order, which the sweep and rewrite witnesses publish. |
| 7.1 rules 3, 4 (`CHECK_OLD`, `LEVEL × D`, `FINAL`) | `Step`, `Step.valid`, `Step.WF` (`Transitions.lean`) | A step is a path, a height, an old node and a new node. `valid` is exactly what the script establishes. |
| 7.6 composition (`CHECK_PREV`) | `Steps` | Sequential chaining of steps. |
| 7.2 `EXIT_K`, 7.2 rule 6 `EXIT_K^=`, 7.2 rule 7 `EXIT_K^t` | `ExitBlock`, `Payout`, `ExitK exact …` | `exact = true` is the exact-payout variant, which `EXIT_K^t` implies. The block's `payout` is the output as `OP_TX` reads it, key and amount; `payoutOk` is rule 2 (the key is `leaf.exit_key`) with rules 3, 4 and 6. `authorised` is abstract and covers both owner authorisations, the transaction signature of rule 3 and the off-chain signature over `H_exit(tree_id \|\| body(leaf))` of rule 7 (the leaf without its amount, 0.13.0), since no theorem depends on what it signs. |
| 7.3 `JOIN_h` | `Join` | Old node is `E_h`. |
| 7.4 `UPDATE` (and `UPDATE^x`) | `Update` | Authorisation is an opaque `Prop`; the two variants differ only in it. `new_dust` is the floor on the written leaf; it models 7.8's honest-operator SHOULD NOT (the operator co-signs every `UPDATE`), not a script check. |
| 5.1 `SEQ_FINAL`, 7.5 rule 6 `DUST_MIN` | `Params`, `Leaf.seqFinalFull`, `Leaf.seqFinalMid` | The tree-creation constants the carve scripts carry; `Claim`, `Update`, `Rewrite` and the trace layer take a `Params`. |
| 6.2 `RECLAIM_KEY`, reclaimable leaves | `Params.reclaimKey`, `Params.Reclaimable` | An optional key; a leaf is reclaimable when the tree names one and the leaf's `evictor_key` equals it. With `reclaimKey = none` no leaf is (`Params.not_reclaimable`) and every rule below reduces to its 0.13 form. |
| 7.5.4, 7.9 rule 8 sibling pairs | `Pos.pairAt`, `Tree.pair`, `Tree.setSub_pair` (`Tree.lean`) | A pair is a `c : Pos d 1`; its even and odd members are `c.pairAt false` and `c.pairAt true`. |
| 7.5.4 `CLAIM^m`, `CLAIM^hm` | `Merge`, `MergeOk`, `mergedSource`, `mergeTree` (`Cohort.lean`); `MergeVoucher` (`Receive.lean`) | One step at height 1 from the published pair of `src` and `tgt` to the pair of the source at `Y` and the target raised by the difference; the sibling rule is the shape of the step. The voucher signature, and the preimage check of `CLAIM^hm`, are the opaque `auth`. `MergeVoucher` is the message's three fields by content. |
| 7.11 `RECLAIM_1` | `Reclaim` | One leaf-level step to `E_0` with the reclaimable and deadline checks; the transaction's lock time is a parameter. No payout. Output 0 takes the `Final` disjunction of 7.8, as `EvictSubtree` does. |
| 7.5 `CLAIM` (and 7.5.1 `CLAIM^h`, 7.5.2 `SPLIT`) | `Claim`, `claimedSource`, `claim_evictable`, `claim_not_final` | Two steps; the drained case becomes `E_0`. Authorisation is an opaque `Prop`, so the hash-locked variant is the same relation with the preimage check folded into it, and `SPLIT` the same relation with the owner's transaction signature in place of the voucher. What the voucher message binds lives inside that `Prop` at this level; `Voucher.lean` models the message's three fields, the source as its body without the amount. Rule 2's `seq` check is `seq_lt : src.seq < π.seqFinal`; rule 5 is `evictorKey_eq` and `evictAfter_le`; rule 6 is `claim_dust` and `residual_dust`. |
| 9.7 proof maintenance | `Pos.fork`, `Tree.path_maintenance`, `path_maintenance_valid` | A replacement at any position changes exactly one sibling of every other leaf's path, the one at the fork, and its new value is the new node folded up the modified position's path below the fork. |
| 7 as a whole: histories | `Trans`, `Trans.apply`, `Trans.Pre`, `Reachable`, `Accepts`, `Chain` (`Trace.lean`) | Transition records in the tree's vocabulary, their result and the script's preconditions; reachability at the tree level and acceptance at the chain level, bridged by `Accepts.sound` and `Chain.sound`. `Trans.merge` and `Trans.reclaim` (with `MergePre`) record the two new single-step transitions; the rewrite record carries no authorisation, so rule 8 is stated per transaction. |
| 7.5, 9.6, 10.3 vouchers; 6.2 `tree_id` | `Leaf.Body`, `Leaf.body`, `Voucher`, `TreeOutput`, `Voucher.Redeemable`, `TreeOutput.detachChild` (`Voucher.lean`) | The message's three fields by content, the source leaf as its body (every field but `amount`, 0.13.0); redeemability is the script's checks minus signatures, against whatever amount the leaf holds; the detached child inherits `tree_id` by definition. |
| 4.5, 8.2 `PADZ` | `Encoding.padz`, `padz_unique`, `padz_scriptNum` | The MID and MIN fixed-width gadget: result `le32 n`, unique pad, and `n < 2^31` enforced. |
| 7.8 terminal branch of `FINAL` | `Final`, `ExitKT` | `Final d r' out0 terminal` is the branch the script took: `r' = E_D` with output 0 free, or `out0 = r'.sum`. `ExitKT` is `ExitK` with it. |
| 7.7 `EVICT_SUBTREE_h` | `EvictSubtree`, `Tree.sweepPayouts` (`Cohort.lean`) | One step from the root of the published `Tree h` to `E_h`, with the `FINAL` branch of 7.8 and the payout list of rule 2. |
| 7.9 `REWRITE_h` | `Rewrite`, `Tree.rewritePayouts`, `Tree.keptTotal`, `Leaf.AmountOnlyIncrease` | One step from the old published subtree's root to the new one's; authorisation is a predicate on positions required wherever a leaf that is not reclaimable changes, except for rule 3's amount-only increase on a leaf that is not at `SEQ_FINAL` (0.11.0); a leaf replaced by `E_0` is paid. |
| 7.9 rule 8 (reclaim form) | `Rewrite.transfer`, `Rewrite.deadline`, `Leaf.TransferShape`, `Tree.Transfer`, `Tree.reclaimedTotal` | A reclaimable leaf never needs its owner: an amount-only increase passes as rule 3, an amount-only decrease at an even position must be absorbed exactly by the odd sibling (not reclaimable, owned by the leaf's exit key and exiting to it), and any other change needs the transaction's lock time (a parameter of `Rewrite`) at or past the leaf's `evict_after`; an emptied reclaimable leaf is not paid. |
| `DETACH_h` (`design/batching.md` Shape 3) | `Detach` | One step from the subtree node to `E_h`, with output 1 stated as a second tree output `(r₁, out1)`. |
| 6.3 / 6.4 / 10.4 root binding | `BindingModel`, `witness_root_binds`, `output_binds`, `CCVTweak`, `CCVTweak.binding`, `ccv_input_binds` (`Binding.lean`) | `TREE_SPK` injective in `(r, m)` is the hypothesis. The CCV tier's `TREE_SPK_CCV` (spec 4.6, 6.3) is built as `CCVTweak.binding`, a second `BindingModel` whose injectivity is proved from two stage hypotheses: the BIP-443 data tweak `NUMS + sha256(NUMS‖r)·G` is injective in `r`, and the taproot tweak is injective in `(P, m)`; the theorems then apply unchanged. |
| 5.3 `enc64`, 8.2 `PAD8` | `Encoding.enc64_eq_minimal` (`Encoding.lean`) | `le64 n ‖ 01` is the minimal BIP-441 encoding of `n + 2^64`. |
| 5.2 serialisation | `Encoding.serializeLeaf_inj`, `serializeNode_inj` | Fixed-width concatenation is injective under `WF`. |
| 5.1 `SEQ_FINAL` | `minimalLE_two_pow_32_length`, `scriptNum_two_pow_31_length`, `scriptNum_neg_max31_succ` | Why the marker is `0xFFFFFFFF` in FULL and `0x7FFFFFFF` in MID. `scriptNum_neg_max31_succ` is why MID's marker must not depend on the sign check: read as a number, `ff ff ff ff` is followed by `fe ff ff ff`. |
| 4.4, 4.5, 7.1 rule 1, 7.2 rule 3, 7.5 rule 2, 7.7, 7.9 rule 8, 7.10, 9.2 | `SeqStep`, `TreeTx`, `Msg`, `posOk`, `committed`, `CohortHeight`, `branch`, `Incl` (`Script.lean`) | What the scripts and verifiers check, on the values they are given. Each missing check from issues 14, 16, 18, 20, 26 and 32 has a counterexample. |

## What is proved

The theorems, in the order the argument builds them. Every one is checked
by `lake build`; the names are the Lean identifiers.

### Tree (`Tree.lean`)

* **`root_sum`**: the sum in a root is the total of all leaf amounts below
  it. (Conservation, structural half.)
* **`fold_sum`**: folding a node up a path adds exactly the sibling sums,
  whatever node the prover starts from.
* **`fold_pathSub` / `fold_path`** (completeness): the honest path of a
  position folds its node to the tree root. Anyone holding a leaf and its
  path can produce the `CHECK_OLD` witness.
* **`fold_setSub` / `fold_set`** (update correctness): folding a *new*
  node along the *old* path yields the root of the tree with that node's
  subtree replaced. This is why every transition can reuse the one
  `LEVEL × D` loop to produce the new root.
* **`root_inj`**: two trees of the same depth with equal roots are equal.
  Uses hash injectivity at every level.
* **`eq_empty_of_root`**: a subtree whose root is `E_h` is the empty tree.
* **`fold_sound`** (binding): any node and path that fold to the root are
  the root of one of the tree's subtrees and that subtree's honest path.
  This is the only theorem that uses the collision and tag-separation
  axioms. Its corollary for leaves: a leaf node that verifies against the
  root, with a full-length path, is the leaf actually at that position,
  *with its true amount*.
* **`getSub_setSub_ne` / `get_set_ne`**: replacing one subtree leaves
  every other subtree of the same height untouched.
* **`getSub_append` / `pathSub_append` / `get_append`**: a position inside
  the subtree at `p` is `p.append q`, and its subtree, sibling path and
  leaf split at the boundary: the path is the subtree's path followed by
  the path inside it. This is what makes a member's proof reusable after
  a detach.
* **`Pos.dirs_inj` / `pathSub_dirs`**: a sibling path's direction bits are
  its position's, and the bits determine the position. A script that
  derives `dir` from the leaf therefore pins the position.
* **`leaves_inj`**: the `2^h` elements in position order determine the
  subtree, so a witness that publishes them names exactly one `Tree h`.
* **`get_empty`**: the empty tree holds no leaf anywhere.
* **`Pos.fork`**: a position of any height and a leaf position are
  either nested or fork after a common prefix, one going left and the
  other right.
* **`path_maintenance`** (9.7): replace the subtree at `p` by `s`. For a
  leaf position `q` that forks from `p` at prefix `c`, the leaf at `q` is
  unchanged and `q`'s new sibling path is its old one with exactly one
  entry replaced, the sibling at the fork, whose new value is `s.root`
  folded up the part of `p`'s path below the fork. The witness of the
  transition carries both, so every other participant updates one entry
  from public data. `path_maintenance_valid`: the updated path folds the
  unchanged leaf to the new root.

### Transitions (`Transitions.lean`)

* **`Step.sound`**: a valid, well-formed step is a subtree replacement at a
  position of the step's height.
* **`Step.sum`**: `r'.sum + old.sum = r.sum + new.sum`.
* **`Steps.sum`**: for any sequence, `r'.sum + Σ old = r.sum + Σ new`.
  Holds unconditionally: the covenant conserves sums whether or not the
  nodes it is shown have preimages.
* **`Steps.sound`**: a sequence of grounded steps (each new node the root of
  some tree) from the root of a tree ends at the root of a tree of the same
  depth. This is the induction invariant behind section 10.2.
* **`leafStep_sound`**: a valid leaf-level step identifies a position
  holding exactly the old leaf and produces the root of the tree with that
  position rewritten.
* **`ExitK.no_inflation`**: `out0 + Σ payouts ≤ S`. No exit transaction
  creates value; the slack is the fee option of 7.2 rule 3.
* **`ExitK.exact_conservation`**: in `EXIT_K^=`, `out0 + Σ payouts = S`.
* **`ExitK.single_sound`**: an exited leaf was in the tree, output 0
  commits to the tree without it, and `out0 + amount = S`.
* **`payable`** (the headline of section 10.2): for any tree and any
  position holding a leaf, the honest witness is a valid step from the
  current root to the root of the tree without that leaf, the new sum is
  the old sum minus the leaf amount, and no other position changes.
  Together with `no_inflation` this is: *whoever holds a leaf and its path
  can always construct an accepted `EXIT` paying the leaf amount, without
  anyone's cooperation and without touching anyone else's leaf.*
* **`exit_available`**: `payable` as an accepted `ExitK`: the block made
  of the leaf, its honest path and the payout `(leaf.exit_key,
  leaf.amount)` is accepted under either payout rule and on either branch
  (owner exit or eviction), given the signer's authorisation. This is the
  form that names the key the output pays. **`ExitK.pays_exit_key`**:
  every block of an accepted `EXIT_K` pays its leaf's exit key.
* **`claim_not_final`** (5.2, 7.5 rule 2): no claim or split accepts a
  source at the tier's `SEQ_FINAL`; `Encoding.seqFinalFull_succ_length`
  and `seqFinalMid_succ_length` tie the two constants to the byte lengths.
* **`join_sound`**: a join fills an *empty* subtree (by `root_inj`, nothing
  but the empty tree has root `E_h`), output 0 equals `S + new.sum`, and if
  the grafted node is the root of a real subtree, output 0 commits to the
  tree with it grafted in, after which every leaf of it is `payable`.
* **`update_sound`**: an update rewrites exactly one leaf and moves the
  output amount by the amount difference.
* **`claim_sound`**: a claim conserves the total, the source position held
  the source leaf, the claim position was empty *after* the source step,
  and output 0 commits to both rewrites.
* **`claim_evictable`** (7.5 rule 5): whoever may evict the source leaf at
  a height may evict the claim leaf there too, with the same key, so
  eviction is a property of a balance and no sequence of carves escapes
  it.
* **`terminal_no_leaf`** (7.8): any tree whose root is `E_D` holds no leaf,
  so the terminal branch of `FINAL` is reachable only when the exit removed
  the last leaf; an exit that leaves a leaf behind cannot take it.
* **`ExitKT.terminal_conservation`**: on the terminal branch the payouts
  are at most `S`, exactly `S` in `EXIT_K^=`, with no tree output; for any
  `K`, by `Steps.sum` and `E_D.sum = 0`.
* **`ExitKT.single_terminal`**: a terminal single exit's leaf was in the
  tree, every other position was already empty, and its amount was the
  whole input amount.
* **`Tree.Sparse.unique`** (5.2, structural uniqueness): in a sparse tree
  two leaves with the same `(owner_key, nonce)` are the same leaf at the
  same position.
* **`Tree.Sparse.absent`**: an `E_0` proof at the derived position is a
  proof that no leaf with that `(owner_key, nonce)` is in the tree.
* **`sparseJoin_sound`**: a sparse `JOIN_0` lands at the position derived
  from the leaf (the path's direction bits determine it), that position
  was empty, output 0 commits to the tree with the leaf there, the tree is
  sparse again, and the sum rises by the leaf amount.
* **`Tree.Sparse.one_position`**: the same leaf bytes cannot occupy two
  positions of a sparse tree. **`sparse_collision_rejected`**: a leaf
  whose derived position is occupied by another leaf has no accepted
  `JOIN_0`. Two leaves with different `(owner_key, nonce)` *can* collide
  (`pos` is an arbitrary function); the model proves the collision is
  rejected, not that a fresh nonce exists or how many tries it takes,
  which is a property of `H_pos`.

### Cohort transitions (`Cohort.lean`)

* **`Tree.sweepPayouts_total`**: the sweep's payouts (every non-empty
  position in position order) sum to the subtree's sum.
* **`evictSubtree_sound`** (7.7): the committed tree held exactly the
  published elements at the published positions, output 0 commits to the
  tree with the subtree emptied, the payouts equal the subtree's sum, and
  the input amount is accounted for on either `FINAL` branch (output 0
  plus payouts, or payouts alone). Grounded by construction: the witness
  publishes the subtree.
* **`rewrite_sound`** (`REWRITE_h`): the committed tree held the old
  elements, output 0 commits to the tree with the new elements, unchanged
  positions keep their element, every other subtree of height `h` is
  untouched, `out0 + Σ old = S + Σ new` (rule 6), and the payouts never
  exceed what left the tree.
* **`rewrite_exit_conservation`**: when no new element is a leaf, output 0
  plus the payouts equals the input amount, the statement of
  `ExitK.exact_conservation` for a whole cohort.
* **`rewrite_payout_conservation`**: for a rewrite that mixes exits,
  joins, resizes and unchanged positions, output 0 plus the payouts (one
  per exiting position) plus the reclaimed amounts (7.9 rule 8, zero
  without `RECLAIM_KEY` by `Tree.reclaimedTotal_none`) plus the old
  amounts of the positions that keep a leaf equals the input amount plus
  the new total. This is the several-exits case;
  `rewrite_exit_conservation` (output 0, payouts and reclaims sum to the
  input amount) is the instance with nothing kept.
* **`rewrite_final_authorised`** (7.9 rule 3, 0.11.0): a position whose
  old leaf is at `SEQ_FINAL`, is not reclaimable, and whose element
  changes in any way is authorised; the amount-only exemption does not
  reach it. **`rewrite_unsigned_change`**: an unsigned change of a leaf
  that is not reclaimable keeps every field but `amount`, does not lose
  amount, and was not at `SEQ_FINAL`. Rule 8 gives such a leaf no
  exemption, so this holds in the reclaim form unchanged.
* **`rewrite_reclaimable_change`** (7.9 rule 8): a changed reclaimable
  leaf is an amount-only increase, the even member of a pair whose
  transfer its sibling absorbs exactly, or past its deadline (the lock
  time reached its `evict_after`). None needs the leaf's owner, and a
  reclaim before the deadline is impossible.
* **`rewrite_transfer_sound`** (7.9 rule 8, the transfer): when the even
  member of a pair has the transfer shape, the committed tree held the
  reclaimable leaf there and, at the odd member, a leaf that is not
  reclaimable and is owned by and exits to the reclaimable leaf's exit
  key; afterwards
  the even member has the lower amount and every other field unchanged,
  the odd member is raised by exactly the decrease, and the pair's total
  is unchanged. Value moves only from a reclaimable leaf into its own
  sibling.
* **`merge_sound`** (7.5.4): output 0 carries the input amount unchanged
  and the pair's total is conserved; the source position held `src`, the
  sibling held `tgt`, owned by and exiting to `src.exit_key`, and `Y` is
  below the source's amount; afterwards the source is `src` with amount
  `Y` and every other field (`seq` included) unchanged, or `E_0` when `Y`
  is zero, the target is `tgt` raised by the difference and changed in
  nothing else, and every other position is untouched.
* **`reclaim_sound`** (7.11): a reclaim removes one leaf that is
  reclaimable and past its deadline, output 0 commits to the tree without
  it and (off the terminal branch of 7.8) carries the input amount less its amount, and every other
  position is untouched. **`reclaim_only_flagged`**: every leaf that is
  not reclaimable is still in the tree output 0 commits to, at its
  position, and a tree without `RECLAIM_KEY` accepts no reclaim at all.
* **`detach_sound`** (`DETACH_h`): `out0 + out1 = S` across the two outputs,
  output 0 commits to the tree with the subtree emptied, output 1 is a
  well-formed tree output of depth `h` whose root hash is the subtree's
  and whose amount is its total, and every member's path with the shared
  `D − h` upper levels dropped is that member's path in the detached tree.
* **`detach_member_payable`**: the truncated path is a valid `EXIT` step in
  the detached tree paying the leaf amount, by `payable` applied to the
  detached subtree.

### Traces (`Trace.lean`)

Each transition above is proved sound in isolation. `Trace.lean` composes
them along a whole history. A `Trans d` is a transition record in the
tree's own vocabulary (`exit`, `join`, `update`, `claim`, `split`,
`evictSubtree`, `rewrite`, `detach`, `merge`, `reclaim`); `Trans.apply` is the tree it
produces and `Trans.Pre` what the script requires of the current tree;
`Reachable π t xs t'` chains records. `Accepts π d r r'` is one accepted
spend under any script relation and `Chain` a history of them.

* **`Accepts.sound`**, **`Chain.sound`** (the bridge): every root the
  chain reaches from the root of a real tree is the root of a tree
  reachable at the tree level. `Steps.sound` is the single-spend case.
* **`Reachable.ledger`**: the final total plus everything the records
  removed equals the initial total plus everything they added. Value
  leaves only through exits, evictions, update decreases and detached
  cohorts, enters only through joins, update increases and rewrites, and
  carves move nothing; payouts are bounded by what was removed in the
  per-transition theorems. Merges move nothing in or out; a reclaim
  removes its leaf's amount, with no payout.
* **`Reachable.all`**: a leaf predicate that holds initially, that the
  admitted leaves satisfy, that the carve leaf satisfies and that survives
  the source rewrite of a carve holds of every leaf of every reachable
  tree. The admitted-leaf and carve-leaf hypotheses receive the tree the
  record meets, so an instance can discharge them from the script's own
  checks.
* **`Reachable.wf`** (5.2): well-formedness is preserved when admitted and
  carve leaves are well formed, the two leaves of every merged pair total
  less than `2^51`, and `SEQ_FINAL < 2^32`. `Reachable.dust`, `Reachable.evictable` and
  `Reachable.seqAbove` need no hypothesis about merges: the script's
  rules give the floor, and a merge changes no field but `amount`.
* **`Reachable.dust`** (7.5 rule 6, 0.11.0): if the initial tree and the
  operator-written leaves (joins, rewrites) are at or above `DUST_MIN`,
  every leaf of every reachable tree is, so every removal pays a standard
  output. The hypotheses cover joins, rewrites and updates (the operator
  signs each, and 7.8 says it SHOULD NOT write a sub-dust leaf; the
  `UPDATE` script does not enforce the floor). Carves need none: the
  script enforces the floor on them.
* **`Reachable.evictable`** (7.5 rule 5 at the tree level): if every leaf
  is evictable by `K` from height `T` and the operator admits only such
  leaves, every leaf of every reachable tree is. Carves need no
  hypothesis: the carve rule ties the claim leaf to the source. This is
  the statement that no sequence of carves escapes a cohort's sweep.
* **`Reachable.seqAbove`**: a `seq` lower bound on one `(owner_key,
  nonce)` identity is preserved when nothing admitted or carved
  reintroduces the identity at or below it.
* **`chain_state`**: every on-chain root is the root of a reachable tree,
  its committed sum is that tree's total, and every leaf in it has an
  accepted `EXIT_1` paying its exit key.

"No position holds two leaves" is not a theorem: `Tree.get` returns an
`Option Leaf`, so the type makes the state unrepresentable.

### Vouchers and detach (`Voucher.lean`)

A `Voucher` is the three fields its message binds (`tree_id`, the source
leaf's *body*, the claim leaf) and `Voucher.Redeemable` is what `CLAIM`
checks of a `TreeOutput` apart from signatures: the script's `tree_id` is
the voucher's, some leaf at the source position has the voucher's body,
the carve rules hold against that leaf with whatever amount it carries.
`Leaf.Body` is the leaf without its `amount` (5.2), the six fields from
`exit_key` to `seq`, and `Leaf.body` the projection; since 0.13.0 the
voucher and exit-authorisation messages bind it in place of the whole
leaf, so that an amount-only increase by `REWRITE_h` rule 3 voids
neither (7.5, 7.2 rule 7). `Voucher.issue` is the voucher an issuer
signs against the leaf it holds.

* **`voucher_no_replay`**: after a redemption, no leaf with the source's
  body recurs in any reachable tree, given (i) the source identity was
  unique in the tree (5.2), (ii) the claim leaf does not carry that
  identity at or below the source's `seq`, and (iii) nothing later
  admitted or carved does either. The redemption advances the identity's
  `seq` and every later carve advances it further, and the body carries
  `seq`, so the voucher's message never verifies against the tree again,
  whatever amount the leaf then holds. The script checks none of (i) to
  (iii); they are what 5.2, 9.6 and 10.3 require of creators and issuers,
  and the theorem says the single-use property rests on exactly them.
  `voucher_no_replay_leaf` is the pre-0.13.0 form (the source leaf itself
  never recurs), a corollary.
* **`Voucher.canRedeem_iff`** (7.5 rule 3, 7.10, 10.3): full on-chain
  executability (`Voucher.CanRedeem`) equals `Voucher.Redeemable` together
  with either a full-balance draw (`v.claim.amount = l.amount`, reusing
  the drained source position) or the existence of an empty slot in the
  tree (`∃ p₂, T.tree.get p₂ = none`), separating full-balance vouchers
  from partial vouchers when a full cohort is detached.
* **`voucher_survives_topup`**: a voucher redeemable against a leaf stays
  redeemable when the leaf's amount alone is raised, as `REWRITE_h` rule
  3 lets the operator do without the owner, provided the raised residual
  still satisfies 7.5 rule 6 (zero, or at least `DUST_MIN`). The body is
  unchanged, so the message is, and the amount check only gets easier.
  The proviso is the one case the message cannot help: a voucher for the
  whole balance is blocked, not voided, by a top-up below `DUST_MIN`,
  until the residual reaches the floor (10.3 states the exposure).
* **`self_voucher_fixed`**: the voucher whose claim leaf *is* the source
  leaf leaves the tree unchanged and verifies again (no value moves). It
  is the counterexample to the literal claim of 7.5 that the source leaf
  never recurs at the source position, and the reason for hypothesis (ii).
* **`final_never_carved`**: a source at `SEQ_FINAL` is never carved, as a
  trace record (`claim_not_final` at the script level).
* **`detach_partition`**: a detach moves every cohort leaf into the child
  and empties it in the parent; positions outside the cohort are
  untouched. Each leaf is in exactly one of the two outputs.
* **`voucher_survives_detach`**: a voucher redeemable against a cohort
  leaf in the parent is redeemable, as the same message, against the
  child, and no longer against the parent. The child's `tree_id` is the
  parent's by definition of `TreeOutput.detachChild`.

### The pending-leaf receive (`Receive.lean`)

`design/pending-receive.md` and 9.6.3. A `MergeVoucher` is the three
fields its message binds (`tree_id`, the source's body and the level
`Y`), and `MergeVoucher.Redeemable` what `CLAIM^m` checks apart from
signatures. `Tree.levelAt p B` is the amount at `p` when the leaf there
has body `B`, and `mergedOutOfSum p B xs` and `mergedIntoSum p B xs` are
what the merges of a trace move out of and into `p` under `B`.

* **`merge_body_preserved`**: a merge changes no body, so a carve voucher
  redeemable against the source before is redeemable against what is left
  after, as the same message, whenever that covers it. A merge voids no
  voucher.
* **`merge_source_monotone`**: before an accepted merge the source's level
  is above `Y`, afterwards it is exactly `Y`, and the merge moves the
  difference. **`merge_stale_rejected`**: if the source already holds `Y`
  or less, no merge to `Y` is accepted, whatever the target. Replaying a
  redeemed voucher, or an older and higher one after a newer, moves
  nothing.
* **`merge_spent_stays_spent`**: a redeemed voucher is refused in every
  later state whose source position is as the merge left it, whatever
  every other position holds. **`merge_target_free`**: a voucher
  redeemable with one target is redeemable with any other leaf there that
  has the same two keys and passes the same exclusions. The target's
  owner can give it any body and amount alone (`full_drain_lowers_seq`).
  While the level was recorded there, that let one voucher pay repeatedly
  (issue 19).
* **`merge_no_overpay`**: along any trace, the merges out of one source
  position and body move at most `level₀ − Ymin` plus what merges move
  *into* it, `Ymin` being the lowest level signed for it and `level₀` its
  starting amount, provided no record other than a merge raises the
  source's level (`hmono`, see *Where the model is weaker than the
  spec*). Every merge into or out of the source moves value between two
  leaves that exit to the source's exit key. So with no merge into the
  source, replays and stale vouchers together draw at most what the
  lowest voucher signed, and any excess is value the source's own exit
  key passed between its own leaves.
* **`merge_cycle_overpays`**: the case the bound allows for, as a
  concrete accepted trace. Two leaves of one pair, both owned by and
  exiting to one key, merge into each other in turn. Replaying the first
  voucher after the second draws from its source again, 12 in all where
  the lowest level leaves room for 5, and the excess is exactly the 7
  merged into it. With 7.5.4 rule 2 requiring equal exit keys, a merge in
  both directions forces the two leaves' owner and exit keys to be one
  key, so a cycle across keys is impossible (`merge_no_overpay`'s second
  conjunct).
* **`Reachable.exit_value`**: let `heldFor π K` be the amounts of the
  leaves that are not reclaimable and exit to `K`. Along any trace of
  merges and reclaims it never decreases. A reclaim removes only a
  reclaimable leaf, a merge moves value between two leaves with the same
  exit key, and a merge out of a reclaimable leaf only adds. No leaf's
  value that is not reclaimable reaches another key through the receive.

### Binding (`Binding.lean`)

* **`witness_root_binds`**: if `TREE_SPK(r', m') = input scriptPubKey =
  TREE_SPK(r, m)` then `r' = r` and `m' = m`. The script verifies proofs
  against the true root under the true script set.
* **`output_binds`**: the same for output 0, so the successor output
  commits to the computed root and the same `m`.
* **`CCVTweak.binding`**, **`ccv_input_binds`**: the CCV tier's state key
  (BIP-443 data tweak of `NUMS` by the root, then the taproot tweak by `m`)
  as a second `BindingModel`. Its `treeSpk_inj` is proved, not assumed,
  from injectivity of each tweak stage, so `witness_root_binds` and
  `output_binds` hold for a CCV tree; `ccv_input_binds` is the first of
  them stated for `CHECK_INPUT` with the input's own taptree.

### Encodings (`Encoding.lean`)

* **`leBytes_inj`, `le64_inj`, `enc64_inj`**: fixed-width little-endian
  encodings are injective on their range.
* **`enc64_eq_minimal`**: `minimalLE (n + 2^64) = le64 n ‖ 01` for
  `n < 2^64`. This is what `PAD8` (`<2^64> OP_ADD`) relies on.
* **`serializeLeaf_inj`**, **`serializeNode_inj`**: the 116-byte leaf and
  the 82-byte node preimage are injective under the field bounds. With
  SHA-256 collision resistance these discharge `hLeaf_inj` and `hNode_inj`.
* **`minimalLE_two_pow_32_length = 5`**, **`minimalLE_max32_length = 4`**:
  FULL `SEQ_FINAL = 0xFFFFFFFF`.
* **`scriptNum_two_pow_31_length = 5`**, **`scriptNum_max31_length = 4`**:
  MID `SEQ_FINAL = 0x7FFFFFFF`.
* **`scriptNum_neg_max31`**, **`scriptNum_neg_max31_succ`**: `ff ff ff ff`
  is `−(2^31−1)` as a `CScriptNum` and its successor is `fe ff ff ff`, so
  as a `seq` the step goes **down**. Before `NONNEG` guarded `seq_num`, MID's
  carves accepted it. These theorems recorded that and used it only to
  choose a marker. Nobody asked what it did to a voucher, which was issue 14.
* **`seqFinalFull_succ_length`**, **`seqFinalMid_succ_length`**: the two
  `SEQ_FINAL` constants of `Leaf.lean` each fit in four bytes and each
  successor needs five, so `Claim`'s `seq_lt` is exactly the script's
  `seq + 1` size check.
* **`padz_unique`**, **`padz_scriptNum`**, **`padz_scriptNum_neg_seq`**,
  **`padz_scriptNum_nonneg`** (`PADZ`, 4.5, 8.6 and 10.6): for a given `x`
  the gadget accepts exactly one pad, and when it accepts `x = scriptNum n`
  (`n : Nat`) the result is `le32 n` and `n < 2^31`. Over signed
  `CScriptNum` inputs `(z : Int)`, `PADZ` alone is not injective
  (`padz_scriptNum_neg_seq`); guarding `z` with `NONNEG` (`0 ≤ z`) makes the
  inverse unique (`padz_scriptNum_nonneg`) and pins `z + 1` to
  `le32 (field + 1)` with `field < SEQ_FINAL`.
* **`posLo_minimal_iff`**, **`posLo_valid_depth_iff`** (4.5): for `n < 2^32`,
  `scriptNum n = le32 n` holds if and only if `2^23 ≤ n < 2^31` (on
  `[2^23, 2^24)` the fourth byte `0x00` is the mandatory positive
  sign-extension byte), so `0xC0` sparse trees have valid `pos_lo` values if
  and only if `24 ≤ D ≤ 31`.

### What the scripts check (`Script.lean`)

The relations above already contain what a script has to establish:
`claimedSource` writes `seq + 1`, and each relation speaks of one tree
input. A script can miss a check and leave all of them true. This module
states the checks themselves, on witness values. Where one was missing, a
pair of theorems says the rule follows with it and fails without it.
`tools/test_guards.py` removes the same check from the compiled script and
requires the same counterexample to be accepted.

* **`seqStep_claimedSource`**: with `NONNEG`, `carve_source` writes the
  `seq` of `claimedSource` and establishes `Claim`'s `seq_lt`.
  **`seqStep_unguarded_resets`**, **`seqStep_unguarded_decrements`**:
  without it, 129 goes to 0 and 130 to 129 (issue 14).
* **`mergeLevel_exact`**: with `NONNEG`, the number and the bytes given
  for a merge level agree. **`mergeStep_negative_zero_drains`**: without
  it, a voucher for 32,768 empties the source, since `00 80` is zero as a
  number. The lock-time checks have the same guard for the same reason.
  The model's lock times are numbers, so only `tools/test_guards.py`
  covers them, at every `0xC0` site.
* **`TreeTx.at_most_one`**: with the input 0 prologue, a transaction has at
  most one tree input, so every per-input theorem covers the whole
  transaction. **`join_funded`** follows. **`join_unguarded_insolvent`**:
  without the prologue, for any `s > 0`, two trees of `s` accept the same
  join of `s` with nothing else paid in (issue 16).
* **`Msg.parse_unique`**: with the size checks, the pieces the MIN script
  joined are the transaction's own. **`Msg.splice`**: without them, the
  script's output digest can stand in the sequences slot, leaving the real
  outputs free (issue 18).
* **`join_member_can_exit`**: if a `JOIN_h` is accepted over the graft path
  and the member's leaf verifies inside the new node at full height, the
  composed proof is an accepted `EXIT_1`. It does not need
  `Step.Grounded`, so an operator that lies about the rest of the graft
  cannot strand this member. **`short_proof_strands`**: a proof of
  unchecked length can verify for a leaf with no full-length proof
  (issue 20).
* **`posOk_iff`**: `pos_ok` and `PosLoMinimal` accept exactly the values
  below `2^D` whose four bytes are a minimal `CScriptNum` (issue 25).
* **`committed_all`**, **`committed_weaker_free`**: a signer that uses
  `ALL` fixes every output, and `NONE` or `SINGLE` does not. The scripts
  do not check which was used, so this is a hypothesis about the signer
  (issue 26).
* **`machineWidth_hash_iff`**, **`DetachHeight.child`**: why cohort
  heights start at 1 (issue 32). `EvictSubtree`, `Rewrite` and `Detach`
  carry the bounds as fields.
* **`branch_increase_iff`**, **`branch_transfer_iff`**,
  **`rewrite_branch`**, **`branch_drain`**: the reclaim form's choice of
  branch as the scripts make it, and what each branch requires. The choice
  never depends on the lock time (issue 34).

`Voucher.lean` has the theorems about executing a redemption (issue 35).
**`voucher_detach_canRedeem_iff`**: after a detach, a voucher that met
`Redeemable` can be redeemed exactly when it draws the whole balance or the
cohort has an empty position. **`partial_voucher_frozen_by_detach`**: so the
operator alone can freeze a partial one. **`full_drain_same_slot`**,
**`full_drain_lowers_seq`**: a full drain may fill its own slot, so an owner
can `SPLIT` a leaf back to any lower `seq` without the operator.

## Assumptions

Everything is parametric in a `HashModel`, so the theorems hold for any
digest type and hash functions satisfying:

| Field | Meaning | Justification in the deployment |
|---|---|---|
| `hLeaf_inj` | `H_leaf` is injective on leaves | SHA-256 collision resistance + `serializeLeaf_inj` |
| `hNode_inj` | `H_node` is injective on `(lh, ls, rh, rs)` | SHA-256 collision resistance + `serializeNode_inj` |
| `hNode_ne_hLeaf`, `hNode_ne_empty`, `hLeaf_ne_empty` | digests under different tags never collide, and never equal the zero string | distinct BIP-340 tags (`LayerTree/node`, `LayerTree/leaf`); random-oracle heuristic |

The binding argument (`Binding.lean`) additionally assumes `TREE_SPK` is
injective in `(r, m)`: the discrete logarithm assumption on secp256k1 plus
collision resistance of `H_state` and `TapTweak`. For the CCV tier the
assumption is split into `CCVTweak.dataTweak_inj` (collision resistance
of the untagged SHA-256 over `NUMS ‖ r`, plus the discrete logarithm of
`NUMS`: two distinct scalars can give the same x-only key only if
`2·NUMS = −(t₁ + t₂)·G`) and `CCVTweak.tapTweak_inj` (the BIP-341
argument for `TapTweak`), and `treeSpk_inj` is derived from them.

Injectivity is the standard idealisation of collision resistance for
proofs about Merkle structures: a proof that goes through under
injectivity goes through against any adversary that cannot exhibit a
collision, because a collision is exactly the event the assumption rules
out. The model does not quantify the adversary's advantage.

## What is not modelled, and why

* **The tapscript bytecode.** The model states the rules of section 7 as
  relations on nodes and paths, and `Script.lean` states some of the
  scripts' checks. That the compiled scripts perform those checks is
  established by execution, not proof. The Python simulator runs every
  script against the reference tree, `tools/test_guards.py` shows that the
  checks of issues 14, 16 and 18 are what stop their attacks, and the Go
  generators are compared byte for byte with the Python output
  (`spec/golden.json`). A verified interpreter for the tapscript subset
  would close this gap; it is a separate project of a different size.
* **Signatures, keys, lock times.** Authorisation decides *who* may perform
  a transition, not *what* it does to the tree, so it appears as an opaque
  proposition. Nothing about conservation depends on it. This is why the
  authorisation variants of the spec (`UPDATE^x`, `CLAIM^h`, `SPLIT`) need no new
  Lean development: they instantiate the same `Prop` differently, and the
  soundness theorems apply to them verbatim. It is also the boundary of the
  model: that the *script* enforces the authorisation it claims to is shown
  by execution in `tools/test_scripts.py`, not proved here.
* **Transaction structure beyond amounts.** The theorems take the input
  amount and output amounts as parameters, as the script reads them with
  `OP_TX`. The output *scripts* (payouts to `P2TR(exit_key)`) are
  reduced to the key they pay: `Payout` carries it so that every payout
  rule, `ExitBlock.payoutOk` included, can require it to be the leaf's
  exit key. A `DETACH_h` has two tree outputs; the model
  states the second as a root hash and an amount (`Detach.r₁_eq`,
  `Detach.out1_eq`) rather than generalising `Step`, and its taptree
  `m_h` is a `Binding.lean` fact.
* **Concurrency, mempool, reorganisations, timing.** These are the
  off-chain protocol's concerns (sections 9, 10.5, 10.11, Appendix C) and
  the subject of `design/p-model.md`.

## Where the model is weaker than the spec

Each item names what the specification requires and what the model
assumes or leaves open instead. They are as much the output of the
formalisation as the theorems: every one is a place where a proof would
need a hypothesis the script does not check.

* **Uniqueness of `(owner_key, nonce)` (5.2).** The spec requires that no
  two leaves in a tree share the pair; in the dense profile this is the
  creator's obligation. The model does not prove it is preserved: a join,
  update, rewrite or carve can introduce a duplicate, and nothing in the
  scripts stops it. `voucher_no_replay` takes uniqueness of the one
  source identity as a hypothesis and shows single-use rests on it.
* **The self-voucher (7.5, informative).** The spec says that after a
  redemption no tree state contains the source leaf at the source
  position. `self_voucher_fixed` shows the voucher whose claim leaf equals
  its source leaf is a counterexample: it drains the source and places the
  identical leaf back, so the tree is unchanged and the voucher verifies
  again. No value moves, so the risk is nil, but the sentence is false as
  written and the single-use argument needs the claim leaf to differ from
  the source in identity or `seq` (hypothesis (ii) of `voucher_no_replay`).
* **The sub-dust top-up (7.5 rule 6, 10.3).** `voucher_survives_topup`
  needs the raised residual to satisfy rule 6. The scripts enforce the
  floor and nothing bounds the operator's top-up, so a whole-balance
  voucher can be blocked by a top-up smaller than `DUST_MIN`; the model
  states the proviso rather than hiding it.
* **`seq` monotonicity (10.3).** The spec's replay argument says no later
  state reproduces the source bytes because `seq` only advances. An
  `UPDATE` or `REWRITE_h` may set any `seq`, including a lower one, with
  the owner's and operator's signatures, and a `JOIN` may admit a leaf
  with any `seq`. `Reachable.seqAbove` therefore takes "no admitted leaf
  reintroduces the identity at or below the redeemed `seq`" as a
  hypothesis; it is the issuer's self-harm case and 9.6's bookkeeping
  rule, not a covenant guarantee.
* **Amounts above zero and below `2^51` (5.2).** The scripts do not check
  `amount > 0` (7.8 says so), nor the upper bound. `Reachable.wf` takes
  well-formedness of every admitted and carve leaf as a hypothesis; only
  the source rewrite of a carve is shown to preserve the bounds by
  itself. With the 0.11.0 `DUST_MIN` floor, `Reachable.dust` gives the
  positive lower bound from the script for carves and merges, and still
  assumes it from the operator for joins, updates and rewrites.
* **Key validity (5.2).** `exit_key`, `owner_key` and `evictor_key` must
  be x coordinates of curve points. Keys are `Nat`s below `2^256` here;
  `lift_x` is not modelled.
* **The sparse position function (5.4).** `pos` is an arbitrary function
  of `(owner_key, nonce)`. `posOk_iff` gives the exact `pos_lo` values and
  depths the `0xC0` tiers can use. The model proves nothing about `H_pos`:
  not that collisions are rare, and not that a fresh nonce exists.
* **`tree_id` inheritance (6.2, 7.10 rule 3).** The spec requires the
  detach script's `m_h` to compile the parent's `tree_id`. The model
  states inheritance by definition (`TreeOutput.detachChild`); that the
  script constant is the right one is a creation-time property of the
  generators, checked by `tools/test_scripts.py`, not here.
* **Lineage uniqueness of `tree_id` (6.2).** That no two unrelated trees
  share a `tree_id` is a requirement on creators (the RECOMMENDED
  derivation from a spent outpoint makes it structural). The model has
  one `TreeOutput` at a time and never compares two lineages.
* **Authorisation (7.2 to 7.10).** Every signature and lock-time check is
  an opaque `Prop`. `rewrite_unsigned_change` and
  `rewrite_final_authorised` say which positions of a rewrite are
  authorised, not that any signature verifies. `Leaf.EvictableBy` names
  the two facts the eviction branch checks (evictor key, lease) and
  `exit_available` accepts the eviction block given its authorisation; the
  lock time itself is not a model object.
* **The terminal branch (7.8) in traces.** `Accepts` admits the terminal
  branch (`r' = E_D` is the root of the empty tree), but a history that
  takes it has no tree output afterwards; the model continues to speak of
  a root. Nothing is wrong, but "the trace ends" is not stated.
* **`JOIN_h` grafts.** `Accepts.join` requires the grafted node to have a
  preimage tree (`Step.Grounded`). The script does not check it; 7.3 rule
  4 makes it the joiners' obligation. `join_member_can_exit` shows that a
  member who checks both of its proofs at full length can exit without it.
  `Chain.sound` still needs it to say anything about the rest of the graft.
* **`CLAIM^x`, `UPDATE^x`, `REWRITE_h^x` (7.4 rule 5, 7.5.3, 7.9 rule 7).**
  The exit-key consent variants add a signature and change nothing else;
  they instantiate the same relations with a stronger `auth`. That no
  script without the signature sits beside them is a property of the
  compiled set, which the model does not have. The option sweeps check it.
* **Two tree outputs in one transaction (7.1 rule 1).** `TreeTx.at_most_one`
  proves that the input 0 prologue leaves one tree *input*. The model still
  has one tree *output* per spend; `Detach` states the second as a root and
  an amount.
* **Replay of merge vouchers (7.5.4, 9.5, 9.6.3).** Once the source
  holds `Y` or less the voucher moves nothing (`merge_stale_rejected`),
  and `merge_no_overpay` bounds what merges draw from a source over a
  trace. Its hypothesis `hmono` says that no record other than a merge
  raises the amount at the source under the same body. No script checks
  it. The operator establishes it for the writes it co-signs, by the floor
  rule of 9.5. Two kinds of carve can also raise it. One is a carve into a slot the
  source has left, which spends the carver's own value. When the operator
  is the carver, 9.5 rules 1, 3 and 4 forbid that. The other is a partial
  carve of the leaf in that slot, one `seq` before the voucher's body. Only
  the leaf's owner can authorise it, and 9.5 rule 5 forbids it to the
  operator. The theorem
  follows one position, so a copy of the source at another position is
  outside it. Rules 3 and 4 forbid the operator to create one. Merges
  into the source are not a hypothesis: they are counted in the bound, and
  they move value only between leaves of one exit key.
* **Fixed by the rule change: the merge target's exit key (7.5.4 rule
  2) and the transfer sibling's (7.9 rule 8).** The first version of the
  rules required the target to be *owned* by the source's exit key but
  not to *exit* to it. The model found two consequences: value could
  leave a key's exits through a merge into a leaf owned by that key that
  exits elsewhere, and two leaves each owned by the other's exit key
  could merge back and forth, so a replayed voucher moved value across
  keys again. Both rules now also require equal exit keys
  (`MergeOk.exit_eq`, `Tree.Transfer`), after which
  `Reachable.exit_value` holds with no leak term and the only cycles
  left are within one key (`merge_cycle_overpays`).
* **The merged pair's total (5.2).** `Y` is below the source's amount, but
  the target can rise to the pair's total, which the script does not bound
  below `2^51`. `Reachable.wf` takes that bound as a hypothesis for every
  merge, like the upper amount bound elsewhere.
* **Signature hash types (7.2 rule 3, 10.7).** The scripts cannot see which
  hash type an owner's signature used. `committed_weaker_free` shows that
  `NONE` and `SINGLE` leave outputs open, so using one that commits to all
  outputs is the signer's duty.
* **Single use of nonces (C.3.6).** A MuSig2 nonce used for two messages
  reveals the key. No script can see this. Each channel party records a
  nonce's use before it sends a signature.
* **Lock times (7.9 rule 8, 7.11).** The deadline checks are stated
  against a lock-time parameter of the transaction (`Rewrite`,
  `Reclaim`, `Trans.reclaim`). That it is a block height or time that
  only grows along the chain, and that `nSequence` enables it, is not
  modelled.
* **Rule 8 in traces.** The trace layer's rewrite record carries no
  authorisation (its `Pre` is `True`), so `Reachable.exit_value` covers
  merges and reclaims only. Rule 8 is stated per transaction:
  `rewrite_unsigned_change` (a leaf that is not reclaimable changes
  without its owner only by an amount increase), `rewrite_transfer_sound`
  and `rewrite_reclaimable_change`.
* **The dust floor on exits (0.11.0).** `Reachable.dust` shows every leaf
  is at or above `DUST_MIN`; that an exit output of that amount is
  standard is a policy fact outside the model.

## Three things the proofs made precise

**Grafted nodes.** `Steps.sum` needs no assumption about the nodes a step
presents; `Steps.sound` needs each new node to be the root of *some* tree
(`Step.Grounded`). Leaf-level steps are grounded by construction. A
`JOIN_h` graft is grounded only if the operator's `(new_hash, new_sum)`
has a preimage tree. If it does not, the sum is still conserved on-chain
but nothing below the node can ever be proven, so the grafted value is
frozen. This is why section 9.2 makes it a MUST for joiners to verify their
own paths inside the subtree before funding the join: the covenant
protects the *sum*, the joiners protect their *membership*.

**Drained sources in `CLAIM`.** `claim_sound` shows the claim position must
be empty *after* the source step, not before. A source drained to zero
becomes `E_0` and may therefore legitimately serve as the claim position
in the same transaction. The scripts allow this; the model shows it is
harmless.

**Published subtrees are grounded by construction.** `EvictSubtree` and
`Rewrite` take the subtree as a `Tree h` because the witness publishes
its `2^h` elements and `leaves_inj` says those elements name exactly one
tree. So a cohort join made through `REWRITE_h` carries no `JOIN_h`
caveat: the grafted value is provable the moment the transaction is, and
`Steps.sound` needs no `Grounded` hypothesis for it. `Detach` publishes
only the subtree node, but the subtree it detaches was already in the
tree, so `detach_sound` recovers it as `t.getSub p` from `fold_sound`.

## Layout

```
formal/
  lakefile.lean            Lake configuration (core library only)
  lean-toolchain           leanprover/lean4:v4.24.0
  LayerTree.lean           root module, imports everything
  LayerTree/Hash.lean      HashModel: the idealised hash assumptions
  LayerTree/Leaf.lean      Leaf, Leaf.WF, Node, leafNode
  LayerTree/Tree.lean      Tree, Pos, root, total, paths, fold, the tree theorems
  LayerTree/Transitions.lean  Step, Steps, EXIT/JOIN/UPDATE/CLAIM, the terminal branch, sparse positions
  LayerTree/Cohort.lean    EVICT_SUBTREE_h, REWRITE_h, DETACH_h, CLAIM^m, RECLAIM_1
  LayerTree/Trace.lean     transition records, reachability, the chain bridge, trace invariants
  LayerTree/Voucher.lean   vouchers, non-replay, the self-voucher, detach and tree_id
  LayerTree/Receive.lean   merge vouchers, replay and what nothing done to the target can change, the exit-key value invariant
  LayerTree/Binding.lean   TREE_SPK binding (FULL, and CCV via CCVTweak)
  LayerTree/Encoding.lean  le64, enc64 minimality, serialisation injectivity, SEQ_FINAL, PADZ
  LayerTree/Script.lean    what the scripts check, and the counterexample without each check
  LayerTree/Axioms.lean    #print axioms audit for the headline theorems
  p/, tla/                 the P and TLA+ models, each with a check.py
  obligations.json         who enforces each assumption below, who loses, and the evidence
```
