import LayerTree.Encoding
import LayerTree.Voucher

/-!
# What the scripts check, and why each check is needed

The other modules state the rules of section 7 as relations on leaves, nodes
and paths. Those relations already contain the conclusions the scripts have to
earn: `claimedSource` writes `seq + 1`, and every relation speaks of one tree
input. A script can miss a check and leave every theorem about them true.

This module models the checks themselves, on the values a witness supplies.
Where a check has been missing, it appears as a `Bool` guard and comes with two
theorems: with the guard the checks imply the rule, and without it they do not,
by a concrete counterexample. `tools/test_guards.py` is the other half of each
pair. It removes the same check from the compiled script and requires the same
counterexample to be accepted.

That pairing is a test, not a proof. Nothing here interprets tapscript, so that
a compiled script performs exactly these checks is still established by
execution (`formal/obligations.json`).
-/

namespace LayerTree.Script

open LayerTree.Encoding

/-! ## The source's `seq` in a `0xC0` carve (7.5 rule 2, 10.6) -/

/-- What `carve_source` checks about `seq`. `z` is the witness's signed
`seq_num`, `field` the source leaf's `seq`, and `out` the four bytes written
as the new leaf's `seq`. `guard` is the `NONNEG` check on `z`. -/
structure SeqStep (guard : Bool) (field : Nat) (z : Int) (z0 w0 z1 w1 out : List Nat) : Prop where
  nonneg : guard = true → 0 ≤ z
  old : padz (scriptNum z) z0 w0 = some (le32 field)
  new : padz (scriptNum (z + 1)) z1 w1 = some out

/-- **With `NONNEG`, a carve writes what the model says it writes**: the bytes
of `claimedSource`'s `seq`, for a source below the tier's `SEQ_FINAL`. The
second part is the `seq_lt` field of `Claim`, so both facts `Claim` assumes
about `seq` follow from the script's checks. -/
theorem seqStep_claimedSource {src : Leaf} {v : Nat} {z : Int}
    {z0 w0 z1 w1 out : List Nat} (hseq : src.seq < 2 ^ 32)
    (h : SeqStep true src.seq z z0 w0 z1 w1 out) :
    src.seq < Leaf.seqFinalMid ∧
      ∀ l, claimedSource src v = some l → out = le32 l.seq := by
  obtain ⟨hlt, hout⟩ := (padz_scriptNum_nonneg hseq (h.nonneg rfl) h.old).2.2 h.new
  refine ⟨hlt, fun l hl => ?_⟩
  unfold claimedSource at hl
  split at hl
  · cases hl
  · rw [← Option.some.inj hl]; exact hout

/-- **Without `NONNEG`, `seq` can go to zero** (issue 14): at 129 the witness
supplies -1, whose padded encoding is the field's, and its successor is 0. -/
theorem seqStep_unguarded_resets :
    SeqStep false 129 (-1) [0, 0, 0] [0] [0, 0, 0, 0] [] (le32 0) :=
  ⟨by simp, by decide, by decide⟩

/-- **Without `NONNEG`, `seq` can go down by one**: 130 to 129. Alternating
this with an honest carve redeems two vouchers for ever. -/
theorem seqStep_unguarded_decrements :
    SeqStep false 130 (-2) [0, 0, 0] [0] [0, 0, 0] [0] (le32 129) :=
  ⟨by simp, by decide, by decide⟩

/-! ## The level of a `0xC0` merge (7.5.4 rule 3, 10.6) -/

/-- A `CScriptNum` as consensus reads it. `MINIMALDATA` is relay policy, so
a miner can include an encoding that is not minimal. -/
def readNum (b : List Nat) : Int :=
  match b.getLast? with
  | none => 0
  | some top =>
    let mag := ofLE (b.dropLast ++ [top % 128])
    if 128 ≤ top then -(mag : Int) else mag
where
  /-- The little-endian value of a byte string. -/
  ofLE : List Nat → Nat
    | [] => 0
    | x :: xs => x + 256 * ofLE xs

/-- What the merge scripts check of the level. `yb` is the witness's
element for it, `signed` the level in the voucher and `level` the number
the script computes with. `guard` is `NONNEG`, which requires the element
to be the minimal encoding of a number that is not negative. -/
structure MergeLevel (guard : Bool) (signed : Nat) (yb z w : List Nat) (level : Int) : Prop where
  nonneg : guard = true → ∃ n : Nat, yb = scriptNum n
  voucher : padz yb z w = some (le32 signed)
  read : level = readNum yb

/-- With `NONNEG`, the element is the signed level's own encoding, so the
script cannot compute with another number. -/
theorem mergeLevel_exact {signed : Nat} {yb z w : List Nat} {level : Int}
    (hs : signed < 2 ^ 32) (h : MergeLevel true signed yb z w level) :
    yb = scriptNum signed ∧ level = readNum (scriptNum signed) := by
  obtain ⟨n, rfl⟩ := h.nonneg rfl
  have hn := (padz_scriptNum_nonneg hs (Int.natCast_nonneg n) h.voucher).1
  exact ⟨by rw [hn], by rw [h.read, hn]⟩

/-- **Without it, negative zero empties the source.** `00 80` is the number
0 and, padded, the four bytes of 32,768: a voucher that leaves 32,768 in
the source is redeemed as one that leaves nothing. The dust rule does not
see it, since it allows a level of zero. -/
theorem mergeStep_negative_zero_drains :
    MergeLevel false 32768 [0x00, 0x80] [0, 0] [0, 0] 0 ∧
      readNum (scriptNum (32768 : Nat)) = 32768 :=
  ⟨⟨by simp, by decide, by decide⟩, by decide⟩

/-! ## One tree input per transaction (7.1 rule 1) -/

/-- A tree input of a transaction: its index and the root it spends. -/
structure TreeInput (H : Type) where
  idx : Nat
  r : Node H

/-- A transaction as all of its tree inputs see it together. `accepts` is the
relation one input's script establishes, for the output 0 they all share.
`guard` is the `<SEL_CURR_INPUT> OP_TX OP_0 OP_NUMEQUALVERIFY` prologue. -/
structure TreeTx {H : Type} (guard : Bool) (accepts : Node H → Prop)
    (inputs : List (TreeInput H)) : Prop where
  distinct : (inputs.map TreeInput.idx).Nodup
  prologue : guard = true → ∀ i ∈ inputs, i.idx = 0
  accepted : ∀ i ∈ inputs, accepts i.r

/-- **The prologue leaves at most one tree input**, whatever the transitions
are. So every per-input theorem of this development is a theorem about the
whole transaction. -/
theorem TreeTx.at_most_one {H : Type} {accepts : Node H → Prop} {inputs : List (TreeInput H)}
    (h : TreeTx true accepts inputs) : inputs.length ≤ 1 := by
  match inputs, h with
  | [], _ => simp
  | [_], _ => simp
  | a :: b :: rest, h =>
    have ha := h.prologue rfl a (by simp)
    have hb := h.prologue rfl b (by simp)
    have hd := h.distinct
    simp [ha, hb] at hd

/-- The sum rule of a `JOIN` (7.3) as one tree input checks it: output 0 is
that input's sum plus the value joined. -/
def joinSum {H : Type} (added out0 : Nat) (r : Node H) : Prop := out0 = r.sum + added

/-- A join is funded when everything the successor owes is paid for: the
claims of every tree spent, plus the value joined, are covered by the trees
spent and the other inputs. -/
def Funded {H : Type} (inputs : List (TreeInput H)) (added extra : Nat) : Prop :=
  (inputs.map (·.r.sum)).sum + added ≤ (inputs.map (·.r.sum)).sum + extra

/-- **With the prologue, a join is funded from outside the trees.** -/
theorem join_funded {H : Type} {added out0 extra : Nat} {i : TreeInput H}
    {inputs : List (TreeInput H)} (hi : i ∈ inputs)
    (h : TreeTx true (joinSum added out0) inputs)
    (hval : out0 ≤ (inputs.map (·.r.sum)).sum + extra) : Funded inputs added extra := by
  have hlen := h.at_most_one
  match inputs, hi, hlen with
  | [a], hi, _ =>
    have ha := h.accepted a (by simp)
    unfold joinSum at ha
    simp [Funded] at *
    omega

/-- **Without the prologue, one tree funds another's join** (issue 16). Two
trees of `s` each accept the same join of `s` with no other input. Output 0
holds `2s` and owes the members of only one of them. The issue's figures are
`s = 175,000`. -/
theorem join_unguarded_insolvent {H : Type} (a : H) (s : Nat) (hs : 0 < s) :
    let inputs : List (TreeInput H) := [⟨0, ⟨a, s⟩⟩, ⟨1, ⟨a, s⟩⟩]
    TreeTx false (joinSum s (s + s)) inputs ∧
      s + s ≤ (inputs.map (·.r.sum)).sum + 0 ∧ ¬ Funded inputs s 0 := by
  refine ⟨⟨by simp, by simp, by simp [joinSum]⟩, by simp, ?_⟩
  simp [Funded]
  omega

/-! ## The MIN tier's signature message (4.4, 8.11) -/

/-- The pieces `sighash_tail` joins between the message's two constant ends,
in order. `out` is the output digest the script computes; `prev`, `seqs` and
`leaf` are witness slices, as are `ver` and `lock`. -/
structure Msg where
  (ver lock prev amt spk seqs out leaf : List Nat)

/-- The message body. The five constant bytes are the spend type and the input
index. -/
def Msg.bytes (m : Msg) : List Nat :=
  m.ver ++ (m.lock ++ (m.prev ++ (m.amt ++ (m.spk ++ (m.seqs ++ (m.out ++
    ([2, 0, 0, 0, 0] ++ m.leaf)))))))

/-- The BIP-341 widths. The digests the script computes have theirs already;
the `OP_SIZE` checks establish the other five. -/
structure Msg.Sized (m : Msg) : Prop where
  ver : m.ver.length = 4
  lock : m.lock.length = 4
  prev : m.prev.length = 32
  amt : m.amt.length = 32
  spk : m.spk.length = 32
  seqs : m.seqs.length = 32
  out : m.out.length = 32
  leaf : m.leaf.length = 32

/-- **With the size checks, the message has one parse.** The pieces the script
joined are the transaction's own, so its output digest commits to the real
outputs and its 16-byte amounts preimage to exactly two inputs. -/
theorem Msg.parse_unique {w real : Msg} (hw : w.Sized) (hr : real.Sized)
    (h : w.bytes = real.bytes) : w = real := by
  unfold Msg.bytes at h
  obtain ⟨e1, h⟩ := append_inj_fixed (hw.ver.trans hr.ver.symm) h
  obtain ⟨e2, h⟩ := append_inj_fixed (hw.lock.trans hr.lock.symm) h
  obtain ⟨e3, h⟩ := append_inj_fixed (hw.prev.trans hr.prev.symm) h
  obtain ⟨e4, h⟩ := append_inj_fixed (hw.amt.trans hr.amt.symm) h
  obtain ⟨e5, h⟩ := append_inj_fixed (hw.spk.trans hr.spk.symm) h
  obtain ⟨e6, h⟩ := append_inj_fixed (hw.seqs.trans hr.seqs.symm) h
  obtain ⟨e7, h⟩ := append_inj_fixed (hw.out.trans hr.out.symm) h
  have e8 := List.append_cancel_left h
  cases w; cases real
  simp only at e1 e2 e3 e4 e5 e6 e7 e8
  simp [e1, e2, e3, e4, e5, e6, e7, e8]

/-- **Without them it has another** (issue 18). An empty `seqs` and a 64-byte
`leaf` move the script's output digest `D` into the sequences slot. The real
output digest is then `02 00 00 00 00` followed by any `X`, over outputs the
script never sees. -/
theorem Msg.splice (v l p a s D X leaf : List Nat) :
    (Msg.mk v l p a s [] D (X ++ ([2, 0, 0, 0, 0] ++ leaf))).bytes =
      (Msg.mk v l p a s D ([2, 0, 0, 0, 0] ++ X) leaf).bytes := by
  simp [Msg.bytes]

/-! ## Sparse `pos_lo` under `0xC0` (4.5) -/

/-- `pos_ok` and `PosLoMinimal`, as the Python and Go code compute them from
the first four bytes of `H_pos`, here the digits of `n`. -/
def posOk (D n : Nat) : Prop :=
  24 ≤ D ∧ D ≤ 31 ∧ n / 256 / 256 / 256 % 256 < 128 ∧
    (n / 256 / 256 / 256 % 256 ≠ 0 ∨ 128 ≤ n / 256 / 256 % 256) ∧ n < 2 ^ D

/-- **The off-chain check accepts exactly what the script can**: in a tree of
depth `D ≤ 31`, the values below `2^D` whose four bytes are a minimal
`CScriptNum` (issue 25). -/
theorem posOk_iff {D n : Nat} (hD : D ≤ 31) (hn : n < 2 ^ 32) :
    posOk D n ↔ n < 2 ^ D ∧ scriptNum (n : Int) = le32 n := by
  rw [posLo_minimal_iff hn]
  have h23 : 2 ^ 23 = 8388608 := rfl
  have h31 : 2 ^ 31 = 2147483648 := rfl
  have h32 : 2 ^ 32 = 4294967296 := rfl
  constructor
  · rintro ⟨_, _, htop, hmin, hlt⟩
    exact ⟨hlt, by omega, by omega⟩
  · rintro ⟨hlt, hlo, hhi⟩
    refine ⟨?_, hD, by omega, by omega, hlt⟩
    by_cases h : 24 ≤ D
    · exact h
    · have : 2 ^ D ≤ 2 ^ 23 := Nat.pow_le_pow_right (by omega) (by omega)
      omega

/-! ## What a transaction signature covers (7.2 rule 3, 10.7) -/

/-- The output half of a BIP-341 hash type. `ANYONECANPAY` changes only the
input half, so it does not appear. -/
inductive OutType | all | none | single
  deriving DecidableEq

/-- What the signature message says about the outputs, for input `i`. -/
def committed {Out : Type} (ty : OutType) (i : Nat) (outs : List Out) : List Out :=
  match ty with
  | .all => outs
  | .none => []
  | .single => outs[i]?.toList

/-- **A signer that uses `ALL` fixes every output.** The scripts do not inspect
the hash type, so `hty` is an assumption about the signer (issue 26). -/
theorem committed_all {Out : Type} {ty : OutType} (hty : ty = .all) {i : Nat}
    {outs outs' : List Out} (h : committed ty i outs = committed ty i outs') : outs = outs' := by
  subst hty; exact h

/-- **Nothing weaker will do.** `NONE` leaves every output free, and `SINGLE`
at the tree input leaves output 1 free, which is where an exit pays. -/
theorem committed_weaker_free :
    committed OutType.none 0 [1, 2] = committed OutType.none 0 [3] ∧
      committed OutType.single 0 [1, 2] = committed OutType.single 0 [1, 3] := by
  decide

/-! ## Cohort heights (7.7, 7.9, 7.10) -/

/-- The heights at which `EVICT_SUBTREE_h` and `REWRITE_h` may be compiled. -/
def CohortHeight (D h : Nat) : Prop := 1 ≤ h ∧ h ≤ D

/-- The heights at which `DETACH_h` may be compiled. -/
def DetachHeight (D h : Nat) : Prop := 1 ≤ h ∧ h < D

/-- A node's entry as the `0xC0` post-order machine leaves it on the stack.
`sc` is `hash || enc64 sum`, 41 bytes. Each internal node's hash step replaces
two of them, and the root's step also strips the sum, leaving 32 bytes. -/
def machineWidth : Nat → Nat
  | 0 => 41
  | _ + 1 => 32

/-- **The machine leaves a node hash exactly at a legal height** (issue 32). At
`h = 0` no hash step runs, so the fold above would hash a 41-byte child. -/
theorem machineWidth_hash_iff {D h : Nat} (hD : h ≤ D) :
    machineWidth h = 32 ↔ CohortHeight D h := by
  cases h with
  | zero => simp [machineWidth, CohortHeight]
  | succ n => simp [machineWidth, CohortHeight]; omega

/-- A detached cohort can itself hold a legal cohort, so it is never a tree of
depth 0. -/
theorem DetachHeight.child {D h : Nat} (hd : DetachHeight D h) : CohortHeight h 1 :=
  ⟨Nat.le_refl 1, hd.1⟩

/-! ## The reclaim form's choice of branch (7.9 rule 8) -/

/-- The branch a reclaim-form rewrite takes for a changed reclaimable leaf. -/
inductive Branch | increase | transfer | reclaim
  deriving DecidableEq, Repr

/-- The choice as the scripts and `reclaimRewriteStep` make it. It depends on
the position's side, the old leaf and the new element, and **not on the lock
time**: passing the deadline never moves a change to another branch. -/
def branch (π : Params) (even : Bool) (old : Leaf) : Option Leaf → Branch
  | none => .reclaim
  | some new =>
    if new = { old with amount := new.amount } then
      if old.amount ≤ new.amount then
        if old.seq = π.seqFinal then .reclaim else .increase
      else if even then .transfer else .reclaim
    else .reclaim

theorem branch_increase_iff {π : Params} {even : Bool} {old : Leaf} {o : Option Leaf} :
    branch π even old o = .increase ↔ old.AmountOnlyIncrease π o := by
  unfold Leaf.AmountOnlyIncrease
  cases o with
  | none => simp [branch]
  | some new =>
    simp only [branch, Option.some.injEq]
    constructor
    · intro h
      split at h
      · split at h
        · split at h
          · cases h
          · exact ⟨new, rfl, by assumption, by assumption, by assumption⟩
        · split at h <;> cases h
      · cases h
    · rintro ⟨n, rfl, hb, hle, hs⟩
      rw [if_pos hb, if_pos hle, if_neg hs]

theorem branch_transfer_iff {π : Params} {even : Bool} {old : Leaf} {o : Option Leaf}
    (hrc : π.Reclaimable old) :
    branch π even old o = .transfer ↔ even = true ∧ old.TransferShape π o := by
  unfold Leaf.TransferShape
  cases o with
  | none => simp [branch]
  | some new =>
    simp only [branch, Option.some.injEq]
    constructor
    · intro h
      split at h
      · split at h
        · split at h <;> cases h
        · split at h
          · exact ⟨by assumption, hrc, new, rfl, by assumption, by omega⟩
          · cases h
      · cases h
    · rintro ⟨he, _, n, rfl, hb, hlt⟩
      rw [if_pos hb, if_neg (by omega), if_pos he]

/-- **The branch decides what the rewrite needs** (issue 34). An accepted
rewrite whose change takes the transfer branch moves exactly the decrease into
the odd sibling, whatever the lock time. One that takes the reclaim branch at
an even position is past the deadline. -/
theorem rewrite_branch {h : Nat} {H : Type} [HashModel Leaf H] {π : Params}
    {auth : Pos h 0 → Prop} {lockTime : Nat} {r r' : Node H} {path : List (Bool × Node H)}
    {old new : Tree h} {out0 : Nat} {payouts : List Payout}
    (hr : Rewrite h π auth lockTime r path old new r' out0 payouts)
    (c : Pos h 1) (l : Leaf) (hl : old.get (c.pairAt false) = some l)
    (hrc : π.Reclaimable l) (hne : new.get (c.pairAt false) ≠ some l) :
    (branch π true l (new.get (c.pairAt false)) = .transfer → old.Transfer π new c) ∧
      (branch π true l (new.get (c.pairAt false)) = .reclaim → l.evictAfter ≤ lockTime) := by
  refine ⟨fun hb => hr.transfer c l hl ((branch_transfer_iff hrc).1 hb).2, fun hb => ?_⟩
  refine hr.deadline _ l hl hne hrc (fun hi => ?_) (fun ⟨_, _, hs⟩ => ?_)
  · rw [branch_increase_iff.2 hi] at hb; cases hb
  · rw [(branch_transfer_iff hrc).2 ⟨rfl, hs⟩] at hb; cases hb

/-- Emptying a pending leaf always takes the reclaim branch, so a full drain
before the deadline has to use `CLAIM^m`. -/
theorem branch_drain (π : Params) (even : Bool) (old : Leaf) :
    branch π even old none = .reclaim := rfl

/-! ## Proofs that carry their depth and height (9.2, 9.6) -/

/-- An inclusion proof for a node of height `h` in a tree of depth `d`. The
length is part of the type, as `Proof.Verify`'s expected depth and height are
part of its arguments. -/
structure Incl (H : Type) (d h : Nat) where
  path : List (Bool × Node H)
  len : path.length + h = d

variable {H : Type} [M : HashModel Leaf H]

def Incl.verifies {d h : Nat} (π : Incl H d h) (n r : Node H) : Prop := fold n π.path = r

theorem fold_append (n : Node H) (a b : List (Bool × Node H)) :
    fold n (a ++ b) = fold (fold n b) a := by
  induction a with
  | nil => rfl
  | cons x a ih => simp [ih]

/-- A leaf's proof in a grafted subtree and the graft's proof make the leaf's
proof in the tree. -/
def Incl.trans {d h : Nat} (g : Incl H d h) (s : Incl H h 0) : Incl H d 0 :=
  ⟨g.path ++ s.path, by have := g.len; have := s.len; simp at *; omega⟩

/-- **A member that checks both proofs can exit** (issue 20, 9.2 step 3). If
`JOIN_h` is accepted over the graft path and the member's leaf verifies inside
the new node at full height, the composed proof is an accepted `EXIT_1` from
the new root, paying the leaf's amount. Nothing here assumes the rest of the
grafted node is a real tree, so this discharges `Step.Grounded` for the
member's own exit: an operator that lies about the other leaves cannot strand
this one. -/
theorem join_member_can_exit {auth : Prop} {d h : Nat} {r r' new : Node H} {out0 : Nat}
    (g : Incl H d h) (s : Incl H h 0) (l : Leaf) (hj : Join auth h r g.path new r' out0)
    (hs : s.verifies (leafNode (some l)) new) (exact isEvict : Bool) (a : Prop) (ha : a) :
    ∃ r'' : Node H,
      ExitK exact r' [⟨l, (g.trans s).path, l.payout, isEvict, a⟩] r'' r''.sum ∧
        r''.sum + l.amount = r'.sum := by
  have hold : fold (leafNode (some l)) (g.trans s).path = r' := by
    show fold _ (g.path ++ s.path) = r'
    rw [fold_append, show fold (leafNode (some l)) s.path = new from hs]
    exact hj.step.2
  refine ⟨fold (leafNode none) (g.trans s).path, ?_, ?_⟩
  · refine ⟨?_, rfl, ?_, ?_⟩
    · exact Steps.cons ⟨hold, rfl⟩ (Steps.nil _)
    · intro b hb
      simp at hb
      subst hb
      cases exact <;> cases isEvict <;> simp [ExitBlock.payoutOk, Leaf.payout]
    · intro b hb
      simp at hb
      subst hb
      exact ha
  · have h1 := fold_sum (leafNode (some l) : Node H) (g.trans s).path
    have h2 := fold_sum (leafNode none : Node H) (g.trans s).path
    have e1 : (leafNode (some l) : Node H).sum = l.amount := rfl
    have e2 : (leafNode none : Node H).sum = 0 := rfl
    rw [hold, e1] at h1
    rw [e2] at h2
    omega

/-- **A proof of unchecked length proves nothing useful** (issue 20). Grafted
one level below the root of a tree of depth 2, a leaf has a one-step proof that
folds to the root, and no two-step proof folds to it. Every leaf transition of
that tree takes two steps, so none can ever spend the leaf. -/
theorem short_proof_strands (l : Leaf) :
    let r : Node H := parent (leafNode (some l)) (Tree.emptyNode 1)
    fold (leafNode (some l)) [(false, Tree.emptyNode 1)] = r ∧
      ∀ s : Incl H 2 0, ¬ s.verifies (leafNode (some l)) r := by
  refine ⟨by simp [combine], fun s hs => ?_⟩
  obtain ⟨path, hlen⟩ := s
  match path, hlen with
  | [(b₁, n₁), (b₂, n₂)], _ =>
    have hh := congrArg Node.hash hs
    cases b₁ <;> cases b₂ <;>
      simp [combine, Tree.emptyNode, Tree.empty, Tree.root] at hh
    all_goals
      have hi := M.hNode_inj hh
      first
        | exact M.hNode_ne_hLeaf _ _ _ _ _ hi.1
        | exact M.hLeaf_ne_empty _ (M.hNode_inj hi.2.2.1).1
        | exact M.hLeaf_ne_empty _ (M.hNode_inj hi.2.2.1).2.2.1

end LayerTree.Script
