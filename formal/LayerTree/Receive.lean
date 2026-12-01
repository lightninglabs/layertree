import LayerTree.Voucher

/-!
# The pending-leaf receive

`design/pending-receive.md` and spec 9.6.3 build an atomic Lightning
receive out of three additions: reclaimable leaves and `RECLAIM_1` (6.2,
7.11), the merge claim `CLAIM^m` / `CLAIM^hm` (7.5.4), and the reclaim
form of `REWRITE_h` (7.9 rule 8). `Cohort.lean` states each as a script
relation and proves it sound in one transaction (`merge_sound`,
`reclaim_sound`, `reclaim_only_flagged`, `rewrite_reclaimable_change`,
`rewrite_transfer_sound`); `Trace.lean` records merges and reclaims. This
module proves what the receive relies on across a history.

* `merge_body_preserved`: a merge changes no body, so it voids no voucher
  of either kind.
* `merge_source_monotone`, `merge_stale_rejected`: a merge lowers its
  source to exactly the signed level, from strictly above it, and one
  whose level the source has reached is not accepted. Replaying a spent
  voucher, or redeeming an older and higher one, moves nothing.
* `merge_target_free`, `merge_spent_stays_spent`: nothing that happens to
  the target changes whether a voucher is redeemable or what it draws,
  and a spent voucher is refused in every later state whose source
  position is as the merge left it. So the target's owner, who can give
  the target any body and amount alone (`full_drain_lowers_seq`), cannot
  make a voucher pay again.
* `merge_no_overpay`: along any trace, merges out of one source body at
  one position move at most `level₀ − Ymin` plus what merges move into
  it, where `Ymin` is the lowest level signed and `level₀` the source's
  starting amount, provided nothing but a merge raises that level; and
  every merge into or out of it moves value between leaves that exit to
  one key, the body's. `merge_cycle_overpays` is the same-key cycle that
  reaches the bound.
* `Reachable.exit_value`: through merges and reclaims, the value held by
  the leaves that are not reclaimable and whose exit key is `K` never
  falls. This needs 7.5.4 rule 2 as it now reads: the target exits to
  the source's exit key as well as being owned by it.
-/

namespace LayerTree

/-! ## Merge vouchers -/

/-- A merge voucher (7.5.4) as its message binds it: `tree_id`, the
source's body and the absolute source level `Y`. The target is not part
of it. -/
structure MergeVoucher where
  treeId : Nat
  src : Leaf.Body
  Y : Nat
  deriving DecidableEq, Repr

/-- What `CLAIM^m` checks of the tree for merge voucher `v` at the pair
`c`, source on side `b`, signatures aside: the script's `tree_id` is the
voucher's, the source has the voucher's body, and the rules of 7.5.4 hold
against the two leaves there now. -/
def MergeVoucher.Redeemable (π : Params) (v : MergeVoucher) {d : Nat} (T : TreeOutput d)
    (c : Pos d 1) (b : Bool) : Prop :=
  v.treeId = T.treeId ∧
    ∃ s g : Leaf, T.tree.get (c.pairAt b) = some s ∧ s.body = v.src ∧
      T.tree.get (c.pairAt (!b)) = some g ∧ MergeOk π s g v.Y

/-- A redeemable merge voucher is an accepted `merge` record. -/
theorem MergeVoucher.redeem_pre {π : Params} {d : Nat} (v : MergeVoucher) (T : TreeOutput d)
    (c : Pos d 1) (b : Bool) (hr : v.Redeemable π T c b) :
    ∃ s g : Leaf, s.body = v.src ∧ (Trans.merge c b s g v.Y).Pre π T.tree := by
  obtain ⟨_, s, g, hs, hsb, hg, hok⟩ := hr
  exact ⟨s, g, hsb, ⟨hs, hg, hok⟩⟩

/-! ## One merge -/

theorem merge_get_source {d : Nat} (t : Tree d) (c : Pos d 1) (b : Bool) (src tgt : Leaf)
    (Y : Nat) : ((Trans.merge c b src tgt Y).apply t).get (c.pairAt b) = mergedSource src Y := by
  simp only [Trans.apply, mergeTree]
  rw [Tree.get_set_ne _ _ _ _ (Ne.symm (Pos.pairAt_ne c b)), Tree.get_set]

/-- **A merge changes no body** (7.5.4 rule 4). After a merge the source
position holds, if anything, the source's body at the amount `Y`, and
the target position the target's body, raised by what left the source.
So a carve voucher redeemable against the source before is redeemable
against what is left after, as the same message, whenever that still
covers it; and the merge voids nothing. -/
theorem merge_body_preserved {π : Params} {d : Nat} (T : TreeOutput d) (c : Pos d 1) (b : Bool)
    (src tgt : Leaf) (Y : Nat) (hpre : (Trans.merge c b src tgt Y).Pre π T.tree) :
    (∀ l, ((Trans.merge c b src tgt Y).apply T.tree).get (c.pairAt b) = some l →
      l.body = src.body ∧ l.amount = Y) ∧
    (∃ g, ((Trans.merge c b src tgt Y).apply T.tree).get (c.pairAt (!b)) = some g ∧
      g.body = tgt.body ∧ g.amount = tgt.amount + (src.amount - Y)) ∧
    ∀ v : Voucher, v.Redeemable π T (c.pairAt b) → ∀ l : Leaf,
      ((Trans.merge c b src tgt Y).apply T.tree).get (c.pairAt b) = some l →
      CarveOk π l v.claim →
      v.Redeemable π ⟨T.treeId, (Trans.merge c b src tgt Y).apply T.tree⟩ (c.pairAt b) := by
  have hpre : MergePre π T.tree c b src tgt Y := hpre
  have hres : ∀ l, ((Trans.merge c b src tgt Y).apply T.tree).get (c.pairAt b) = some l →
      l.body = src.body ∧ l.amount = Y := by
    intro l hl
    rw [merge_get_source] at hl
    unfold mergedSource at hl
    split at hl
    · cases hl
    · rw [← Option.some.inj hl]; exact ⟨rfl, rfl⟩
  refine ⟨hres, ⟨mergedTarget src tgt Y, ?_, rfl, rfl⟩, ?_⟩
  · simp only [Trans.apply, mergeTree]; rw [Tree.get_set]
  · intro v hv l hl hok
    obtain ⟨hid, l₀, hl₀, hb, _⟩ := hv
    rw [hpre.src_at] at hl₀
    cases hl₀
    exact ⟨hid, l, hl, (hres l hl).1.trans hb, hok⟩

/-- The amount at position `p` attributed to body `B`: the leaf's amount
if the leaf there has body `B`, else zero. A merge voucher against `B`
can draw from `p` only while this is above its level. -/
def Tree.levelAt {d : Nat} (t : Tree d) (p : Pos d 0) (B : Leaf.Body) : Nat :=
  match t.get p with
  | some l => if l.body = B then l.amount else 0
  | none => 0

theorem Tree.levelAt_of_get {d : Nat} {t : Tree d} {p : Pos d 0} {B : Leaf.Body} {l : Leaf}
    (h : t.get p = some l) (hb : l.body = B) : t.levelAt p B = l.amount := by
  simp [Tree.levelAt, h, hb]

/-- What a record moves out of position `p` under body `B` by merging:
the draw of a merge whose source is at `p` with body `B`. -/
def Trans.mergedOutOf {d : Nat} (p : Pos d 0) (B : Leaf.Body) : Trans d → Nat
  | .merge c b src _ Y => if c.pairAt b = p ∧ src.body = B then src.amount - Y else 0
  | _ => 0

/-- What a trace moves out of `p` under body `B` by merging. -/
def mergedOutOfSum {d : Nat} (p : Pos d 0) (B : Leaf.Body) : List (Trans d) → Nat
  | [] => 0
  | x :: xs => x.mergedOutOf p B + mergedOutOfSum p B xs

/-- **A merge lowers its source to exactly the signed level, from above.**
Before an accepted merge the source's level is above `Y`; afterwards it
is `Y`; and what the merge moves is the difference, whatever the target
holds. -/
theorem merge_source_monotone {π : Params} {d : Nat} (t : Tree d) (c : Pos d 1) (b : Bool)
    (src tgt : Leaf) (Y : Nat) (hpre : (Trans.merge c b src tgt Y).Pre π t) :
    Y < t.levelAt (c.pairAt b) src.body ∧
      ((Trans.merge c b src tgt Y).apply t).levelAt (c.pairAt b) src.body = Y ∧
      (Trans.merge c b src tgt Y).mergedOutOf (c.pairAt b) src.body =
        t.levelAt (c.pairAt b) src.body - Y := by
  have hpre : MergePre π t c b src tgt Y := hpre
  have h₀ := Tree.levelAt_of_get hpre.src_at rfl
  have hsrc := merge_get_source t c b src tgt Y
  refine ⟨by rw [h₀]; exact hpre.ok.lower, ?_, by simp [Trans.mergedOutOf, h₀]⟩
  unfold mergedSource at hsrc
  split at hsrc
  · rename_i h; subst h; simp [Tree.levelAt, hsrc]
  · exact Tree.levelAt_of_get hsrc rfl

/-- **A spent or stale merge voucher is rejected.** If the source position
holds `Y` or less, or nothing, no merge to the level `Y` is accepted
there, whatever the target: replaying a redeemed voucher, or redeeming
an older and higher one after a newer, moves nothing (7.5.4 rule 3). -/
theorem merge_stale_rejected {π : Params} {d : Nat} (t : Tree d) (c : Pos d 1) (b : Bool)
    (Y : Nat) (hle : ∀ l, t.get (c.pairAt b) = some l → l.amount ≤ Y) :
    ∀ src tgt : Leaf, ¬ (Trans.merge c b src tgt Y).Pre π t := by
  intro src tgt hpre
  have hpre : MergePre π t c b src tgt Y := hpre
  have h₁ := hle src hpre.src_at
  have h₂ := hpre.ok.lower
  omega

/-- **What the target holds is irrelevant.** A voucher redeemable with the
target `g` is redeemable with any other leaf `g'` there that has the same
two keys and passes the same two exclusions, whatever its amount, `seq`,
nonce or lease. With `merge_source_monotone`, whose draw does not
mention the target, no such change alters what the voucher pays. -/
theorem merge_target_free {π : Params} {s g g' : Leaf} {Y : Nat} (hok : MergeOk π s g Y)
    (ho : g'.ownerKey = g.ownerKey) (he : g'.exitKey = g.exitKey)
    (hf : g'.seq ≠ π.seqFinal) (hr : ¬ π.Reclaimable g') : MergeOk π s g' Y :=
  { hok with
    owner_eq := ho.trans hok.owner_eq, exit_eq := he.trans hok.exit_eq
    tgt_not_final := hf, tgt_not_reclaimable := hr }

/-- **A spent voucher stays spent** (issue 19). Take any later state whose
source position is as the merge left it. Every other position may hold
anything: the target's owner may have carved it, emptied it or put its
old body back at a lower amount, which takes no operator signature. The
voucher is refused, with any source leaf and any target. Under the
earlier rule, which recorded the payment in the target, it was paid
again. -/
theorem merge_spent_stays_spent {π : Params} {d : Nat} (t t' : Tree d) (c : Pos d 1) (b : Bool)
    (src tgt : Leaf) (Y : Nat)
    (hsame : t'.get (c.pairAt b) = ((Trans.merge c b src tgt Y).apply t).get (c.pairAt b)) :
    ∀ s g : Leaf, ¬ (Trans.merge c b s g Y).Pre π t' := by
  refine merge_stale_rejected t' c b Y (fun l hl => ?_)
  rw [hsame, merge_get_source] at hl
  unfold mergedSource at hl
  split at hl
  · cases hl
  · rw [← Option.some.inj hl]; exact Nat.le_refl _

/-! ## Many merges -/

/-- What a record moves into position `p` under body `B` by merging: the
draw of a merge whose target is at `p` with body `B`, zero otherwise. -/
def Trans.mergedInto {d : Nat} (p : Pos d 0) (B : Leaf.Body) : Trans d → Nat
  | .merge c b src tgt Y => if c.pairAt (!b) = p ∧ tgt.body = B then src.amount - Y else 0
  | _ => 0

/-- What a trace moves into `p` under body `B` by merging. -/
def mergedIntoSum {d : Nat} (p : Pos d 0) (B : Leaf.Body) : List (Trans d) → Nat
  | [] => 0
  | x :: xs => x.mergedInto p B + mergedIntoSum p B xs

/-- Every record of a trace was accepted on some tree. -/
theorem Reachable.pre_of_mem {π : Params} {d : Nat} {t t' : Tree d} {xs : List (Trans d)}
    (h : Reachable π t xs t') : ∀ x ∈ xs, ∃ u : Tree d, x.Pre π u := by
  induction h with
  | nil => intro x hx; cases hx
  | @cons t₀ _ y _ hpre _ ih =>
    intro x hx
    rcases List.mem_cons.mp hx with rfl | hx
    · exact ⟨t₀, hpre⟩
    · exact ih x hx

/-- A merge into a position raises its level by exactly the draw. -/
theorem merge_target_level {π : Params} {d : Nat} (t : Tree d) (c : Pos d 1) (b : Bool)
    (src tgt : Leaf) (Y : Nat) (hpre : (Trans.merge c b src tgt Y).Pre π t) :
    ((Trans.merge c b src tgt Y).apply t).levelAt (c.pairAt (!b)) tgt.body =
      t.levelAt (c.pairAt (!b)) tgt.body + (src.amount - Y) := by
  have hpre : MergePre π t c b src tgt Y := hpre
  have hg : ((Trans.merge c b src tgt Y).apply t).get (c.pairAt (!b)) =
      some (mergedTarget src tgt Y) := by
    simp only [Trans.apply, mergeTree]; rw [Tree.get_set]
  rw [Tree.levelAt_of_get hpre.tgt_at rfl]
  exact Tree.levelAt_of_get hg rfl

/-- **No sequence of merges draws more from a source than the lowest
level signed leaves, except value that merged into it from its own exit
key.** Fix a source position `p` and body `B`, and let `Ymin` bound from
below the level of every merge out of `p` under `B` along a trace. If no
record other than a merge into or out of `p` under `B` raises the level
there (`hmono`), then:

* what the merges move out of `p` is at most `level₀ − Ymin` plus what
  merges move *into* it, `level₀` being the source's starting amount; so
  with no merge into the source, replays, stale vouchers, any order of
  redemptions and anything at all done to the target together draw at
  most what the lowest voucher signed;
* every merge into or out of `p` under `B` moves value between two leaves
  that both exit to `B`'s exit key (7.5.4 rule 2).

`hmono` is the whole of what the scripts leave open, and the party it
protects is the one that can keep it. A `REWRITE_h` top-up, an `UPDATE`
and a `JOIN` are co-signed by the operator, which refuses them under the
floor rule of 9.5. A carve into an empty `p` can raise the level with the
carver's own value (`formal/tla/MergeReplay.tla`, `RefillSource`). So can
a partial carve of the leaf at `p`, if it is one `seq` before `B`. Rules 1
and 3 to 5 of 9.5 forbid the operator to authorise either. -/
theorem merge_no_overpay {π : Params} {d : Nat} {t t' : Tree d} {xs : List (Trans d)}
    (h : Reachable π t xs t') (p : Pos d 0) (B : Leaf.Body) (Ymin : Nat)
    (hY : ∀ x ∈ xs, ∀ (c : Pos d 1) (b : Bool) (src tgt : Leaf) (Y : Nat),
      x = .merge c b src tgt Y → c.pairAt b = p → src.body = B → Ymin ≤ Y)
    (hmono : ∀ x ∈ xs, ∀ u : Tree d, x.Pre π u → x.mergedInto p B = 0 →
      x.mergedOutOf p B = 0 → (x.apply u).levelAt p B ≤ u.levelAt p B) :
    mergedOutOfSum p B xs ≤ (t.levelAt p B - Ymin) + mergedIntoSum p B xs ∧
    ∀ x ∈ xs, ∀ (c : Pos d 1) (b : Bool) (src tgt : Leaf) (Y : Nat),
      x = .merge c b src tgt Y → (c.pairAt b = p ∧ src.body = B ∨ c.pairAt (!b) = p ∧ tgt.body = B) →
      src.exitKey = B.exitKey ∧ tgt.exitKey = B.exitKey := by
  refine ⟨?_, ?_⟩
  · induction h with
    | nil => simp [mergedOutOfSum]
    | @cons t₀ _ x xs hpre _ ih =>
      have ih' := ih (fun y hy => hY y (by simp [hy])) (fun y hy => hmono y (by simp [hy]))
      simp only [mergedIntoSum, mergedOutOfSum]
      by_cases hout : x.mergedOutOf p B = 0
      · by_cases hin : x.mergedInto p B = 0
        · have := hmono x (by simp) t₀ hpre hin hout
          omega
        · cases x with
          | merge c b src tgt Y =>
            by_cases hcond : c.pairAt (!b) = p ∧ tgt.body = B
            · obtain ⟨hp, hB⟩ := hcond
              subst hp; subst hB
              have hl := merge_target_level t₀ c b src tgt Y hpre
              have hmi : (Trans.merge c b src tgt Y).mergedInto (c.pairAt (!b)) tgt.body =
                  src.amount - Y := by simp [Trans.mergedInto]
              rw [hmi, hout]
              omega
            · simp [Trans.mergedInto, hcond] at hin
          | _ => simp [Trans.mergedInto] at hin
      · cases x with
        | merge c b src tgt Y =>
          by_cases hcond : c.pairAt b = p ∧ src.body = B
          · obtain ⟨hp, hB⟩ := hcond
            subst hp; subst hB
            obtain ⟨hlt, h₁, hmo⟩ := merge_source_monotone t₀ c b src tgt Y hpre
            have hle := hY _ (by simp) c b src tgt Y rfl rfl rfl
            rw [h₁] at ih'
            rw [hmo]
            omega
          · simp [Trans.mergedOutOf, hcond] at hout
        | _ => simp [Trans.mergedOutOf] at hout
  · intro x hx c b src tgt Y hxe hcase
    obtain ⟨u, hpre⟩ := h.pre_of_mem x hx
    subst hxe
    have hok := (hpre : MergePre π u c b src tgt Y).ok
    have he := hok.exit_eq
    rcases hcase with ⟨_, hB⟩ | ⟨_, hB⟩
    · have := congrArg Leaf.Body.exitKey hB
      exact ⟨this, he.trans this⟩
    · have := congrArg Leaf.Body.exitKey hB
      exact ⟨he.symm.trans this, this⟩

/-- The parameters of the cycle example: no `RECLAIM_KEY`. -/
def cycleParams : Params := { seqFinal := 100, dustMin := 1 }

/-- **A same-key merge cycle draws more from a source than its lowest
level leaves, and only what was merged into it.** Two leaves at one pair,
both owned by and exiting to one key, can each be merged into the other
(7.5.4 rule 2 allows nothing else: a merge both ways needs each leaf
owned by the other's exit key, and equal exit keys then make the four
keys one). Lower the left leaf from 10 to 5 (it moves 5), merge the
right leaf down from 15 to 8 (the left rises to 12 and keeps its body),
and replay the first voucher: it moves 7 more. The left leaf has paid out
12 where the lowest level signed leaves room for 5, and the excess is
exactly the 7 merged into it, all between leaves of the one key. Every
record is accepted by the scripts. This is the case `merge_no_overpay`'s
bound allows for, and the reason it adds the merged-in amount. -/
theorem merge_cycle_overpays :
    ∃ (t t' : Tree 1) (xs : List (Trans 1)) (p : Pos 1 0) (B : Leaf.Body),
      Reachable cycleParams t xs t' ∧
      (∀ x ∈ xs, ∀ (c : Pos 1 1) (b : Bool) (src tgt : Leaf) (Y : Nat),
        x = .merge c b src tgt Y → c.pairAt b = p → src.body = B → 5 ≤ Y) ∧
      t.levelAt p B - 5 < mergedOutOfSum p B xs ∧
      mergedOutOfSum p B xs = (t.levelAt p B - 5) + mergedIntoSum p B xs ∧
      B.ownerKey = B.exitKey := by
  let A : Leaf := ⟨10, 1, 1, 0, 0, 0, 0⟩
  let Bl : Leaf := ⟨10, 1, 1, 0, 0, 1, 0⟩
  let t₀ : Tree 1 := .bin (.tip (some A)) (.tip (some Bl))
  have hnr : ∀ l, ¬ cycleParams.Reclaimable l := Params.not_reclaimable rfl
  let x₁ : Trans 1 := .merge .nil false A Bl 5
  let x₂ : Trans 1 := .merge .nil true { Bl with amount := 15 } { A with amount := 5 } 8
  let x₃ : Trans 1 := .merge .nil false { A with amount := 12 } { Bl with amount := 8 } 5
  refine ⟨t₀, x₃.apply (x₂.apply (x₁.apply t₀)), [x₁, x₂, x₃], Pos.pairAt .nil false, A.body,
    ?_, ?_, by decide, by decide, rfl⟩
  · refine .cons ⟨rfl, rfl, ⟨rfl, rfl, by decide, by decide, hnr _, by decide, by decide⟩⟩ ?_
    refine .cons ⟨rfl, rfl, ⟨rfl, rfl, by decide, by decide, hnr _, by decide, by decide⟩⟩ ?_
    refine .cons ⟨rfl, rfl, ⟨rfl, rfl, by decide, by decide, hnr _, by decide, by decide⟩⟩ ?_
    exact .nil _
  · intro x hx c b src tgt Y hxe _ _
    simp only [List.mem_cons, List.not_mem_nil, or_false] at hx
    rcases hx with rfl | rfl | rfl <;> (injection hxe with _ _ _ _ h5; omega)

/-! ## Value held by an exit key -/

/-- The share of a leaf that the value invariant counts for key `K`: its
amount when it is not reclaimable and its exit key is `K`. -/
def Leaf.share (π : Params) (K : Nat) (l : Leaf) : Nat :=
  if ¬ π.Reclaimable l ∧ l.exitKey = K then l.amount else 0

/-- The sum of `f` over the leaves of a tree. -/
def Tree.totalBy (f : Leaf → Nat) : {h : Nat} → Tree h → Nat
  | _, .tip none => 0
  | _, .tip (some l) => f l
  | _, .bin l r => totalBy f l + totalBy f r

theorem Tree.totalBy_setSub (f : Leaf → Nat) {d h : Nat} (t : Tree d) (p : Pos d h)
    (u : Tree h) :
    (t.setSub p u).totalBy f + (t.getSub p).totalBy f = t.totalBy f + u.totalBy f := by
  induction p with
  | nil => simp [setSub, getSub]; omega
  | cons b p ih =>
    cases t with
    | bin l r =>
      cases b
      · have := ih l u; simp [setSub, getSub, totalBy]; omega
      · have := ih r u; simp [setSub, getSub, totalBy]; omega

theorem Tree.totalBy_getSub_of_get (f : Leaf → Nat) {d : Nat} (t : Tree d) (p : Pos d 0)
    (o : Option Leaf) (h : t.get p = o) : (t.getSub p).totalBy f = (Tree.tip o).totalBy f := by
  unfold get at h
  revert h
  generalize t.getSub p = s
  cases s with
  | tip o' => intro h; simp only at h; rw [h]

theorem Tree.totalBy_set (f : Leaf → Nat) {d : Nat} (t : Tree d) (p : Pos d 0) (o : Option Leaf) :
    (t.set p o).totalBy f + (t.getSub p).totalBy f = t.totalBy f + (Tree.tip o).totalBy f :=
  Tree.totalBy_setSub f t p (.tip o)

/-- The value held for key `K`: the amounts of the leaves that are not
reclaimable and whose exit key is `K`. Every exit of such a leaf pays
`K` (`ExitK.pays_exit_key`). -/
def Tree.heldFor (π : Params) (K : Nat) {d : Nat} (t : Tree d) : Nat := t.totalBy (Leaf.share π K)

/-- The records of the receive: merges and reclaims. -/
def Trans.IsReceive {d : Nat} : Trans d → Prop
  | .merge _ _ _ _ _ => True
  | .reclaim _ _ _ => True
  | _ => False

/-- One merge or reclaim never lowers `K`'s value. -/
theorem Trans.heldFor_step {π : Params} (K : Nat) {d : Nat} (x : Trans d) (u : Tree d)
    (hpre : x.Pre π u) (hx : x.IsReceive) :
    u.heldFor π K ≤ (x.apply u).heldFor π K := by
  unfold Tree.heldFor
  cases x with
  | merge c b src tgt Y =>
    have hpre : MergePre π u c b src tgt Y := hpre
    have hne := Pos.pairAt_ne c b
    have hok := hpre.ok
    have hlow := hok.lower
    have htnr := hok.tgt_not_reclaimable
    have hex := hok.exit_eq
    have h₁ := Tree.totalBy_set (Leaf.share π K) u (c.pairAt b) (mergedSource src Y)
    have h₁' := Tree.totalBy_getSub_of_get (Leaf.share π K) u _ _ hpre.src_at
    have hg : (u.set (c.pairAt b) (mergedSource src Y)).get (c.pairAt (!b)) =
        some tgt := by rw [Tree.get_set_ne _ _ _ _ hne]; exact hpre.tgt_at
    have h₂ := Tree.totalBy_set (Leaf.share π K)
      (u.set (c.pairAt b) (mergedSource src Y)) (c.pairAt (!b))
      (some (mergedTarget src tgt Y))
    have h₂' := Tree.totalBy_getSub_of_get (Leaf.share π K) _ _ _ hg
    have hs1 : (Tree.tip (some src)).totalBy (Leaf.share π K) =
        if ¬ π.Reclaimable src ∧ src.exitKey = K then src.amount else 0 := rfl
    have hs2 : (Tree.tip (some tgt)).totalBy (Leaf.share π K) =
        if ¬ π.Reclaimable tgt ∧ tgt.exitKey = K then tgt.amount else 0 := rfl
    have hs3 : (Tree.tip (some (mergedTarget src tgt Y))).totalBy (Leaf.share π K) =
        if ¬ π.Reclaimable tgt ∧ tgt.exitKey = K then tgt.amount + (src.amount - Y) else 0 := rfl
    have hms : (Tree.tip (mergedSource src Y)).totalBy (Leaf.share π K) =
        if ¬ π.Reclaimable src ∧ src.exitKey = K then Y else 0 := by
      unfold mergedSource
      split
      · show 0 = _
        split <;> omega
      · rfl
    rw [h₁', hs1, hms] at h₁
    rw [h₂', hs2, hs3] at h₂
    show u.totalBy (Leaf.share π K) ≤
      ((u.set (c.pairAt b) (mergedSource src Y)).set (c.pairAt (!b))
        (some (mergedTarget src tgt Y))).totalBy (Leaf.share π K)
    by_cases cs : ¬ π.Reclaimable src ∧ src.exitKey = K <;>
      by_cases ck : tgt.exitKey = K
    · rw [if_pos cs, if_pos cs] at h₁
      rw [if_pos ⟨htnr, ck⟩, if_pos ⟨htnr, ck⟩] at h₂
      omega
    · exact absurd (hex.trans cs.2) ck
    · rw [if_neg cs, if_neg cs] at h₁
      rw [if_pos ⟨htnr, ck⟩, if_pos ⟨htnr, ck⟩] at h₂
      omega
    · rw [if_neg cs, if_neg cs] at h₁
      rw [if_neg (fun h => ck h.2), if_neg (fun h => ck h.2)] at h₂
      omega
  | reclaim p l lt =>
    have h := Tree.totalBy_set (Leaf.share π K) u p none
    have h' := Tree.totalBy_getSub_of_get (Leaf.share π K) u p _ hpre.1
    have hl : (Tree.tip (some l)).totalBy (Leaf.share π K) = 0 := by
      show (if ¬ π.Reclaimable l ∧ l.exitKey = K then l.amount else 0) = 0
      rw [if_neg (fun h => h.1 hpre.2.1)]
    have h0 : (Tree.tip none).totalBy (Leaf.share π K) = 0 := rfl
    rw [h', hl] at h
    rw [h0] at h
    show u.totalBy (Leaf.share π K) ≤ (u.set p none).totalBy (Leaf.share π K)
    omega
  | _ => exact absurd hx id

/-- **No key's value falls through the receive.** Let `heldFor π K` be
the amounts of the leaves that are not reclaimable and exit to `K`.
Along any trace of merges and reclaims it never decreases. A reclaim
removes only a reclaimable leaf, so it takes nothing from any key; a
merge into a target that is not reclaimable and exits to the source's
exit key (7.5.4 rule 2) moves value within that key's leaves, or adds
to them when the source is reclaimable. -/
theorem Reachable.exit_value {π : Params} (K : Nat) {d : Nat} {t t' : Tree d}
    {xs : List (Trans d)} (h : Reachable π t xs t') (hx : ∀ x ∈ xs, x.IsReceive) :
    t.heldFor π K ≤ t'.heldFor π K := by
  induction h with
  | nil => exact Nat.le_refl _
  | @cons t₀ _ x xs hpre _ ih =>
    have := Trans.heldFor_step K x t₀ hpre (hx x (by simp))
    have := ih (fun y hy => hx y (by simp [hy]))
    omega

end LayerTree
