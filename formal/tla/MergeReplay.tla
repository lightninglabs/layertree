----------------------------- MODULE MergeReplay -----------------------------
(***************************************************************************)
(* Merge vouchers (spec 7.5.4) over one pair of siblings: the operator's   *)
(* source leaf P and the recipient's target leaf L.                        *)
(*                                                                         *)
(* A voucher is bound to body(P) and, except in "source-any", the rule of  *)
(* 7.5.4, to body(L), so a body is all it can tell apart.  Amounts are in units.  The model asks two      *)
(* questions about a voucher rule:                                         *)
(*                                                                         *)
(*   OperatorSafe   the recipient never draws more than was signed for;    *)
(*   RecipientSafe  a recipient that leaves L alone can always still       *)
(*                  collect what the newest voucher signed for.            *)
(*                                                                         *)
(* Both parties can attack.  The recipient owns L and can carve it without *)
(* the operator: a partial carve advances seq, and a full drain followed   *)
(* by a carve can write any body it likes back into the slot (Lean         *)
(* full_drain_lowers_seq).  Anyone can redeem a voucher, including the     *)
(* operator with a stale one.                                              *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Design,      \* "target": raise L to X.  "source": draw P down to Y.
                 \* "target-seq": "target", and a merge advances P's seq.
                 \* "source-any": "source", with body(L) left out of the
                 \* message, so any leaf with L's keys can be the target.
    P0,          \* P's amount when the vouchers are signed.  At 2 the
                 \* newest voucher drains P and empties its slot.
    Carves,      \* TRUE if the taptree has SPLIT or any CLAIM form
    Writes,      \* what the operator checks before co-signing a write of
                 \* L, or a join into its slot: "none", "decrease" (seq
                 \* rises when the amount falls), "ledger" (a
                 \* record of the highest seq L has held, not 9.5's)
    Attacker,    \* "recipient" or "operator"
    TopUps,      \* how many times the operator tops up P, amount only
    Rotate       \* TRUE if a top-up also advances P's seq

ASSUME /\ Design \in {"target", "source", "target-seq", "source-any"}
       /\ P0 \in {2, 4}
       /\ Carves \in BOOLEAN
       /\ Writes \in {"none", "decrease", "ledger"}
       /\ Attacker \in {"recipient", "operator"}
       /\ TopUps \in 0..2
       /\ Rotate \in BOOLEAN

MaxSeq == 2
L0 == 2                       \* L's amount when the vouchers are signed
Vouchers == {1, 2}            \* voucher v signs for v units in all
Signed(v) == v
Newest == 2

None == [amt |-> 0, seq |-> -1]
Present(leaf) == leaf # None

VARIABLES
    P, L,       \* the two slots: [amt, seq], or None.  The vouchers name
                \* both bodies at seq 0.
    purse,      \* the recipient's value outside L's slot
    drawn,      \* what merges and transfers have taken from P
    mark,       \* for Writes = "ledger": the highest seq L's identity has held
    ups,        \* top-ups so far
    theirs      \* TRUE while the leaf in P's slot is the recipient's money

vars == <<P, L, purse, drawn, mark, ups, theirs>>

Max(a, b) == IF a > b THEN a ELSE b
Observe(leaf) == IF Present(leaf) THEN Max(mark, leaf.seq) ELSE mark
Leaf(a, s) == IF a = 0 THEN None ELSE [amt |-> a, seq |-> s]

Init ==
    /\ P = Leaf(P0, 0)
    /\ L = Leaf(L0, 0)
    /\ purse = 0
    /\ drawn = 0
    /\ mark = 0
    /\ ups = 0
    /\ theirs = FALSE

(* What voucher v would move now, or 0 if the script refuses it. *)
Draw(v) ==
    IF ~Present(P) \/ ~Present(L) \/ P.seq # 0 THEN 0
    ELSE IF L.seq # 0 /\ Design # "source-any" THEN 0
    ELSE IF Design \in {"source", "source-any"}
         THEN Max(0, P.amt - (P0 - Signed(v)))
         ELSE LET d == (L0 + Signed(v)) - L.amt
              IN IF d >= 1 /\ d <= P.amt THEN d ELSE 0

(* Anyone redeems any voucher. *)
Redeem(v) ==
    LET d == Draw(v)
        next == IF Design = "target-seq" THEN P.seq + 1 ELSE P.seq
    IN /\ d > 0
       /\ P' = Leaf(P.amt - d, next)
       /\ L' = [L EXCEPT !.amt = @ + d]
       /\ drawn' = IF theirs THEN drawn ELSE drawn + d
       /\ UNCHANGED <<purse, mark, ups, theirs>>

(* 7.9 rule 8: the operator alone moves value from P to L. *)
Transfer ==
    /\ Present(P) /\ Present(L) /\ P.amt > 1
    /\ P' = [P EXCEPT !.amt = @ - 1]
    /\ L' = [L EXCEPT !.amt = @ + 1]
    /\ drawn' = drawn + 1
    /\ UNCHANGED <<purse, mark, ups, theirs>>

(* 7.5.2, 7.5: the recipient carves k out of L, which advances L's seq. *)
PartialCarve ==
    /\ Carves /\ Present(L) /\ L.seq < MaxSeq
    /\ \E k \in 1..(L.amt - 1) :
          /\ L' = [amt |-> L.amt - k, seq |-> L.seq + 1]
          /\ purse' = purse + k
    /\ mark' = Observe(L')
    /\ UNCHANGED <<P, drawn, ups, theirs>>

(* The recipient drains L, or finds its slot empty, and carves a leaf with *)
(* any seq back into it.  This covers a full drain into L's own slot and   *)
(* a round trip through a leaf with another identity.                      *)
Rewrite ==
    /\ Carves
    /\ \E a \in 1..(L.amt + purse), s \in 0..MaxSeq :
          /\ L' = [amt |-> a, seq |-> s]
          /\ purse' = L.amt + purse - a
    /\ mark' = Observe(L')
    /\ UNCHANGED <<P, drawn, ups, theirs>>

(* Would the operator co-sign writing n over L, or joining n to its slot? *)
Allowed(n) ==
    CASE Writes = "none" -> TRUE
      [] Writes = "decrease" ->
            Present(L) /\ n.amt < L.amt => n.seq > L.seq
      [] Writes = "ledger" ->
            IF Present(L)
            THEN n.seq >= mark /\ (n.amt < L.amt => n.seq > mark)
            ELSE n.seq > mark

CosignedWrite ==
    /\ \E a \in 1..(L.amt + purse), s \in 0..MaxSeq :
          /\ Allowed([amt |-> a, seq |-> s])
          /\ L' = [amt |-> a, seq |-> s]
          /\ purse' = L.amt + purse - a
    /\ mark' = Observe(L')
    /\ UNCHANGED <<P, drawn, ups, theirs>>

Exit ==
    /\ Present(L)
    /\ purse' = purse + L.amt
    /\ L' = None
    /\ UNCHANGED <<P, drawn, mark, ups, theirs>>

(* 7.9 rule 3: the operator raises P on its own. With Rotate it also       *)
(* retires every voucher that names P's body.                              *)
TopUp ==
    /\ ups < TopUps /\ Present(P) /\ P.seq < MaxSeq /\ ~theirs
    /\ P' = [amt |-> P.amt + 1, seq |-> IF Rotate THEN P.seq + 1 ELSE P.seq]
    /\ ups' = ups + 1
    /\ UNCHANGED <<L, purse, drawn, mark, theirs>>

(* P's slot is empty, so the recipient can carve a leaf with P's body into *)
(* it.  R1 rules this out when P is reclaimable, since a carve keeps its   *)
(* source's evictor; a tree without RECLAIM_KEY allows it.                 *)
RefillSource ==
    /\ Carves /\ ~Present(P)
    /\ \E a \in 1..purse :
          /\ P' = Leaf(a, 0)
          /\ purse' = purse - a
    /\ theirs' = TRUE
    /\ UNCHANGED <<L, drawn, mark, ups>>

RecipientMoves ==
    PartialCarve \/ Rewrite \/ CosignedWrite \/ Exit \/ RefillSource

Next ==
    \/ \E v \in Vouchers : Redeem(v)
    \/ TopUp
    \/ IF Attacker = "recipient" THEN RecipientMoves ELSE Transfer

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------

TypeOK ==
    /\ P \in [amt : 0..(L0 + P0 + TopUps), seq : -1..MaxSeq]
    /\ L \in [amt : 0..(L0 + P0 + TopUps), seq : -1..MaxSeq]
    /\ purse \in 0..(L0 + P0 + TopUps)
    /\ drawn \in 0..(P0 + TopUps)
    /\ mark \in 0..MaxSeq
    /\ ups \in 0..TopUps
    /\ theirs \in BOOLEAN

(* Nothing is created: what left P is what the recipient gained. *)
Conserved ==
    /\ P.amt + L.amt + purse = P0 + L0 + ups
    /\ ~theirs => P.amt + drawn = P0 + ups

OperatorSafe == Attacker = "recipient" => drawn <= Signed(Newest)

(* A transfer pays the recipient too, so it counts towards what is owed.  *)
RecipientSafe ==
    Attacker = "operator" => drawn + Draw(Newest) >= Signed(Newest)

=============================================================================
