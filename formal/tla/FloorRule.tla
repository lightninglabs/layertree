------------------------------ MODULE FloorRule ------------------------------
(***************************************************************************)
(* The floor rule (spec 9.5) and the recipient's checks (9.6.3) when P     *)
(* itself is rewritten.  MergeReplay asks what a spent voucher can do; this *)
(* model asks what a co-signed write of P can do before it confirms, after *)
(* it confirms, and after a reorganisation takes it back.                  *)
(*                                                                         *)
(* A state of P is its body, its amount and what has been drawn so far.    *)
(* The operator's vouchers are levels on a body.  Both parties may confirm *)
(* any transaction they hold.  A write is valid only from the state it was *)
(* signed over, which stands for the outpoint its signatures commit to.    *)
(*                                                                         *)
(*   OperatorSafe   no more is drawn than the operator signed payments for *)
(*   RecipientSafe  what is drawn plus what can still be drawn covers      *)
(*                  every payment whose preimage was released              *)
(***************************************************************************)
EXTENDS Integers, FiniteSets, Sequences

CONSTANTS
    NoRaiseAfterSign,   \* 9.5 rule 1: no raise of a body with a level out,
                        \* and no write that brings it back
    NoSignAfterRaise,   \* 9.5 rule 2: no level on a body after a raise
    Replace,            \* a body change needs replacement vouchers first
    Quiet,              \* no payment is signed or released between a
                        \* write's signature and its outcome being final
    FromFinal,          \* a write is signed only over a final state of P
    Reorgs              \* how many confirmations a reorganisation may undo

ASSUME /\ {NoRaiseAfterSign, NoSignAfterRaise, Replace, Quiet, FromFinal} \subseteq BOOLEAN
       /\ Reorgs \in 0..2

Bodies == 0..1
MaxTotal == 3       \* the most P can be funded with
MaxPaid == 2

State(b, a, d) == [body |-> b, amt |-> a, drawn |-> d]
Total(s) == s.amt + s.drawn

VARIABLES
    P,          \* the confirmed state of P
    undo,       \* the states a reorganisation can go back to, newest first
    writes,     \* co-signed writes of P that may confirm: [from, to]
    levels,     \* signed vouchers: [body, level]
    signed,     \* the most the operator has signed payments for, in total
    paid,       \* the payments whose preimages the recipient has released
    raised      \* bodies the operator has co-signed a raise of

vars == <<P, undo, writes, levels, signed, paid, raised>>

Init ==
    /\ P = State(0, 2, 0)
    /\ undo = <<>>
    /\ writes = {}
    /\ levels = {}
    /\ signed = 0
    /\ paid = 0
    /\ raised = {}

Floored == {v.body : v \in levels}
Level(s, t) == Total(s) - t
Voucher(s, t) == [body |-> s.body, level |-> Level(s, t)]
Push(s) == SubSeq(<<s>> \o undo, 1, IF Len(undo) < Reorgs THEN Len(undo) + 1 ELSE Reorgs)

(* One more payment.  The recipient releases the preimage once it holds    *)
(* the voucher.  A payment that fails leaves its voucher behind, so the    *)
(* release is a step of its own.                                           *)
SignPayment ==
    LET t == paid + 1 IN
    /\ t <= MaxPaid
    /\ Level(P, t) >= 0 /\ P.amt > Level(P, t)
    /\ NoSignAfterRaise => P.body \notin raised
    /\ Quiet => writes = {}
    /\ levels' = levels \cup {Voucher(P, t)}
    /\ signed' = IF t > signed THEN t ELSE signed
    /\ UNCHANGED <<P, undo, writes, paid, raised>>

Covers(s, t) == \E v \in levels : v.body = s.body /\ v.level <= Level(s, t)

Release ==
    LET t == paid + 1 IN
    /\ t <= signed
    /\ P.drawn >= t \/ Covers(P, t)
    /\ Quiet => writes = {}
    /\ paid' = t
    /\ UNCHANGED <<P, undo, writes, levels, signed, raised>>

(* Both parties sign a write.  A raise under the same body is the          *)
(* operator's alone; every other write needs the recipient's signature,    *)
(* which it gives for a new body only with replacement vouchers in hand.   *)
(* It never agrees to a decrease that cuts into what it is owed.           *)
SignWrite ==
    \E b \in Bodies, total \in 1..MaxTotal :
       LET to == State(b, total - P.drawn, P.drawn)
           same == b = P.body
           repl == IF Replace /\ ~same /\ paid > P.drawn THEN {Voucher(to, paid)} ELSE {}
       IN /\ FromFinal => undo = <<>>
          /\ to.amt > 0 /\ to # P
          /\ Level(to, paid) >= 0
          /\ [from |-> P, to |-> to] \notin writes
          /\ NoRaiseAfterSign /\ b \in Floored => same /\ to.amt <= P.amt
          /\ repl # {} /\ NoSignAfterRaise => b \notin raised
          /\ same /\ paid > P.drawn /\ to.amt < P.amt => Covers(to, paid)
          /\ writes' = writes \cup {[from |-> P, to |-> to]}
          /\ levels' = levels \cup repl
          /\ raised' = IF same /\ to.amt > P.amt THEN raised \cup {b} ELSE raised
          /\ UNCHANGED <<P, undo, signed, paid>>

ConfirmWrite ==
    \E w \in writes :
       /\ w.from = P
       /\ P' = w.to
       /\ undo' = Push(P)
       /\ UNCHANGED <<writes, levels, signed, paid, raised>>

(* Anyone redeems any voucher over P's present body.                       *)
Redeem ==
    \E v \in levels :
       /\ v.body = P.body /\ v.level < P.amt
       /\ P' = State(P.body, v.level, P.drawn + P.amt - v.level)
       /\ undo' = Push(P)
       /\ UNCHANGED <<writes, levels, signed, paid, raised>>

Reorg ==
    /\ undo # <<>>
    /\ P' = Head(undo)
    /\ undo' = Tail(undo)
    /\ UNCHANGED <<writes, levels, signed, paid, raised>>

(* The spend of the output that the writes were signed over is final, so   *)
(* no other write can confirm.  It may be a spend by someone else, which   *)
(* leaves P as it is.                                                      *)
Final ==
    /\ writes # {} \/ undo # <<>>
    /\ writes' = {}
    /\ undo' = <<>>
    /\ UNCHANGED <<P, levels, signed, paid, raised>>

Next == SignPayment \/ Release \/ SignWrite \/ ConfirmWrite \/ Redeem \/ Reorg \/ Final

Spec == Init /\ [][Next]_vars

(* Two writes are enough for every race here and keep the run small.       *)
Bound == Cardinality(writes) <= 2

-----------------------------------------------------------------------------

OperatorSafe == P.drawn <= signed

RecipientSafe == paid > P.drawn => Covers(P, paid)

=============================================================================
