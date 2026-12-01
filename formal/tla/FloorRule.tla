------------------------------ MODULE FloorRule ------------------------------
(***************************************************************************)
(* The floor rule (spec 9.5) and the recipient's checks (9.6.3) when P     *)
(* itself is rewritten.  MergeReplay asks what a spent voucher can do; this *)
(* model asks what a co-signed write of P can do before it confirms, after *)
(* it confirms, and after a reorganisation takes it back.                  *)
(*                                                                         *)
(* A write takes four steps: the operator builds it, signs replacement     *)
(* vouchers computed from it, and signs it, and then the recipient does.   *)
(* Other steps can come between them, and another version can be built.    *)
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
    Quiet,              \* no payment is signed or released while the
                        \* outcome of a write is not final.  It starts at
                        \* the recipient's own signature, and for the
                        \* operator at its signature or at the build:
    QuietFromBuild,     \* the operator's starts at the build, as in the code
    MarkLowered,        \* a body that a built write lowers in place cannot
                        \* have replacement vouchers
    Version,            \* what must match in every write that was built for
                        \* a new body before it has a replacement voucher:
                        \* "any" nothing, "amount" the amount it gives the
                        \* body, "write" that and the state it spends
    FromFinal,          \* a write is signed only over a final state of P
    Reorgs              \* how many confirmations a reorganisation may undo

ASSUME /\ {NoRaiseAfterSign, NoSignAfterRaise, Replace, Quiet, QuietFromBuild,
           MarkLowered, FromFinal} \subseteq BOOLEAN
       /\ Version \in {"any", "amount", "write"}
       /\ Reorgs \in 0..2

Bodies == 0..1
MaxTotal == 3       \* the most P can be funded with
MaxPaid == 2

State(b, a, d) == [body |-> b, amt |-> a, drawn |-> d]
Total(s) == s.amt + s.drawn

VARIABLES
    P,          \* the confirmed state of P
    undo,       \* the states a reorganisation can go back to, newest first
    built,      \* writes of P the operator can still sign: [from, to]
    half,       \* those it has signed and the recipient has not
    writes,     \* fully signed writes of P that may confirm
    first,      \* for each body, the first version built that creates it,
                \* until there is a second
    ambiguous,  \* bodies built in more than one version or lowered in place
    levels,     \* signed vouchers: [body, level]
    signed,     \* the most the operator has signed payments for, in total
    paid,       \* the payments whose preimages the recipient has released
    raised      \* bodies the operator has co-signed a raise of

vars == <<P, undo, built, half, writes, first, ambiguous, levels, signed, paid, raised>>
wvars == <<built, half, writes, first, ambiguous>>

Init ==
    /\ P = State(0, 2, 0)
    /\ undo = <<>>
    /\ built = {}
    /\ half = {}
    /\ writes = {}
    /\ first = [b \in Bodies |-> {}]
    /\ ambiguous = {}
    /\ levels = {}
    /\ signed = 0
    /\ paid = 0
    /\ raised = {}

Floored == {v.body : v \in levels}
Level(s, t) == Total(s) - t
Voucher(s, t) == [body |-> s.body, level |-> Level(s, t)]
Same(w) == w.from.body = w.to.body
IsRaise(w) == Same(w) /\ w.to.amt > w.from.amt
VersionOf(w) == CASE Version = "any" -> 0
                  [] Version = "amount" -> w.to.amt
                  [] OTHER -> w

(* The recipient does not sign a raise under the same body, so it may not  *)
(* know of one.                                                            *)
OperatorQuiet == half \cup writes = {} /\ (QuietFromBuild => built = {})
RecipientQuiet == \A w \in writes : IsRaise(w)

Push(s) == SubSeq(<<s>> \o undo, 1, IF Len(undo) < Reorgs THEN Len(undo) + 1 ELSE Reorgs)

(* One more payment.  The recipient releases the preimage once it holds    *)
(* the voucher.  A payment that fails leaves its voucher behind, so the    *)
(* release is a step of its own.                                           *)
SignPayment ==
    LET t == paid + 1 IN
    /\ t <= MaxPaid
    /\ Level(P, t) >= 0 /\ P.amt > Level(P, t)
    /\ NoSignAfterRaise => P.body \notin raised
    /\ Quiet => OperatorQuiet
    /\ levels' = levels \cup {Voucher(P, t)}
    /\ signed' = IF t > signed THEN t ELSE signed
    /\ UNCHANGED <<P, undo, wvars, paid, raised>>

Covers(s, t) == \E v \in levels : v.body = s.body /\ v.level <= Level(s, t)

Release ==
    LET t == paid + 1 IN
    /\ t <= signed
    /\ P.drawn >= t \/ Covers(P, t)
    /\ Quiet => RecipientQuiet
    /\ paid' = t
    /\ UNCHANGED <<P, undo, wvars, levels, signed, raised>>

(* The operator builds a write.  The ledger checks rule 1 and records a    *)
(* raise or a decrease, or the version of a write that creates the body.   *)
Build ==
    \E b \in Bodies, total \in 1..MaxTotal :
       LET to == State(b, total - P.drawn, P.drawn)
           w == [from |-> P, to |-> to]
           v == VersionOf(w)
       IN /\ to.amt > 0 /\ to # P
          /\ w \notin built
          /\ NoRaiseAfterSign /\ b \in Floored => Same(w) /\ to.amt <= P.amt
          /\ built' = built \cup {w}
          /\ IF b \in ambiguous \/ IsRaise(w) \/ (Same(w) /\ ~MarkLowered)
             THEN UNCHANGED <<first, ambiguous>>
             ELSE IF ~Same(w) /\ first[b] \subseteq {v}
                  THEN first' = [first EXCEPT ![b] = {v}] /\ ambiguous' = ambiguous
                  ELSE first' = [first EXCEPT ![b] = {}] /\ ambiguous' = ambiguous \cup {b}
          /\ raised' = IF IsRaise(w) THEN raised \cup {b} ELSE raised
          /\ UNCHANGED <<P, undo, half, writes, levels, signed, paid>>

(* The operator signs a replacement voucher computed from a write it has   *)
(* built.  P may have changed since.  The write may keep the body, which   *)
(* only the ledger's record stops.                                         *)
SignReplacement ==
    \E w \in built :
       /\ Replace /\ ~IsRaise(w) /\ paid > w.from.drawn
       /\ Level(w.to, paid) >= 0
       /\ w.to.body \notin ambiguous
       /\ NoSignAfterRaise => w.to.body \notin raised
       /\ levels' = levels \cup {Voucher(w.to, paid)}
       /\ UNCHANGED <<P, undo, wvars, signed, paid, raised>>

(* A raise under the same body is the operator's alone.  Every other write *)
(* needs the recipient's signature too.                                    *)
OperatorSignsWrite ==
    \E w \in built \ (half \cup writes) :
       /\ w.from = P
       /\ FromFinal => undo = <<>>
       /\ half' = IF IsRaise(w) THEN half ELSE half \cup {w}
       /\ writes' = IF IsRaise(w) THEN writes \cup {w} ELSE writes
       /\ UNCHANGED <<P, undo, built, first, ambiguous, levels, signed, paid, raised>>

(* The recipient signs a new body only with replacement vouchers in hand,  *)
(* and never agrees to a decrease that cuts into what it is owed.          *)
RecipientSignsWrite ==
    \E w \in half :
       /\ w.from = P
       /\ FromFinal => undo = <<>>
       /\ Level(w.to, paid) >= 0
       /\ (Replace \/ Same(w)) /\ paid > P.drawn => Covers(w.to, paid)
       /\ half' = half \ {w}
       /\ writes' = writes \cup {w}
       /\ UNCHANGED <<P, undo, built, first, ambiguous, levels, signed, paid, raised>>

ConfirmWrite ==
    \E w \in writes :
       /\ w.from = P
       /\ P' = w.to
       /\ undo' = Push(P)
       /\ UNCHANGED <<wvars, levels, signed, paid, raised>>

(* Anyone redeems any voucher over P's present body.                       *)
Redeem ==
    \E v \in levels :
       /\ v.body = P.body /\ v.level < P.amt
       /\ P' = State(P.body, v.level, P.drawn + P.amt - v.level)
       /\ undo' = Push(P)
       /\ UNCHANGED <<wvars, levels, signed, paid, raised>>

Reorg ==
    /\ undo # <<>>
    /\ P' = Head(undo)
    /\ undo' = Tail(undo)
    /\ UNCHANGED <<wvars, levels, signed, paid, raised>>

(* The spend of the output that the writes were signed over is final, so   *)
(* no other write can confirm.  It may be a spend by someone else, which   *)
(* leaves P as it is.  A write that was built over P as it is now, but not *)
(* signed, may still be valid.                                             *)
Final ==
    /\ built # {} \/ undo # <<>>
    /\ half' = {}
    /\ writes' = {}
    /\ built' \in {{}, {w \in built : w.from = P}}
    /\ undo' = <<>>
    /\ UNCHANGED <<P, first, ambiguous, levels, signed, paid, raised>>

Next == \/ SignPayment \/ Release \/ Build \/ SignReplacement
        \/ OperatorSignsWrite \/ RecipientSignsWrite
        \/ ConfirmWrite \/ Redeem \/ Reorg \/ Final

Spec == Init /\ [][Next]_vars

(* At most two writes can be signed or confirmed at a time, which keeps    *)
(* the run small.                                                          *)
Bound == Cardinality(built) <= 2

-----------------------------------------------------------------------------

OperatorSafe == P.drawn <= signed

RecipientSafe == paid > P.drawn => Covers(P, paid)

=============================================================================
