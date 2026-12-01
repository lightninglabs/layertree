----------------------------- MODULE ChanIdentity -----------------------------
(***************************************************************************)
(* Channel identifiers (Appendix C.2.2, C.5, C.6.7).                       *)
(*                                                                         *)
(* Every signature of a channel is bound to its chan_id, and chan_id       *)
(* commits to the nonce, P_chan, the capacity and the epoch (tree_id,      *)
(* owner_key and csv_delay are fixed here).  If two funding outputs ever   *)
(* share a chan_id, states revoked on one are valid on the other.          *)
(*                                                                         *)
(* One channel of one owner is opened, spliced, moved and closed, and      *)
(* opened again, for as long as the bounds allow.  MaxEpoch stands for     *)
(* 2^32 - 1 and is small so that a wrap can be reached.  Each rule the     *)
(* appendix relies on can be switched off.                                 *)
(***************************************************************************)
EXTENDS Integers, FiniteSets

CONSTANTS
    Nonces, PChans, Capacities,
    MaxEpoch,
    NoWrap,       \* C.5.2 rule 1: a channel at MaxEpoch is not spliced
    OpenAtZero,   \* C.5.1: a channel opens at epoch 0
    FreshOpen,    \* C.5.1, C.5.3: nonce or P_chan has never been used
    RotateOnMove  \* C.6.7: moving a channel leaf advances its epoch

ASSUME MaxEpoch \in Nat \ {0}

Ids == [nonce : Nonces, pchan : PChans, cap : Capacities, epoch : 0..MaxEpoch]
Closed == [nonce |-> 0, pchan |-> 0, cap |-> 0, epoch |-> -1]

VARIABLES
    live,      \* the open channel's chan_id, or Closed
    funded,    \* every chan_id a funding output has had
    opened,    \* every <<nonce, P_chan>> a channel was opened with
    twice      \* TRUE once two funding outputs have shared a chan_id

vars == <<live, funded, opened, twice>>

Init ==
    /\ live = Closed
    /\ funded = {}
    /\ opened = {}
    /\ twice = FALSE

(* A new funding output exists under id. *)
Fund(id) ==
    /\ live' = id
    /\ funded' = funded \cup {id}
    /\ twice' = (twice \/ id \in funded)

Fresh(n, p) ==
    \/ \A o \in opened : o[1] # n
    \/ \A o \in opened : o[2] # p

Open ==
    /\ live = Closed
    /\ \E id \in Ids :
          /\ OpenAtZero => id.epoch = 0
          /\ FreshOpen => Fresh(id.nonce, id.pchan)
          /\ Fund(id)
          /\ opened' = opened \cup {<<id.nonce, id.pchan>>}

NextEpoch == IF live.epoch = MaxEpoch THEN 0 ELSE live.epoch + 1

(* A splice replaces the leaf with one of another capacity, or the same. *)
Splice ==
    /\ live # Closed
    /\ NoWrap => live.epoch < MaxEpoch
    /\ \E c \in Capacities : Fund([live EXCEPT !.cap = c, !.epoch = NextEpoch])
    /\ UNCHANGED opened

(* REWRITE_h empties the old slot, which pays P2TR(exit_key) on chain, and *)
(* writes the channel leaf into another.  Both are funding outputs.        *)
Move ==
    /\ live # Closed
    /\ RotateOnMove /\ NoWrap => live.epoch < MaxEpoch
    /\ Fund(IF RotateOnMove THEN [live EXCEPT !.epoch = NextEpoch] ELSE live)
    /\ UNCHANGED opened

Close ==
    /\ live # Closed
    /\ live' = Closed
    /\ UNCHANGED <<funded, opened, twice>>

Next == Open \/ Splice \/ Move \/ Close

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------

TypeOK ==
    /\ live \in Ids \cup {Closed}
    /\ funded \subseteq Ids
    /\ opened \subseteq (Nonces \X PChans)
    /\ twice \in BOOLEAN

(* No two funding outputs ever share a chan_id. *)
UniqueChanId == ~twice

=============================================================================
