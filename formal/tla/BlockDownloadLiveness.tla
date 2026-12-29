---- MODULE BlockDownloadLiveness ----
(*
 * Models:
 *   lib/exnode/p2p/block_download.ex (stall_decision/5, handle_call/3, handle_cast/2, walk_chunks/7)
 *   lib/exnode/p2p/peer/block_sync.ex (rebuild/2)
 *
 * Verifies byte-budget conservation, protection of active :checking
 * reservations against compact-block theft, clearing of stalling_since for
 * the canceling or rebuilding peer and the displaced previous owner, and
 * anti-DoS stall detection under byte-budget saturation.
 *
 * `total_bytes <= MaxBytes` holds here because every block has the same size
 * and all reservations of free blocks are gated. In production `max_bytes` only
 * gates normal picks in walk_chunks/7: hedges, mark, rebuilt, actual sizes
 * above the estimate and the earliest-missing-block exemption may exceed it.
 * What production does guarantee is the exact accounting,
 * bytes = sum of reservations + sum of hedges.
 *
 * Bounds: *_Fixed.cfg and *_Buggy*.cfg use 3 peers, 4 blocks and 3 bytes;
 * nightly/BlockDownloadLiveness_Large.cfg uses 4, 5 and 4. There must be more
 * blocks than bytes, or the cap could never be exceeded and checking it would
 * prove nothing (the ASSUME below).
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Peers,
    Blocks,
    MaxBytes,
    BUG_STEAL_CHECKING,
    BUG_SKIP_STALL_ON_BUDGET,
    BUG_CANCEL_KEEPS_STALL

ASSUME
    /\ "none" \notin Peers
    /\ Cardinality(Blocks) > MaxBytes

VARIABLES
    req_state,
    req_owner,
    req_bytes,
    total_bytes,
    stalling

vars == <<req_state, req_owner, req_bytes, total_bytes, stalling>>

(* Bytes reserved by the blocks in S. *)
RECURSIVE Sum(_)
Sum(S) ==
    IF S = {} THEN 0
    ELSE LET b == CHOOSE x \in S : TRUE
         IN req_bytes[b] + Sum(S \ {b})

TypeOK ==
    /\ req_state \in [Blocks -> {"free", "requested", "checking", "done"}]
    /\ req_owner \in [Blocks -> Peers \union {"none"}]
    /\ req_bytes \in [Blocks -> 0..1]
    /\ total_bytes \in 0..MaxBytes
    /\ stalling \in [Peers -> BOOLEAN]

Init ==
    /\ req_state = [b \in Blocks |-> "free"]
    /\ req_owner = [b \in Blocks |-> "none"]
    /\ req_bytes = [b \in Blocks |-> 0]
    /\ total_bytes = 0
    /\ stalling = [p \in Peers |-> FALSE]

(* Peer p requests a free block b within the global byte cap. *)
SelectBlock(p, b) ==
    /\ req_state[b] = "free"
    /\ total_bytes + 1 <= MaxBytes
    /\ req_state' = [req_state EXCEPT ![b] = "requested"]
    /\ req_owner' = [req_owner EXCEPT ![b] = p]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 1]
    /\ total_bytes' = total_bytes + 1
    /\ UNCHANGED stalling

(* Idle peer p hits byte-budget saturation while another peer holds a
 * :requested block in the window: anti-DoS requires marking that peer stalling. *)
SelectUnderBudgetSaturation(p) ==
    /\ total_bytes = MaxBytes
    /\ \A b \in Blocks : ~(req_state[b] = "requested" /\ req_owner[b] = p)
    /\ \E b \in Blocks :
        /\ req_state[b] = "requested"
        /\ req_owner[b] # p
        /\ LET other == req_owner[b]
           IN IF BUG_SKIP_STALL_ON_BUDGET
              THEN UNCHANGED vars
              ELSE /\ stalling' = [stalling EXCEPT ![other] = TRUE]
                   /\ UNCHANGED <<req_state, req_owner, req_bytes, total_bytes>>

(* Full block arrives from its assigned owner: transitions :requested -> :checking
 * and clears stalling_since for that peer. *)
ReceiveBlock(p, b) ==
    /\ req_state[b] = "requested"
    /\ req_owner[b] = p
    /\ req_state' = [req_state EXCEPT ![b] = "checking"]
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<req_owner, req_bytes, total_bytes>>

(* Compact-block rebuild by peer p for block b. *)
RebuildCompactFree(p, b) ==
    /\ req_state[b] = "free"
    /\ total_bytes + 1 <= MaxBytes
    /\ req_state' = [req_state EXCEPT ![b] = "checking"]
    /\ req_owner' = [req_owner EXCEPT ![b] = p]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 1]
    /\ total_bytes' = total_bytes + 1
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]

RebuildCompactDisplaceRequested(p, b) ==
    /\ req_state[b] = "requested"
    /\ LET prev == req_owner[b]
       IN /\ req_state' = [req_state EXCEPT ![b] = "checking"]
          /\ req_owner' = [req_owner EXCEPT ![b] = p]
          /\ stalling' = [q \in Peers |-> IF q = p \/ q = prev THEN FALSE ELSE stalling[q]]
          /\ UNCHANGED <<req_bytes, total_bytes>>

RebuildCompactWhileCheckingByOther(p, b) ==
    /\ req_state[b] = "checking"
    /\ req_owner[b] # p
    /\ IF BUG_STEAL_CHECKING
       THEN /\ req_owner' = [req_owner EXCEPT ![b] = p]
            /\ UNCHANGED <<req_state, req_bytes, total_bytes, stalling>>
       ELSE UNCHANGED vars

(* The owner gives up a :requested block: releases the reservation and clears its
 * stall mark (Core RemoveBlockRequest). Production only cancels a block that the
 * chain state already holds (BlockDownloadLive.tla models that); here it may be
 * selected again, which allows more behaviors. *)
Cancel(p, b) ==
    /\ req_state[b] = "requested"
    /\ req_owner[b] = p
    /\ req_state' = [req_state EXCEPT ![b] = "free"]
    /\ req_owner' = [req_owner EXCEPT ![b] = "none"]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 0]
    /\ total_bytes' = total_bytes - req_bytes[b]
    /\ stalling' = IF BUG_CANCEL_KEEPS_STALL THEN stalling ELSE [stalling EXCEPT ![p] = FALSE]

(* Validation completes for a :checking block, releasing its byte reservation. *)
CheckedBlock(p, b, ok) ==
    /\ req_state[b] = "checking"
    /\ req_owner[b] = p
    /\ req_state' = [req_state EXCEPT ![b] = IF ok THEN "done" ELSE "free"]
    /\ req_owner' = [req_owner EXCEPT ![b] = "none"]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 0]
    /\ total_bytes' = total_bytes - req_bytes[b]
    /\ UNCHANGED stalling

(* Peer disconnects (or times out stalling): releases all its reservations. *)
DisconnectPeer(p) ==
    LET owned == {b \in Blocks : req_state[b] \in {"requested", "checking"} /\ req_owner[b] = p}
    IN /\ owned # {}
       /\ req_state' = [b \in Blocks |-> IF b \in owned THEN "free" ELSE req_state[b]]
       /\ req_owner' = [b \in Blocks |-> IF b \in owned THEN "none" ELSE req_owner[b]]
       /\ req_bytes' = [b \in Blocks |-> IF b \in owned THEN 0 ELSE req_bytes[b]]
       /\ total_bytes' = total_bytes - Sum(owned)
       /\ stalling' = [stalling EXCEPT ![p] = FALSE]

(* Benign termination: every block is downloaded and validated. *)
Done ==
    /\ \A b \in Blocks : req_state[b] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Peers, b \in Blocks : SelectBlock(p, b)
    \/ \E p \in Peers : SelectUnderBudgetSaturation(p)
    \/ \E p \in Peers, b \in Blocks : ReceiveBlock(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactFree(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactDisplaceRequested(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactWhileCheckingByOther(p, b)
    \/ \E p \in Peers, b \in Blocks : Cancel(p, b)
    \/ \E p \in Peers, b \in Blocks, ok \in BOOLEAN : CheckedBlock(p, b, ok)
    \/ \E p \in Peers : DisconnectPeer(p)
    \/ Done

Spec == Init /\ [][Next]_vars

(* An idle peer keeps asking for blocks, so a stall check that stays possible
 * eventually runs. *)
FairSpec == Spec /\ WF_vars(\E p \in Peers : SelectUnderBudgetSaturation(p))

Idle(p) == \A b \in Blocks : ~(req_state[b] = "requested" /\ req_owner[b] = p)

(* The byte budget is exhausted, and an idle peer waits for a block of another
 * peer that is not marked as stalling. *)
UnmarkedWithholder ==
    /\ total_bytes = MaxBytes
    /\ \E p \in Peers :
        /\ Idle(p)
        /\ \E b \in Blocks :
            /\ req_state[b] = "requested"
            /\ req_owner[b] # p
            /\ ~stalling[req_owner[b]]

(* Invariants *)
BytesConserved ==
    /\ total_bytes = Sum(Blocks)
    /\ total_bytes <= MaxBytes

StallingPeerHasRequest ==
    \A p \in Peers :
        stalling[p] => (\E b \in Blocks : req_state[b] = "requested" /\ req_owner[b] = p)

(* Properties *)
CheckingOwnerStable ==
    [][\A b \in Blocks :
        (req_state[b] = "checking" /\ req_state'[b] = "checking")
            => req_owner'[b] = req_owner[b]]_vars

WithholderEventuallyMarked == []<>~UnmarkedWithholder
====
