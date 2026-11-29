---- MODULE BlockDownloadLiveness ----
(*
 * Models:
 *   lib/exnode/p2p/block_download.ex (stall_decision/5, handle_call/3, walk_chunks/7)
 *   lib/exnode/p2p/peer/block_sync.ex (rebuild/2)
 *
 * Verifies byte-budget conservation, protection of active :checking
 * reservations against compact-block theft, clearing of stalling_since for
 * both the rebuilding peer and displaced previous owner, and anti-DoS stall
 * detection under byte-budget saturation.
 *)
EXTENDS Naturals

CONSTANTS
    BUG_STEAL_CHECKING,
    BUG_SKIP_STALL_ON_BUDGET

VARIABLES
    req_state,
    req_owner,
    req_bytes,
    total_bytes,
    stalling,
    stolen_checking,
    budget_stall_missed

vars == <<req_state, req_owner, req_bytes, total_bytes, stalling,
          stolen_checking, budget_stall_missed>>

Peers  == {"p1", "p2"}
Blocks == {"b1", "b2"}
MaxBytes == 2

TypeOK ==
    /\ req_state \in [Blocks -> {"free", "requested", "checking", "done"}]
    /\ req_owner \in [Blocks -> {"none", "p1", "p2"}]
    /\ req_bytes \in [Blocks -> 0..1]
    /\ total_bytes \in 0..MaxBytes
    /\ stalling \in [Peers -> BOOLEAN]
    /\ stolen_checking \in BOOLEAN
    /\ budget_stall_missed \in BOOLEAN

Init ==
    /\ req_state = [b \in Blocks |-> "free"]
    /\ req_owner = [b \in Blocks |-> "none"]
    /\ req_bytes = [b \in Blocks |-> 0]
    /\ total_bytes = 0
    /\ stalling = [p \in Peers |-> FALSE]
    /\ stolen_checking = FALSE
    /\ budget_stall_missed = FALSE

(* Peer p requests a free block b within the global byte cap. *)
SelectBlock(p, b) ==
    /\ req_state[b] = "free"
    /\ total_bytes + 1 <= MaxBytes
    /\ req_state' = [req_state EXCEPT ![b] = "requested"]
    /\ req_owner' = [req_owner EXCEPT ![b] = p]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 1]
    /\ total_bytes' = total_bytes + 1
    /\ UNCHANGED <<stalling, stolen_checking, budget_stall_missed>>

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
              THEN /\ budget_stall_missed' = TRUE
                   /\ UNCHANGED <<req_state, req_owner, req_bytes, total_bytes,
                                  stalling, stolen_checking>>
              ELSE /\ stalling' = [stalling EXCEPT ![other] = TRUE]
                   /\ UNCHANGED <<req_state, req_owner, req_bytes, total_bytes,
                                  stolen_checking, budget_stall_missed>>

(* Full block arrives from its assigned owner: transitions :requested -> :checking
 * and clears stalling_since for that peer. *)
ReceiveBlock(p, b) ==
    /\ req_state[b] = "requested"
    /\ req_owner[b] = p
    /\ req_state' = [req_state EXCEPT ![b] = "checking"]
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<req_owner, req_bytes, total_bytes, stolen_checking, budget_stall_missed>>

(* Compact-block rebuild by peer p for block b. *)
RebuildCompactFree(p, b) ==
    /\ req_state[b] = "free"
    /\ total_bytes + 1 <= MaxBytes
    /\ req_state' = [req_state EXCEPT ![b] = "checking"]
    /\ req_owner' = [req_owner EXCEPT ![b] = p]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 1]
    /\ total_bytes' = total_bytes + 1
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<stolen_checking, budget_stall_missed>>

RebuildCompactDisplaceRequested(p, b) ==
    /\ req_state[b] = "requested"
    /\ LET prev == req_owner[b]
       IN /\ req_state' = [req_state EXCEPT ![b] = "checking"]
          /\ req_owner' = [req_owner EXCEPT ![b] = p]
          /\ stalling' = [q \in Peers |-> IF q = p \/ q = prev THEN FALSE ELSE stalling[q]]
          /\ UNCHANGED <<req_bytes, total_bytes, stolen_checking, budget_stall_missed>>

RebuildCompactWhileCheckingByOther(p, b) ==
    /\ req_state[b] = "checking"
    /\ req_owner[b] # p
    /\ IF BUG_STEAL_CHECKING
       THEN /\ req_owner' = [req_owner EXCEPT ![b] = p]
            /\ stolen_checking' = TRUE
            /\ UNCHANGED <<req_state, req_bytes, total_bytes, stalling, budget_stall_missed>>
       ELSE UNCHANGED vars

(* Validation completes for a :checking block, releasing its byte reservation. *)
CheckedBlock(p, b, ok) ==
    /\ req_state[b] = "checking"
    /\ req_owner[b] = p
    /\ req_state' = [req_state EXCEPT ![b] = IF ok THEN "done" ELSE "free"]
    /\ req_owner' = [req_owner EXCEPT ![b] = "none"]
    /\ req_bytes' = [req_bytes EXCEPT ![b] = 0]
    /\ total_bytes' = total_bytes - req_bytes[b]
    /\ UNCHANGED <<stalling, stolen_checking, budget_stall_missed>>

(* Peer disconnects (or times out stalling): releases all its reservations. *)
DisconnectPeer(p) ==
    LET owned == {b \in Blocks : req_state[b] \in {"requested", "checking"} /\ req_owner[b] = p}
        freed == (IF "b1" \in owned THEN req_bytes["b1"] ELSE 0)
               + (IF "b2" \in owned THEN req_bytes["b2"] ELSE 0)
    IN /\ owned # {}
       /\ req_state' = [b \in Blocks |-> IF b \in owned THEN "free" ELSE req_state[b]]
       /\ req_owner' = [b \in Blocks |-> IF b \in owned THEN "none" ELSE req_owner[b]]
       /\ req_bytes' = [b \in Blocks |-> IF b \in owned THEN 0 ELSE req_bytes[b]]
       /\ total_bytes' = total_bytes - freed
       /\ stalling' = [stalling EXCEPT ![p] = FALSE]
       /\ UNCHANGED <<stolen_checking, budget_stall_missed>>

Next ==
    \/ \E p \in Peers, b \in Blocks : SelectBlock(p, b)
    \/ \E p \in Peers : SelectUnderBudgetSaturation(p)
    \/ \E p \in Peers, b \in Blocks : ReceiveBlock(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactFree(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactDisplaceRequested(p, b)
    \/ \E p \in Peers, b \in Blocks : RebuildCompactWhileCheckingByOther(p, b)
    \/ \E p \in Peers, b \in Blocks, ok \in BOOLEAN : CheckedBlock(p, b, ok)
    \/ \E p \in Peers : DisconnectPeer(p)

Spec == Init /\ [][Next]_vars

(* Invariants *)
BytesConserved ==
    /\ total_bytes = req_bytes["b1"] + req_bytes["b2"]
    /\ total_bytes <= MaxBytes

NoCheckingStolen ==
    ~stolen_checking

BudgetWithholderMarkedStalling ==
    ~budget_stall_missed

StallingPeerHasRequest ==
    \A p \in Peers :
        stalling[p] => (\E b \in Blocks : req_state[b] = "requested" /\ req_owner[b] = p)
====
