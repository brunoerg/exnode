---- MODULE BlockDownloadLive ----
(*
 * Models:
 *   lib/exnode/p2p/block_download.ex (stall_decision/5, handle_call/3, handle_cast/2, check_stalling/2, check_timeouts/2)
 *   lib/exnode/p2p/peer/block_sync.ex (expire_partials/2)
 *
 * Verifies download liveness: with at least one honest peer, every block is
 * eventually downloaded, no matter how the other peers withhold blocks or send
 * invalid ones. Every stall mark and every request is eventually resolved, and
 * a stall mark never outlives the last request of its peer.
 *
 * Liveness assumptions. The code guarantees neither of the first two:
 *   - Honest peers beat both timeouts: a peer in Honest delivers every requested
 *     block before the stall timeout (2 s to 64 s, after a mark) and the download
 *     timeout expire, and its blocks pass the check. In production a slow honest
 *     peer can be disconnected, and a local failure can fail its block.
 *   - Dropped peers do not reconnect. In production a reconnected peer is a new
 *     process with a clean record, so an attacker that can always reconnect is
 *     limited only by the two timeouts, not by the number of peers.
 *   - An honest peer that can select a block again and again eventually does
 *     (strong fairness), and local checks and the 500 ms tick keep running.
 *
 * Abstractions: every block counts as 1 byte, and Mark, whose condition is an
 * exhausted window in production, needs an exhausted budget and a free block.
 * Hedging, compact-block rebuilds and the budget exemptions are left out.
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Peers,
    Honest,
    Blocks,
    MaxBytes,
    FairTimeout,            \* FALSE: the download timeout may never fire
    BUG_CANCEL_KEEPS_STALL  \* TRUE: a cancel leaves the peer's stall mark (F1)

ASSUME
    /\ Honest \subseteq Peers
    /\ "none" \notin Peers
    /\ Cardinality(Blocks) > MaxBytes

VARIABLES
    st,        \* "done": the chain state holds the block
    owner,
    stalling,
    up         \* connected peers

vars == <<st, owner, stalling, up>>

Bytes == Cardinality({b \in Blocks : st[b] \in {"requested", "checking"}})

TypeOK ==
    /\ st \in [Blocks -> {"free", "requested", "checking", "done"}]
    /\ owner \in [Blocks -> Peers \union {"none"}]
    /\ stalling \in [Peers -> BOOLEAN]
    /\ up \subseteq Peers
    /\ Bytes <= MaxBytes

Holds(p) == {b \in Blocks : st[b] = "requested" /\ owner[b] = p}

Init ==
    /\ st = [b \in Blocks |-> "free"]
    /\ owner = [b \in Blocks |-> "none"]
    /\ stalling = [p \in Peers |-> FALSE]
    /\ up = Peers

(* Peer p requests a free block b within the global byte cap. *)
Select(p, b) ==
    /\ p \in up
    /\ st[b] = "free"
    /\ Bytes < MaxBytes
    /\ st' = [st EXCEPT ![b] = "requested"]
    /\ owner' = [owner EXCEPT ![b] = p]
    /\ UNCHANGED <<stalling, up>>

(* Idle peer p finds nothing to select while q withholds a block. *)
Mark(p, q) ==
    /\ p \in up
    /\ p # q
    /\ Holds(p) = {}
    /\ Holds(q) # {}
    /\ ~stalling[q]
    /\ Bytes = MaxBytes
    /\ \E b \in Blocks : st[b] = "free"
    /\ stalling' = [stalling EXCEPT ![q] = TRUE]
    /\ UNCHANGED <<st, owner, up>>

(* The owner delivers block b: it is checked next, and the stall mark is cleared. *)
Receive(p, b) ==
    /\ b \in Holds(p)
    /\ st' = [st EXCEPT ![b] = "checking"]
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]
    /\ UNCHANGED <<owner, up>>

(* cancel/3 only releases the reservation. But its one caller, expire_partials/2,
 * cancels a block only when the chain state already holds it through another
 * route, and selection skips held blocks. So the block ends "done", not "free".
 * Its arrival by the other route and the cancel are one step here. *)
Cancel(p, b) ==
    /\ b \in Holds(p)
    /\ st' = [st EXCEPT ![b] = "done"]
    /\ owner' = [owner EXCEPT ![b] = "none"]
    /\ stalling' = IF BUG_CANCEL_KEEPS_STALL THEN stalling ELSE [stalling EXCEPT ![p] = FALSE]
    /\ UNCHANGED up

(* Peer p is disconnected: releases all its reservations and its mark. *)
Drop(p) ==
    /\ p \in up
    /\ st' = [b \in Blocks |-> IF owner[b] = p THEN "free" ELSE st[b]]
    /\ owner' = [b \in Blocks |-> IF owner[b] = p THEN "none" ELSE owner[b]]
    /\ stalling' = [stalling EXCEPT ![p] = FALSE]
    /\ up' = up \ {p}

Checked(p, b, result) ==
    /\ st[b] = "checking"
    /\ owner[b] = p
    /\ st' = [st EXCEPT ![b] = result]
    /\ owner' = [owner EXCEPT ![b] = "none"]
    /\ UNCHANGED <<stalling, up>>

CheckOk(p, b) == Checked(p, b, "done")

(* The block is selectable again. An invalid block disconnects its peer, but not
 * every failure does (Exnode.Chain.Outcome.peer_action/3). *)
CheckFail(p, b) ==
    /\ p \notin Honest
    /\ \/ Checked(p, b, "free")
       \/ st[b] = "checking" /\ owner[b] = p /\ Drop(p)

StallTimeout(p) ==
    /\ p \notin Honest
    /\ stalling[p]
    /\ Drop(p)

DownloadTimeout(p) ==
    /\ p \notin Honest
    /\ Holds(p) # {}
    /\ Drop(p)

(* Benign termination: every block is downloaded and validated. *)
Done ==
    /\ \A b \in Blocks : st[b] = "done"
    /\ UNCHANGED vars

Next ==
    \/ \E p \in Peers, b \in Blocks : Select(p, b)
    \/ \E p, q \in Peers : Mark(p, q)
    \/ \E p \in Peers, b \in Blocks : Receive(p, b)
    \/ \E p \in Peers, b \in Blocks : Cancel(p, b)
    \/ \E p \in Peers, b \in Blocks : CheckOk(p, b)
    \/ \E p \in Peers, b \in Blocks : CheckFail(p, b)
    \/ \E p \in Peers : StallTimeout(p)
    \/ \E p \in Peers : DownloadTimeout(p)
    \/ Done

(* Nothing is assumed of peers outside Honest, except that they can be dropped. *)
Fairness ==
    /\ \A p \in Honest, b \in Blocks : SF_vars(Select(p, b)) /\ WF_vars(Receive(p, b))
    /\ \A p \in Peers, b \in Blocks : WF_vars(CheckOk(p, b) \/ CheckFail(p, b))
    /\ \A p \in Peers : WF_vars(StallTimeout(p))
    /\ FairTimeout => \A p \in Peers : WF_vars(DownloadTimeout(p))

Spec == Init /\ [][Next]_vars /\ Fairness

(* Invariants *)
MarkImpliesRequest == \A p \in Peers : stalling[p] => Holds(p) # {}

(* Properties *)
AllDownloaded == <>(\A b \in Blocks : st[b] = "done")

MarksResolve == \A p \in Peers : stalling[p] ~> ~stalling[p]

RequestsSettle == \A b \in Blocks : (st[b] = "requested") ~> (st[b] # "requested")
====
