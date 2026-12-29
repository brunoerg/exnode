---- MODULE MempoolReorg ----
(*
 * Models:
 *   lib/exnode/mempool.ex (start_accept_now/2, depends_on_pending?/2, run_barrier/2, finish_accept/3, tip_context/3, tip_behind_chain?/2, drain_deferred_list/2)
 *
 * Verifies that asynchronous script verification never admits a transaction
 * verified against a stale/mixed tip, that synchronous barriers (test_accept /
 * submit_package) exclude concurrent async verifications, and that child
 * transactions depending on a deferred parent preserve dependency order.
 *
 * Two places where the model is stricter than the code:
 *   - tip_behind_chain?/2 tolerates a chain tip ahead of the mempool while the
 *     pool is empty, and adopts the chain tip when verification starts. The
 *     model always answers "tip-changed".
 *   - When the mempool tip moved during verification, finish_accept/3 prepares
 *     the transaction again at the new tip. It keeps the script verdict if the
 *     spent coins and script flags are identical, and otherwise verifies again.
 *     The model rejects the transaction instead.
 *)
EXTENDS Naturals

CONSTANTS
    BUG_ALLOW_MIXED_TIP,
    BUG_IGNORE_DEFERRED_DEP

VARIABLES
    chain_tip,
    mempool_tip,
    tx1,
    tx2,
    barrier_active

vars == <<chain_tip, mempool_tip, tx1, tx2, barrier_active>>

TxStates == {"none", "deferred", "verifying_1", "verifying_2", "in_pool_1", "in_pool_2", "rejected"}

TypeOK ==
    /\ chain_tip \in {1, 2}
    /\ mempool_tip \in {1, 2}
    /\ tx1 \in TxStates
    /\ tx2 \in TxStates
    /\ barrier_active \in BOOLEAN

Init ==
    /\ chain_tip = 1
    /\ mempool_tip = 1
    /\ tx1 = "none"
    /\ tx2 = "none"
    /\ barrier_active = FALSE

(* Chain.State advances to tip 2 before Mempool processes :tip_changed. *)
ChainAdvanceTip ==
    /\ chain_tip = 1
    /\ chain_tip' = 2
    /\ UNCHANGED <<mempool_tip, tx1, tx2, barrier_active>>

(* Mempool processes :tip_changed and updates its pool tip to 2. *)
MempoolApplyTipChanged ==
    /\ mempool_tip = 1
    /\ chain_tip = 2
    /\ mempool_tip' = 2
    /\ tx1' = IF tx1 = "in_pool_1" THEN "in_pool_2" ELSE tx1
    /\ tx2' = IF tx2 = "in_pool_1" THEN "in_pool_2" ELSE tx2
    /\ UNCHANGED <<chain_tip, barrier_active>>

(* Submit parent tx1. *)
SubmitTx1 ==
    /\ tx1 = "none"
    /\ IF barrier_active
       THEN /\ tx1' = "deferred"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
       ELSE IF chain_tip # mempool_tip
       THEN IF BUG_ALLOW_MIXED_TIP
            THEN /\ tx1' = "verifying_2"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
            ELSE /\ tx1' = "rejected"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
       ELSE /\ tx1' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>

(* Submit child tx2 which spends tx1. *)
SubmitTx2 ==
    /\ tx2 = "none"
    /\ IF barrier_active \/ tx1 \in {"verifying_1", "verifying_2"}
       THEN /\ tx2' = "deferred"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
       ELSE IF tx1 = "deferred"
       THEN IF BUG_IGNORE_DEFERRED_DEP
            THEN /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
            ELSE /\ tx2' = "deferred"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
       ELSE IF tx1 \in {"in_pool_1", "in_pool_2"}
       THEN IF chain_tip # mempool_tip
            THEN IF BUG_ALLOW_MIXED_TIP
                 THEN /\ tx2' = "verifying_2"
                      /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
                 ELSE /\ tx2' = "rejected"
                      /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
            ELSE /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
       ELSE /\ tx2' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>

(* Async script verification finishes for tx1. *)
FinishTx1 ==
    /\ tx1 \in {"verifying_1", "verifying_2"}
    /\ LET ver_tip == IF tx1 = "verifying_1" THEN 1 ELSE 2
       IN IF ver_tip # mempool_tip \/ chain_tip # mempool_tip
          THEN IF BUG_ALLOW_MIXED_TIP
               THEN /\ tx1' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
               ELSE /\ tx1' = "rejected"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
          ELSE /\ tx1' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
               /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>

(* Async script verification finishes for tx2. *)
FinishTx2 ==
    /\ tx2 \in {"verifying_1", "verifying_2"}
    /\ LET ver_tip == IF tx2 = "verifying_1" THEN 1 ELSE 2
       IN IF ver_tip # mempool_tip \/ chain_tip # mempool_tip
          THEN IF BUG_ALLOW_MIXED_TIP
               THEN /\ tx2' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
               ELSE /\ tx2' = "rejected"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
          ELSE /\ tx2' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
               /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>

(* Synchronous barrier (test_accept / submit_package) runs only when no async
 * verifications are in flight. *)
StartBarrier ==
    /\ ~barrier_active
    /\ tx1 \notin {"verifying_1", "verifying_2"}
    /\ tx2 \notin {"verifying_1", "verifying_2"}
    /\ barrier_active' = TRUE
    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, tx2>>

FinishBarrier ==
    /\ barrier_active
    /\ barrier_active' = FALSE
    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, tx2>>

(* Drain deferred queue in dependency order once barrier is clear. *)
DrainDeferredTx1 ==
    /\ ~barrier_active
    /\ tx1 = "deferred"
    /\ IF chain_tip # mempool_tip
       THEN /\ tx1' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>
       ELSE /\ tx1' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active>>

DrainDeferredTx2 ==
    /\ ~barrier_active
    /\ tx2 = "deferred"
    /\ tx1 \notin {"deferred", "verifying_1", "verifying_2"}
    /\ IF tx1 \in {"in_pool_1", "in_pool_2"} /\ chain_tip = mempool_tip
       THEN /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>
       ELSE /\ tx2' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active>>

(* Benign termination: both transactions are decided at the final tip. *)
Done ==
    /\ mempool_tip = 2
    /\ ~barrier_active
    /\ tx1 \in {"in_pool_2", "rejected"}
    /\ tx2 \in {"in_pool_2", "rejected"}
    /\ UNCHANGED vars

Next ==
    \/ ChainAdvanceTip
    \/ MempoolApplyTipChanged
    \/ SubmitTx1
    \/ SubmitTx2
    \/ FinishTx1
    \/ FinishTx2
    \/ StartBarrier
    \/ FinishBarrier
    \/ DrainDeferredTx1
    \/ DrainDeferredTx2
    \/ Done

Spec == Init /\ [][Next]_vars

Verifying == {"verifying_1", "verifying_2"}
Pool      == {"in_pool_1", "in_pool_2"}

(* The state of a transaction being verified at the mempool's current tip. *)
VerifyingAtTip == IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"

(* Invariants *)
ChildNeedsParent ==
    tx2 \in (Verifying \cup Pool) => tx1 \in Pool

BarrierExcludesAsyncVerify ==
    barrier_active => (tx1 \notin Verifying /\ tx2 \notin Verifying)

(* Properties *)
VerifyOnlyAtSyncedTip ==
    [][/\ (tx1 \notin Verifying /\ tx1' \in Verifying)
            => (chain_tip = mempool_tip /\ tx1' = VerifyingAtTip)
       /\ (tx2 \notin Verifying /\ tx2' \in Verifying)
            => (chain_tip = mempool_tip /\ tx2' = VerifyingAtTip)]_vars

AdmitOnlyAtVerifiedTip ==
    [][/\ (tx1 \notin Pool /\ tx1' \in Pool)
            => (chain_tip = mempool_tip /\ tx1 = VerifyingAtTip)
       /\ (tx2 \notin Pool /\ tx2' \in Pool)
            => (chain_tip = mempool_tip /\ tx2 = VerifyingAtTip)]_vars
====
