---- MODULE MempoolReorg ----
(*
 * Models:
 *   lib/exnode/mempool.ex (start_accept_now/2, depends_on_pending?/2, run_barrier/2, finish_accept/3, tip_context/3)
 *
 * Verifies that asynchronous script verification never admits a transaction
 * verified against a stale/mixed tip, that synchronous barriers (test_accept /
 * submit_package) exclude concurrent async verifications, and that child
 * transactions depending on a deferred parent preserve dependency order.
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
    barrier_active,
    mixed_tip_accepted,
    dep_order_violated

vars == <<chain_tip, mempool_tip, tx1, tx2, barrier_active,
          mixed_tip_accepted, dep_order_violated>>

TxStates == {"none", "deferred", "verifying_1", "verifying_2", "in_pool_1", "in_pool_2", "rejected"}

TypeOK ==
    /\ chain_tip \in {1, 2}
    /\ mempool_tip \in {1, 2}
    /\ tx1 \in TxStates
    /\ tx2 \in TxStates
    /\ barrier_active \in BOOLEAN
    /\ mixed_tip_accepted \in BOOLEAN
    /\ dep_order_violated \in BOOLEAN

Init ==
    /\ chain_tip = 1
    /\ mempool_tip = 1
    /\ tx1 = "none"
    /\ tx2 = "none"
    /\ barrier_active = FALSE
    /\ mixed_tip_accepted = FALSE
    /\ dep_order_violated = FALSE

(* Chain.State advances to tip 2 before Mempool processes :tip_changed. *)
ChainAdvanceTip ==
    /\ chain_tip = 1
    /\ chain_tip' = 2
    /\ UNCHANGED <<mempool_tip, tx1, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Mempool processes :tip_changed and updates its pool tip to 2. *)
MempoolApplyTipChanged ==
    /\ mempool_tip = 1
    /\ chain_tip = 2
    /\ mempool_tip' = 2
    /\ tx1' = IF tx1 = "in_pool_1" THEN "in_pool_2" ELSE tx1
    /\ tx2' = IF tx2 = "in_pool_1" THEN "in_pool_2" ELSE tx2
    /\ UNCHANGED <<chain_tip, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Submit parent tx1. *)
SubmitTx1 ==
    /\ tx1 = "none"
    /\ IF barrier_active
       THEN /\ tx1' = "deferred"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE IF chain_tip # mempool_tip
       THEN IF BUG_ALLOW_MIXED_TIP
            THEN /\ tx1' = "verifying_2"
                 /\ mixed_tip_accepted' = TRUE
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, dep_order_violated>>
            ELSE /\ tx1' = "rejected"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE /\ tx1' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Submit child tx2 which spends tx1. *)
SubmitTx2 ==
    /\ tx2 = "none"
    /\ IF barrier_active \/ tx1 \in {"verifying_1", "verifying_2"}
       THEN /\ tx2' = "deferred"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE IF tx1 = "deferred"
       THEN IF BUG_IGNORE_DEFERRED_DEP
            THEN /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
                 /\ dep_order_violated' = TRUE
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted>>
            ELSE /\ tx2' = "deferred"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE IF tx1 \in {"in_pool_1", "in_pool_2"}
       THEN IF chain_tip # mempool_tip
            THEN IF BUG_ALLOW_MIXED_TIP
                 THEN /\ tx2' = "verifying_2"
                      /\ mixed_tip_accepted' = TRUE
                      /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, dep_order_violated>>
                 ELSE /\ tx2' = "rejected"
                      /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
            ELSE /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
                 /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE /\ tx2' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Async script verification finishes for tx1. *)
FinishTx1 ==
    /\ tx1 \in {"verifying_1", "verifying_2"}
    /\ LET ver_tip == IF tx1 = "verifying_1" THEN 1 ELSE 2
       IN IF ver_tip # mempool_tip \/ chain_tip # mempool_tip
          THEN IF BUG_ALLOW_MIXED_TIP
               THEN /\ tx1' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
                    /\ mixed_tip_accepted' = TRUE
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, dep_order_violated>>
               ELSE /\ tx1' = "rejected"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>
          ELSE /\ tx1' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
               /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Async script verification finishes for tx2. *)
FinishTx2 ==
    /\ tx2 \in {"verifying_1", "verifying_2"}
    /\ LET ver_tip == IF tx2 = "verifying_1" THEN 1 ELSE 2
       IN IF ver_tip # mempool_tip \/ chain_tip # mempool_tip
          THEN IF BUG_ALLOW_MIXED_TIP
               THEN /\ tx2' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
                    /\ mixed_tip_accepted' = TRUE
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, dep_order_violated>>
               ELSE /\ tx2' = "rejected"
                    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
          ELSE /\ tx2' = IF mempool_tip = 1 THEN "in_pool_1" ELSE "in_pool_2"
               /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>

(* Synchronous barrier (test_accept / submit_package) runs only when no async
 * verifications are in flight. *)
StartBarrier ==
    /\ ~barrier_active
    /\ tx1 \notin {"verifying_1", "verifying_2"}
    /\ tx2 \notin {"verifying_1", "verifying_2"}
    /\ barrier_active' = TRUE
    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, tx2, mixed_tip_accepted, dep_order_violated>>

FinishBarrier ==
    /\ barrier_active
    /\ barrier_active' = FALSE
    /\ UNCHANGED <<chain_tip, mempool_tip, tx1, tx2, mixed_tip_accepted, dep_order_violated>>

(* Drain deferred queue in dependency order once barrier is clear. *)
DrainDeferredTx1 ==
    /\ ~barrier_active
    /\ tx1 = "deferred"
    /\ IF chain_tip # mempool_tip
       THEN /\ tx1' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE /\ tx1' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx2, barrier_active, mixed_tip_accepted, dep_order_violated>>

DrainDeferredTx2 ==
    /\ ~barrier_active
    /\ tx2 = "deferred"
    /\ tx1 \notin {"deferred", "verifying_1", "verifying_2"}
    /\ IF tx1 \in {"in_pool_1", "in_pool_2"} /\ chain_tip = mempool_tip
       THEN /\ tx2' = IF mempool_tip = 1 THEN "verifying_1" ELSE "verifying_2"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>
       ELSE /\ tx2' = "rejected"
            /\ UNCHANGED <<chain_tip, mempool_tip, tx1, barrier_active, mixed_tip_accepted, dep_order_violated>>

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

Spec == Init /\ [][Next]_vars

(* Invariants *)
NoMixedTipAdmission ==
    ~mixed_tip_accepted

DependencyOrderPreserved ==
    ~dep_order_violated

BarrierExcludesAsyncVerify ==
    barrier_active => (tx1 \notin {"verifying_1", "verifying_2"}
                       /\ tx2 \notin {"verifying_1", "verifying_2"})
====
