---- MODULE ChainPipeline ----
(*
 * Models:
 *   lib/exnode/chain/state.ex (activation_pending?/1, mid_reorg?/2, flush_round/1, do_submit/3, prepare_next/1)
 *   lib/exnode/chain/outcome.ex (header_invalidation?/2, shadow_reportable_rejection?/2)
 *
 * Verifies multi-turn reorg coalescing with Shadow.Monitor, reorg-end commit
 * before round flushing, non-reportable local/mutated/duplicate rejections,
 * and CVE-2012-2459 protection (:check_block failures never invalidate headers).
 *)
EXTENDS Naturals

CONSTANTS
    BUG_FLUSH_DURING_REORG,
    BUG_INVALIDATE_ON_CHECK_BLOCK

VARIABLES
    tip_branch,
    tip_height,
    committed_height,
    durable_epoch,
    reorg_work,
    activation_pending,
    round_connected,
    round_rejected,
    b1_header_failed,
    shadow_tip_branch,
    shadow_tip_height,
    shadow_halted

vars == <<tip_branch, tip_height, committed_height, durable_epoch,
          reorg_work, activation_pending, round_connected, round_rejected,
          b1_header_failed, shadow_tip_branch, shadow_tip_height, shadow_halted>>

Branches == {"A", "B"}

TypeOK ==
    /\ tip_branch \in Branches
    /\ tip_height \in 0..3
    /\ committed_height \in 0..3
    /\ durable_epoch \in 0..3
    /\ reorg_work \in 0..3
    /\ activation_pending \in BOOLEAN
    /\ round_connected \in BOOLEAN
    /\ round_rejected \in BOOLEAN
    /\ b1_header_failed \in BOOLEAN
    /\ shadow_tip_branch \in Branches
    /\ shadow_tip_height \in 0..3
    /\ shadow_halted \in BOOLEAN

(* Node starts synchronized on branch A at height 2 (work = 2) with Shadow. *)
Init ==
    /\ tip_branch = "A"
    /\ tip_height = 2
    /\ committed_height = 2
    /\ durable_epoch = 1
    /\ reorg_work = 0
    /\ activation_pending = FALSE
    /\ round_connected = FALSE
    /\ round_rejected = FALSE
    /\ b1_header_failed = FALSE
    /\ shadow_tip_branch = "A"
    /\ shadow_tip_height = 2
    /\ shadow_halted = FALSE

(* Turn 1 of a multi-turn reorg from A2 (work 2) to B1->B2->B3 (work 3):
 * disconnects A2..A1 and connects B1; B2..B3 deferred to next turn. *)
StartMultiTurnReorg ==
    /\ tip_branch = "A"
    /\ tip_height = 2
    /\ reorg_work = 0
    /\ ~activation_pending
    /\ ~b1_header_failed
    /\ tip_branch' = "B"
    /\ tip_height' = 1
    /\ committed_height' = 0
    /\ reorg_work' = 2
    /\ activation_pending' = TRUE
    /\ round_connected' = TRUE
    /\ UNCHANGED <<durable_epoch, round_rejected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_halted>>

(* Turn 2 succeeds: connects B2 and B3 (work 3 > reorg_work 2), activation done,
 * tip B3 is not yet committed until reorg-end commit runs. *)
FinishReorgTurn2Success ==
    /\ tip_branch = "B"
    /\ tip_height = 1
    /\ reorg_work = 2
    /\ activation_pending
    /\ tip_height' = 3
    /\ activation_pending' = FALSE
    /\ round_connected' = TRUE
    /\ UNCHANGED <<tip_branch, committed_height, durable_epoch, reorg_work,
                   round_rejected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_halted>>

(* Turn 2 fails on B2 (consensus): disconnects B1, reconnects A1..A2, commits A2. *)
FinishReorgTurn2FailRollback ==
    /\ tip_branch = "B"
    /\ tip_height = 1
    /\ reorg_work = 2
    /\ activation_pending
    /\ tip_branch' = "A"
    /\ tip_height' = 2
    /\ committed_height' = 2
    /\ activation_pending' = FALSE
    /\ round_rejected' = TRUE
    /\ UNCHANGED <<durable_epoch, reorg_work, round_connected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_halted>>

(* Epilogue flush_round when reorg is settled: commits winning tip before
 * flushing to Shadow.Monitor, then clears reorg_work. *)
FlushRoundSettled ==
    /\ ~activation_pending
    /\ (round_connected \/ round_rejected \/ reorg_work > 0)
    /\ committed_height' = tip_height
    /\ durable_epoch' = IF durable_epoch < 3 THEN durable_epoch + 1 ELSE durable_epoch
    /\ reorg_work' = 0
    /\ round_connected' = FALSE
    /\ round_rejected' = FALSE
    /\ shadow_tip_branch' = tip_branch
    /\ shadow_tip_height' = tip_height
    /\ UNCHANGED <<tip_branch, tip_height, activation_pending, b1_header_failed, shadow_halted>>

(* Buggy epilogue: flushes Shadow.Monitor mid-reorg (activation_pending or
 * uncommitted winning tip), causing Shadow.Monitor :tip_mismatch halt. *)
BuggyPrematureFlushRound ==
    /\ BUG_FLUSH_DURING_REORG
    /\ round_connected
    /\ (activation_pending \/ (reorg_work > 0 /\ committed_height < tip_height))
    /\ shadow_halted' = TRUE
    /\ UNCHANGED <<tip_branch, tip_height, committed_height, durable_epoch,
                   reorg_work, activation_pending, round_connected, round_rejected,
                   b1_header_failed, shadow_tip_branch, shadow_tip_height>>

(* Wire-malleated block B1 fails CheckBlock (stage :check_block):
 * CVE-2012-2459 protection forbids marking its header :failed or halting shadow. *)
CheckBlockMalleationOnB1 ==
    /\ ~b1_header_failed
    /\ b1_header_failed' = IF BUG_INVALIDATE_ON_CHECK_BLOCK THEN TRUE ELSE FALSE
    /\ UNCHANGED <<tip_branch, tip_height, committed_height, durable_epoch,
                   reorg_work, activation_pending, round_connected, round_rejected,
                   shadow_tip_branch, shadow_tip_height, shadow_halted>>

(* Duplicate mutated tip, :crash, :local, or :quarantined never triggers shadow. *)
NonReportableRejection ==
    UNCHANGED vars

Next ==
    \/ StartMultiTurnReorg
    \/ FinishReorgTurn2Success
    \/ FinishReorgTurn2FailRollback
    \/ FlushRoundSettled
    \/ BuggyPrematureFlushRound
    \/ CheckBlockMalleationOnB1
    \/ NonReportableRejection

Spec == Init /\ [][Next]_vars

(* Invariants *)
NoFalseShadowDivergence ==
    ~shadow_halted

CheckBlockNeverInvalidatesHeader ==
    ~b1_header_failed

QuiescentShadowMatchesTip ==
    (~activation_pending /\ reorg_work = 0 /\ ~round_connected /\ ~round_rejected)
        => (shadow_tip_branch = tip_branch
            /\ shadow_tip_height = tip_height
            /\ committed_height = tip_height)
====
