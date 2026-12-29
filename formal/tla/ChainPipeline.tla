---- MODULE ChainPipeline ----
(*
 * Models:
 *   lib/exnode/chain/state.ex (activation_pending?/1, mid_reorg?/2, flush_round/1, do_submit/3, prepare_next/1)
 *   lib/exnode/chain/outcome.ex (header_invalidation?/2, shadow_reportable_rejection?/2)
 *
 * Verifies multi-turn reorg coalescing with Shadow.Monitor, reorg-end commit
 * before round flushing, non-reportable local/mutated/duplicate rejections,
 * and CVE-2012-2459 protection (:check_block failures never invalidate headers).
 *
 * `shadow_own` is the tip the shadow node computes by itself from the blocks it
 * was sent (most work, first seen wins ties). `shadow_tip_*` is the tip exnode
 * reported in the last round. Shadow.Monitor halts if the two differ.
 *)
EXTENDS Naturals

CONSTANTS
    BUG_FLUSH_DURING_REORG,
    BUG_INVALIDATE_ON_CHECK_BLOCK

VARIABLES
    tip_branch,
    tip_height,
    committed_height,
    reorg_work,
    activation_pending,
    round_connected,
    round_rejected,
    b1_header_failed,
    shadow_tip_branch,
    shadow_tip_height,
    shadow_own

vars == <<tip_branch, tip_height, committed_height,
          reorg_work, activation_pending, round_connected, round_rejected,
          b1_header_failed, shadow_tip_branch, shadow_tip_height, shadow_own>>

Branches == {"A", "B"}

TypeOK ==
    /\ tip_branch \in Branches
    /\ tip_height \in 0..3
    /\ committed_height \in 0..3
    /\ reorg_work \in 0..3
    /\ activation_pending \in BOOLEAN
    /\ round_connected \in BOOLEAN
    /\ round_rejected \in BOOLEAN
    /\ b1_header_failed \in BOOLEAN
    /\ shadow_tip_branch \in Branches
    /\ shadow_tip_height \in 0..3
    /\ shadow_own \in Branches \X (0..3)

(* Node starts synchronized on branch A at height 2 (work = 2) with Shadow. *)
Init ==
    /\ tip_branch = "A"
    /\ tip_height = 2
    /\ committed_height = 2
    /\ reorg_work = 0
    /\ activation_pending = FALSE
    /\ round_connected = FALSE
    /\ round_rejected = FALSE
    /\ b1_header_failed = FALSE
    /\ shadow_tip_branch = "A"
    /\ shadow_tip_height = 2
    /\ shadow_own = <<"A", 2>>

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
    /\ UNCHANGED <<round_rejected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_own>>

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
    /\ UNCHANGED <<tip_branch, committed_height, reorg_work,
                   round_rejected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_own>>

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
    /\ UNCHANGED <<reorg_work, round_connected, b1_header_failed,
                   shadow_tip_branch, shadow_tip_height, shadow_own>>

Settled ==
    /\ ~activation_pending
    /\ reorg_work = 0
    /\ ~round_connected
    /\ ~round_rejected

(* The shadow switches to a new tip only if it has strictly more work. *)
Best(own, new) == IF new[2] > own[2] THEN new ELSE own

(* Reports exnode's tip to Shadow.Monitor with the blocks of this round. *)
ReportTipToShadow ==
    /\ shadow_tip_branch' = tip_branch
    /\ shadow_tip_height' = tip_height
    /\ shadow_own' = Best(shadow_own, <<tip_branch, tip_height>>)

(* Epilogue flush_round when reorg is settled: commits winning tip before
 * flushing to Shadow.Monitor, then clears reorg_work. *)
FlushRoundSettled ==
    /\ ~activation_pending
    /\ (round_connected \/ round_rejected \/ reorg_work > 0)
    /\ committed_height' = tip_height
    /\ reorg_work' = 0
    /\ round_connected' = FALSE
    /\ round_rejected' = FALSE
    /\ ReportTipToShadow
    /\ UNCHANGED <<tip_branch, tip_height, activation_pending, b1_header_failed>>

(* Buggy epilogue: reports the intermediate, lower-work tip in the middle of a
 * reorg, while the shadow still has the old branch as its best. *)
BuggyPrematureFlushRound ==
    /\ BUG_FLUSH_DURING_REORG
    /\ round_connected
    /\ activation_pending
    /\ ReportTipToShadow
    /\ UNCHANGED <<tip_branch, tip_height, committed_height,
                   reorg_work, activation_pending, round_connected, round_rejected,
                   b1_header_failed>>

(* Wire-malleated block B1 fails CheckBlock (stage :check_block):
 * CVE-2012-2459 protection forbids marking its header :failed.
 *
 * This action and the next one are stutters in the fixed model, so they are only
 * enabled at the settled tip A2. In any other state they would hide a deadlock,
 * such as a reorg that never finishes or a round that is never flushed. *)
CheckBlockMalleationOnB1 ==
    /\ Settled
    /\ tip_branch = "A"
    /\ ~b1_header_failed
    /\ b1_header_failed' = BUG_INVALIDATE_ON_CHECK_BLOCK
    /\ UNCHANGED <<tip_branch, tip_height, committed_height,
                   reorg_work, activation_pending, round_connected, round_rejected,
                   shadow_tip_branch, shadow_tip_height, shadow_own>>

(* Duplicate mutated tip, :crash, :local, or :quarantined never reaches the
 * round that is sent to the shadow. *)
NonReportableRejection ==
    /\ Settled
    /\ tip_branch = "A"
    /\ UNCHANGED vars

(* Benign termination: branch B won and its round was flushed. *)
Done ==
    /\ Settled
    /\ tip_branch = "B"
    /\ tip_height = 3
    /\ UNCHANGED vars

Next ==
    \/ StartMultiTurnReorg
    \/ FinishReorgTurn2Success
    \/ FinishReorgTurn2FailRollback
    \/ FlushRoundSettled
    \/ BuggyPrematureFlushRound
    \/ CheckBlockMalleationOnB1
    \/ NonReportableRejection
    \/ Done

Spec == Init /\ [][Next]_vars

(* Invariants *)
OwnTipAgrees ==
    shadow_own = <<shadow_tip_branch, shadow_tip_height>>

CheckBlockNeverInvalidatesHeader ==
    ~b1_header_failed

QuiescentShadowMatchesTip ==
    Settled
        => (shadow_tip_branch = tip_branch
            /\ shadow_tip_height = tip_height
            /\ committed_height = tip_height)

(* Properties *)
(* Only a block whose failure rolled the tip back is reported as rejected. *)
RejectionOnlyWithRollback ==
    [][(round_rejected' /\ ~round_rejected) => tip_branch' # tip_branch]_vars
====
