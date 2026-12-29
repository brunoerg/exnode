import ExnodeFormal.Generated

namespace ExnodeFormal

/-!
Machine-checked proofs over production decision tables exported directly from
compiled Elixir modules via `mix exnode.export_formal_tables`.
-/

-- 1. Store.Guard state-machine invariants

theorem guard_faulted_absorbing (e : GuardEvent) :
    guardTransition .faulted e = .faulted := by
  cases e <;> decide

theorem guard_latch_always_faults (s : GuardState) :
    guardTransition s .latchFault = .faulted := by
  cases s <;> decide

theorem guard_release_iff_clean_closed (s : GuardState) :
    guardReleaseDecision s = .release ↔ s = .cleanClosed := by
  cases s <;> decide

theorem guard_faulted_keeps_faulted :
    guardReleaseDecision .faulted = .keepFaulted := by
  decide

theorem guard_clear_clean_never_marks_clean (s : GuardState) :
    guardTransition s .clearClean ≠ .cleanClosed := by
  cases s <;> decide

theorem guard_mark_clean_from_open :
    guardTransition .guardOpen .markClean = .cleanClosed := by
  decide

-- 2. Store.Snapshot restore decision invariants

theorem snapshot_faulted_refused_without_force
    (l : LockStatus) (df dd fc : Bool) :
    (l = .faulted ∨ df = true) →
    snapshotRestoreDecision l df dd false fc = .refuseFaulted := by
  cases l <;> cases df <;> cases dd <;> cases fc <;> decide

theorem snapshot_all_clean_is_noop (ff : Bool) :
    snapshotRestoreDecision .clean false false ff false = .alreadyClean := by
  cases ff <;> decide

theorem snapshot_clean_canonical_dirty_derived_preserves_canonical (ff : Bool) :
    snapshotRestoreDecision .clean false true ff false = .restoreDerivedOnly := by
  cases ff <;> decide

theorem snapshot_dirty_canonical_restores_canonical (dd ff fc : Bool) :
    snapshotRestoreDecision .dirty false dd ff fc = .restoreCanonical := by
  cases dd <;> cases ff <;> cases fc <;> decide

theorem snapshot_corrupt_lock_restores_canonical (dd ff fc : Bool) :
    snapshotRestoreDecision .corruptLock false dd ff fc = .restoreCanonical := by
  cases dd <;> cases ff <;> cases fc <;> decide

theorem snapshot_force_clean_restores_canonical (l : LockStatus) (dd : Bool) :
    l ≠ .faulted →
    snapshotRestoreDecision l false dd false true = .restoreCanonical := by
  cases l <;> cases dd <;> decide

-- 3. Chain.Outcome consensus, CVE-2012-2459, quarantine, shadow & peer punishment invariants

theorem outcome_check_block_never_invalidates_header (k : OutcomeKind) :
    outcomeHeaderInvalidation .checkBlock k = false := by
  cases k <;> decide

theorem outcome_quarantine_never_invalidates_header
    (s : ValidationStage) (k : OutcomeKind) :
    outcomeQuarantine k = true → outcomeHeaderInvalidation s k = false := by
  cases s <;> cases k <;> decide

theorem outcome_quarantine_never_punishes_peer
    (k : OutcomeKind) (ib vc : Bool) :
    outcomeQuarantine k = true → outcomePeerAction k ib vc = .ignore := by
  cases k <;> cases ib <;> cases vc <;> decide

theorem outcome_quarantined_never_punishes_peer (ib vc : Bool) :
    outcomePeerAction .quarantined ib vc = .ignore := by
  cases ib <;> cases vc <;> decide

theorem outcome_duplicate_never_shadow_reported (k : OutcomeKind) :
    outcomeShadowReportable k true = false := by
  cases k <;> decide

theorem outcome_non_consensus_never_shadow_reported (dup : Bool) :
    outcomeShadowReportable .mutated dup = false ∧
    outcomeShadowReportable .crash dup = false ∧
    outcomeShadowReportable .localError dup = false ∧
    outcomeShadowReportable .quarantined dup = false ∧
    outcomeShadowReportable .cachedInvalid dup = false := by
  cases dup <;> decide

theorem outcome_compact_block_never_punishes_body_failure (ib : Bool) :
    outcomePeerAction .consensus ib true = .ignore ∧
    outcomePeerAction .mutated ib true = .ignore ∧
    outcomePeerAction .cachedInvalid ib true = .ignore := by
  cases ib <;> decide

-- Exact: `.mutated` never invalidates a header (CVE-2012-2459), nor do the
-- transient `.timeFuture` and `.headerLowWork`; `.consensus` always does past
-- CheckBlock.
theorem outcome_header_invalidation_iff (s : ValidationStage) (k : OutcomeKind) :
    outcomeHeaderInvalidation s k = true ↔
    (s ≠ .checkBlock ∧
      (k = .consensus ∨ k = .invalidHeader ∨ k = .invalidPrev ∨ k = .missingPrev)) := by
  cases s <;> cases k <;> decide

-- Exact, so the `outcomeQuarantine k = true → _` theorems above are not vacuous.
theorem outcome_quarantine_iff (k : OutcomeKind) :
    outcomeQuarantine k = true ↔ (k = .crash ∨ k = .localError) := by
  cases k <;> decide

theorem outcome_shadow_reportable_iff (k : OutcomeKind) (dup : Bool) :
    outcomeShadowReportable k dup = true ↔
    (dup = false ∧ (k = .consensus ∨ k = .invalidHeader)) := by
  cases k <;> cases dup <;> decide

theorem outcome_body_failures_punish_non_compact (ib : Bool) :
    outcomePeerAction .consensus ib false = .misbehaving ∧
    outcomePeerAction .mutated ib false = .misbehaving := by
  cases ib <;> decide

theorem outcome_header_failures_always_punish (ib vc : Bool) :
    outcomePeerAction .invalidHeader ib vc = .misbehaving ∧
    outcomePeerAction .invalidPrev ib vc = .misbehaving ∧
    outcomePeerAction .missingPrev ib vc = .misbehaving := by
  cases ib <;> cases vc <;> decide

theorem outcome_transient_header_never_punishes (ib vc : Bool) :
    outcomePeerAction .timeFuture ib vc = .ignore ∧
    outcomePeerAction .headerLowWork ib vc = .ignore := by
  cases ib <;> cases vc <;> decide

-- 4. Mempool.Accept ATMPArgs / mode_policy invariants (Bitcoin Core v32.1 parity)

theorem mempool_package_feerates_implies_package_and_no_sibling_eviction (m : MempoolMode) :
    (mempoolModePolicy m).packageFeerates = true →
    (mempoolModePolicy m).packageSubmission = true ∧
    (mempoolModePolicy m).allowSiblingEviction = false := by
  cases m <;> decide

theorem mempool_only_reorg_bypasses_limits (m : MempoolMode) :
    (mempoolModePolicy m).bypassLimits = true ↔ m = .reorgReadd := by
  cases m <;> decide

theorem mempool_test_accept_never_bypasses_limits (m : MempoolMode) :
    (mempoolModePolicy m).testAccept = true →
    (mempoolModePolicy m).bypassLimits = false := by
  cases m <;> decide

theorem mempool_test_accept_iff (m : MempoolMode) :
    (mempoolModePolicy m).testAccept = true ↔ (m = .testSingle ∨ m = .packageTest) := by
  cases m <;> decide

theorem mempool_package_test_disallows_replacement :
    (mempoolModePolicy .packageTest).allowReplacement = false := by
  decide

-- 5. P2P.BlockDownload stall_decision invariants

theorem stall_decision_never_marks_self
    (picked win idle : Bool) (wf : WaitingFor) :
    blockDownloadStallDecision picked win idle wf ≠ .markSelf := by
  cases picked <;> cases win <;> cases idle <;> cases wf <;> decide

theorem stall_decision_mark_other_exact_conditions
    (picked win idle : Bool) (wf : WaitingFor) :
    blockDownloadStallDecision picked win idle wf = .markOther ↔
    (picked = false ∧ win = true ∧ idle = true ∧ wf = .otherPeer) := by
  cases picked <;> cases win <;> cases idle <;> cases wf <;> decide

-- 6. ChainParams buried softfork height monotonicity

theorem softfork_heights_monotonic_core (n : Network) :
    (buriedSoftforkHeights n).bip34 ≤ (buriedSoftforkHeights n).bip66 ∧
    (buriedSoftforkHeights n).bip66 ≤ (buriedSoftforkHeights n).bip65 ∧
    (buriedSoftforkHeights n).bip65 ≤ (buriedSoftforkHeights n).csv := by
  cases n <;> decide

theorem softfork_segwit_not_before_csv_on_live_networks (n : Network) :
    n ≠ .regtest →
    (buriedSoftforkHeights n).csv ≤ (buriedSoftforkHeights n).segwit := by
  cases n <;> decide

end ExnodeFormal
