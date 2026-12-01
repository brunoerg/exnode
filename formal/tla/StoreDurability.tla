---- MODULE StoreDurability ----
(*
 * Models:
 *   lib/exnode/store/guard.ex (transition/2, release_decision/1, latch_fault/4, release_clean!/1)
 *   lib/exnode/node/runtime.ex (open_stores!/3, terminate/2)
 *   lib/exnode/store/snapshot.ex (restore_decision/5, rotate_checkpoint!/3, restore_derived!/4)
 *
 * Verifies fail-stop flush.lock monotonicity, absorbing fault latches,
 * independent canonical/derived fault isolation, boot_open gating across
 * transient Runtime restarts, rotated snapshot availability, and
 * canonical-behind-derived reconciliation during restore.
 *)
EXTENDS Naturals

CONSTANTS
    BUG_ALLOW_REOPEN_CLEAN_RELEASE,
    BUG_SKIP_DERIVED_RECONCILE

VARIABLES
    canon_guard,
    canon_disk,
    derived_guard,
    derived_disk,
    boot_open,
    canon_tip,
    derived_tip,
    snap_primary,
    snap_secondary,
    dirty_released_bug

vars == <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
          canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

GuardStates == {"absent", "open", "clean_closed", "faulted"}
DiskStates  == {"clean", "dirty", "faulted"}

TypeOK ==
    /\ canon_guard \in GuardStates
    /\ canon_disk \in DiskStates
    /\ derived_guard \in GuardStates
    /\ derived_disk \in DiskStates
    /\ boot_open \in BOOLEAN
    /\ canon_tip \in 0..2
    /\ derived_tip \in 0..2
    /\ snap_primary \in 0..2
    /\ snap_secondary \in 0..2
    /\ dirty_released_bug \in BOOLEAN

Init ==
    /\ canon_guard = "absent"
    /\ canon_disk = "clean"
    /\ derived_guard = "absent"
    /\ derived_disk = "clean"
    /\ boot_open = TRUE
    /\ canon_tip = 0
    /\ derived_tip = 0
    /\ snap_primary = 0
    /\ snap_secondary = 0
    /\ dirty_released_bug = FALSE

(* Clean initial boot opens both canonical and derived stores. *)
BootOpenBoth ==
    /\ canon_guard = "absent"
    /\ derived_guard = "absent"
    /\ canon_disk = "clean"
    /\ derived_disk = "clean"
    /\ canon_guard' = "open"
    /\ canon_disk' = "dirty"
    /\ derived_guard' = "open"
    /\ derived_disk' = "dirty"
    /\ boot_open' = FALSE
    /\ UNCHANGED <<canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Initial boot where canonical opens clean, then derived fails because dirty:
 * boot_open = TRUE allows releasing the untouched canonical guard cleanly. *)
BootOpenDerivedFails ==
    /\ canon_guard = "absent"
    /\ derived_guard = "absent"
    /\ canon_disk = "clean"
    /\ derived_disk # "clean"
    /\ boot_open = TRUE
    /\ UNCHANGED vars

(* Transient Node.Runtime restart after node already ran (boot_open = FALSE)
 * when canonical flush.lock is dirty: must NEVER delete dirty flush.lock. *)
TransientRestartDirtyCanonical ==
    /\ canon_guard = "absent"
    /\ derived_guard = "absent"
    /\ canon_disk = "dirty"
    /\ boot_open = FALSE
    /\ IF BUG_ALLOW_REOPEN_CLEAN_RELEASE
       THEN /\ canon_disk' = "clean"
            /\ dirty_released_bug' = TRUE
            /\ UNCHANGED <<canon_guard, derived_guard, derived_disk, boot_open,
                           canon_tip, derived_tip, snap_primary, snap_secondary>>
       ELSE UNCHANGED vars

(* Canonical chain commits a new block without taking a snapshot yet. *)
AdvanceCanonical ==
    /\ canon_guard = "open"
    /\ canon_tip < 2
    /\ canon_tip' = canon_tip + 1
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Canonical quiescent snapshot rotation: staging -> primary -> secondary. *)
TakeCanonicalSnapshot ==
    /\ canon_guard = "open"
    /\ snap_primary < canon_tip
    /\ snap_secondary' = snap_primary
    /\ snap_primary' = canon_tip
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip, dirty_released_bug>>

(* Derived index follower catches up to canonical tip. *)
AdvanceDerived ==
    /\ derived_guard = "open"
    /\ derived_tip < canon_tip
    /\ derived_tip' = derived_tip + 1
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Guard.transition(_, :latch_fault) -> :faulted (absorbing). *)
LatchCanonicalFault ==
    /\ canon_guard \in {"open", "clean_closed"}
    /\ canon_guard' = "faulted"
    /\ canon_disk' = "faulted"
    /\ UNCHANGED <<derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Derived fault latches ONLY derived guard; healthy canonical store is untouched. *)
LatchDerivedFault ==
    /\ derived_guard \in {"open", "clean_closed"}
    /\ derived_guard' = "faulted"
    /\ derived_disk' = "faulted"
    /\ UNCHANGED <<canon_guard, canon_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Guard.transition(:open, :mark_clean) -> :clean_closed (no-op if :faulted). *)
MarkCanonicalClean ==
    /\ canon_guard = "open"
    /\ canon_guard' = "clean_closed"
    /\ UNCHANGED <<canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

MarkDerivedClean ==
    /\ derived_guard = "open"
    /\ derived_guard' = "clean_closed"
    /\ UNCHANGED <<canon_guard, canon_disk, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Derived store closes cleanly while canonical stays open (e.g. index stopped or restarted). *)
CloseDerivedOnly ==
    /\ derived_guard = "clean_closed"
    /\ derived_guard' = "absent"
    /\ derived_disk' = "clean"
    /\ UNCHANGED <<canon_guard, canon_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Orderly Runtime.terminate: releases each guard independently per release_decision/1. *)
ShutdownClose ==
    /\ (canon_guard # "absent" \/ derived_guard # "absent")
    /\ canon_disk' = IF canon_guard = "clean_closed" THEN "clean" ELSE canon_disk
    /\ derived_disk' = IF derived_guard = "clean_closed" THEN "clean" ELSE derived_disk
    /\ canon_guard' = "absent"
    /\ derived_guard' = "absent"
    /\ UNCHANGED <<boot_open, canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Crash / SIGKILL: in-memory guards vanish; disk locks remain dirty/faulted. *)
CrashUnclean ==
    /\ (canon_guard # "absent" \/ derived_guard # "absent")
    /\ canon_guard' = "absent"
    /\ derived_guard' = "absent"
    /\ UNCHANGED <<canon_disk, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary, dirty_released_bug>>

(* Offline Snapshot.restore!/2 governed by restore_decision/5. *)
RestoreFromSnapshot(force_fault) ==
    /\ canon_guard = "absent"
    /\ derived_guard = "absent"
    /\ (canon_disk # "clean" \/ derived_disk # "clean")
    /\ ((canon_disk # "faulted" /\ derived_disk # "faulted") \/ force_fault)
    /\ IF canon_disk # "clean"
       THEN /\ canon_tip' = snap_primary
            /\ canon_disk' = "clean"
            /\ derived_disk' = "clean"
            /\ boot_open' = TRUE
            /\ derived_tip' =
                 IF derived_disk = "clean"
                 THEN IF BUG_SKIP_DERIVED_RECONCILE
                      THEN derived_tip
                      ELSE IF derived_tip > snap_primary THEN 0 ELSE derived_tip
                 ELSE 0
            /\ UNCHANGED <<canon_guard, derived_guard, snap_primary, snap_secondary, dirty_released_bug>>
       ELSE /\ derived_disk' = "clean"
            /\ derived_tip' = 0
            /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, boot_open,
                           canon_tip, snap_primary, snap_secondary, dirty_released_bug>>

Next ==
    \/ BootOpenBoth
    \/ BootOpenDerivedFails
    \/ TransientRestartDirtyCanonical
    \/ AdvanceCanonical
    \/ TakeCanonicalSnapshot
    \/ AdvanceDerived
    \/ LatchCanonicalFault
    \/ LatchDerivedFault
    \/ MarkCanonicalClean
    \/ MarkDerivedClean
    \/ CloseDerivedOnly
    \/ ShutdownClose
    \/ CrashUnclean
    \/ RestoreFromSnapshot(FALSE)
    \/ RestoreFromSnapshot(TRUE)

Spec == Init /\ [][Next]_vars

(* Invariants *)
FaultIsAbsorbing ==
    /\ (canon_guard = "faulted" => canon_disk = "faulted")
    /\ (derived_guard = "faulted" => derived_disk = "faulted")

NoDirtyLockDeletedWithoutCleanClose ==
    ~dirty_released_bug

DerivedNeverAheadAfterRestore ==
    (canon_guard = "absent" /\ derived_guard = "absent"
     /\ canon_disk = "clean" /\ derived_disk = "clean")
        => derived_tip <= canon_tip

AtLeastOneValidSnapshot ==
    snap_primary <= canon_tip \/ snap_secondary <= canon_tip
====
