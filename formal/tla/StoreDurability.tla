---- MODULE StoreDurability ----
(*
 * Models:
 *   lib/exnode/store/guard.ex (transition/2, release_decision/1, latch_fault/4, release_clean!/1)
 *   lib/exnode/node.ex (acquire_derived_guard!/3)
 *   lib/exnode/node/runtime.ex (open_stores!/3, terminate/2)
 *   lib/exnode/store/snapshot.ex (restore_decision/5, rotate_checkpoint!/3, restore_derived!/2)
 *
 * Verifies fail-stop flush.lock monotonicity, absorbing fault latches,
 * independent canonical/derived fault isolation, boot_open gating across
 * transient Runtime restarts, rotated snapshot availability, and
 * canonical-behind-derived reconciliation during restore.
 *
 * `boot_open` is the flag Exnode.Node creates for each node start. It is TRUE
 * until the stores were opened once, so a stopped node always has boot_open =
 * TRUE. FALSE with both guards absent means that Node.Runtime crashed in a node
 * that still runs. That node still holds the OS locks, so no restore can run.
 *
 * Simplifications: derived stores have no snapshots here, so restoring one means
 * wiping it (derived_tip = 0). In the code it may also return to the tip of a
 * derived snapshot that is consistent with the canonical store. Damaged snapshots
 * and the fallback to `secondary` and `staging` are modeled in StoreRotation.tla.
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
    snap_secondary

vars == <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
          canon_tip, derived_tip, snap_primary, snap_secondary>>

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
    /\ UNCHANGED <<canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Node start where canonical is acquired, then derived fails because it is dirty:
 * no writer has started yet (boot_open = TRUE), so the untouched canonical guard
 * is released cleanly again and nothing changes on disk. *)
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
            /\ UNCHANGED <<canon_guard, derived_guard, derived_disk, boot_open,
                           canon_tip, derived_tip, snap_primary, snap_secondary>>
       ELSE UNCHANGED vars

(* Canonical chain commits a new block without taking a snapshot yet. *)
AdvanceCanonical ==
    /\ canon_guard = "open"
    /\ canon_tip < 2
    /\ canon_tip' = canon_tip + 1
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   derived_tip, snap_primary, snap_secondary>>

(* Canonical quiescent snapshot rotation: staging -> primary -> secondary. *)
TakeCanonicalSnapshot ==
    /\ canon_guard = "open"
    /\ snap_primary < canon_tip
    /\ snap_secondary' = snap_primary
    /\ snap_primary' = canon_tip
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip>>

(* Derived index follower catches up to canonical tip. *)
AdvanceDerived ==
    /\ derived_guard = "open"
    /\ derived_tip < canon_tip
    /\ derived_tip' = derived_tip + 1
    /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, snap_primary, snap_secondary>>

(* Guard.transition(_, :latch_fault) -> :faulted (absorbing). *)
LatchCanonicalFault ==
    /\ canon_guard \in {"open", "clean_closed"}
    /\ canon_guard' = "faulted"
    /\ canon_disk' = "faulted"
    /\ UNCHANGED <<derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Derived fault latches ONLY derived guard; healthy canonical store is untouched. *)
LatchDerivedFault ==
    /\ derived_guard \in {"open", "clean_closed"}
    /\ derived_guard' = "faulted"
    /\ derived_disk' = "faulted"
    /\ UNCHANGED <<canon_guard, canon_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Guard.transition(:open, :mark_clean) -> :clean_closed (no-op if :faulted). *)
MarkCanonicalClean ==
    /\ canon_guard = "open"
    /\ canon_guard' = "clean_closed"
    /\ UNCHANGED <<canon_disk, derived_guard, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

MarkDerivedClean ==
    /\ derived_guard = "open"
    /\ derived_guard' = "clean_closed"
    /\ UNCHANGED <<canon_guard, canon_disk, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Derived store closes cleanly while canonical stays open (e.g. index stopped or restarted). *)
CloseDerivedOnly ==
    /\ derived_guard = "clean_closed"
    /\ derived_guard' = "absent"
    /\ derived_disk' = "clean"
    /\ UNCHANGED <<canon_guard, canon_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* The node process still runs, though its Runtime may have crashed. *)
NodeRunning == canon_guard # "absent" \/ derived_guard # "absent" \/ ~boot_open

(* Node stop with an orderly Runtime.terminate: releases each guard independently
 * per release_decision/1. The next node start gets a new boot_open flag. *)
ShutdownClose ==
    /\ NodeRunning
    /\ canon_disk' = IF canon_guard = "clean_closed" THEN "clean" ELSE canon_disk
    /\ derived_disk' = IF derived_guard = "clean_closed" THEN "clean" ELSE derived_disk
    /\ canon_guard' = "absent"
    /\ derived_guard' = "absent"
    /\ boot_open' = TRUE
    /\ UNCHANGED <<canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Crash / SIGKILL: in-memory guards vanish; disk locks remain dirty/faulted. *)
CrashUnclean ==
    /\ NodeRunning
    /\ canon_guard' = "absent"
    /\ derived_guard' = "absent"
    /\ boot_open' = TRUE
    /\ UNCHANGED <<canon_disk, derived_disk,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Only Node.Runtime crashes: the node, and with it boot_open = FALSE, survives. *)
TransientRuntimeCrash ==
    /\ (canon_guard # "absent" \/ derived_guard # "absent")
    /\ boot_open = FALSE
    /\ canon_guard' = "absent"
    /\ derived_guard' = "absent"
    /\ UNCHANGED <<canon_disk, derived_disk, boot_open,
                   canon_tip, derived_tip, snap_primary, snap_secondary>>

(* Offline Snapshot.restore!/2 governed by restore_decision/5. *)
RestoreFromSnapshot(force_fault) ==
    /\ ~NodeRunning
    /\ (canon_disk # "clean" \/ derived_disk # "clean")
    /\ ((canon_disk # "faulted" /\ derived_disk # "faulted") \/ force_fault)
    /\ IF canon_disk # "clean"
       THEN /\ canon_tip' = snap_primary
            /\ canon_disk' = "clean"
            /\ derived_disk' = "clean"
            /\ derived_tip' =
                 IF derived_disk = "clean"
                 THEN IF BUG_SKIP_DERIVED_RECONCILE
                      THEN derived_tip
                      ELSE IF derived_tip > snap_primary THEN 0 ELSE derived_tip
                 ELSE 0
            /\ UNCHANGED <<canon_guard, derived_guard, boot_open, snap_primary, snap_secondary>>
       ELSE /\ derived_disk' = "clean"
            /\ derived_tip' = 0
            /\ UNCHANGED <<canon_guard, canon_disk, derived_guard, boot_open,
                           canon_tip, snap_primary, snap_secondary>>

(* Benign termination: cleanly stopped with both stores at the last tip. *)
Done ==
    /\ ~NodeRunning
    /\ canon_disk = "clean"
    /\ derived_disk = "clean"
    /\ canon_tip = 2
    /\ derived_tip = 2
    /\ UNCHANGED vars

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
    \/ TransientRuntimeCrash
    \/ RestoreFromSnapshot(FALSE)
    \/ RestoreFromSnapshot(TRUE)
    \/ Done

Spec == Init /\ [][Next]_vars

(* Invariants *)
FaultIsAbsorbing ==
    /\ (canon_guard = "faulted" => canon_disk = "faulted")
    /\ (derived_guard = "faulted" => derived_disk = "faulted")

DerivedNeverAheadAfterRestore ==
    (canon_guard = "absent" /\ derived_guard = "absent"
     /\ canon_disk = "clean" /\ derived_disk = "clean")
        => derived_tip <= canon_tip

AtLeastOneValidSnapshot ==
    snap_primary <= canon_tip \/ snap_secondary <= canon_tip

(* Properties *)
(* A dirty flush.lock is only removed by a clean close or by a restore. *)
DirtyNeverSilentlyClean ==
    [][/\ (canon_disk = "dirty" /\ canon_disk' = "clean")
            => (canon_guard = "clean_closed"
                \/ (canon_guard = "absent" /\ canon_tip' = snap_primary))
       /\ (derived_disk = "dirty" /\ derived_disk' = "clean")
            => (derived_guard = "clean_closed"
                \/ (derived_guard = "absent" /\ derived_tip' = 0))]_vars

(* Guard.transition/2: no event leaves :faulted, only the guard's process ends. *)
FaultAbsorbs ==
    [][/\ canon_guard = "faulted" => canon_guard' \in {"faulted", "absent"}
       /\ derived_guard = "faulted" => derived_guard' \in {"faulted", "absent"}]_vars
====
