---- MODULE StoreRotation ----
(*
 * Models:
 *   lib/exnode/store/snapshot.ex (rotate_checkpoint!/3, latest_verified_canonical!/1, damaged?/2)
 *   lib/exnode/store/snapshot.ex (do_restore!/4, retire_rejected_slots!/4, replace_db_from_snapshot!/4, promote_staging!/3)
 *   lib/exnode/store/guard.ex (acquire!/2, acquire_os_lock!/2, ensure_restore_lock!/2)
 *
 * Non-atomic rotation of the canonical snapshots and offline canonical restore,
 * one durable filesystem step per action, with a crash possible between any two.
 * Verifies that
 *   - rotation keeps `secondary` when `primary` is missing (FIX_ROTATION),
 *   - a complete `staging` checkpoint is restored if no rotated slot is usable,
 *     and becomes `primary` before staging is cleaned (FIX_STAGING_RESCUE),
 *   - a forced restore of a clean store writes flush.lock first (FIX_FORCE_LOCK),
 *   - a damaged slot falls back to the next one (FIX_SECONDARY_FALLBACK).
 *
 * Slots, `live` (index/) and `segs` (archive segments) hold a tip, 0 = absent.
 * A slot is `corrupt` if its sentinel is valid, but its DB or metadata is damaged.
 *
 * Two failures stop a restore and never fall back to an older slot. Nothing has
 * been changed at that point:
 *   - "segment_failed": Segments.verify_committed_dir!/4 found missing or short
 *     segments. That is archive corruption, not a problem of the slot.
 *   - "unavailable": reading a slot failed without proof that it is damaged, e.g.
 *     with an I/O error (damaged?/2 is false).
 *
 * The OS lock of the store excludes a restore while a node is running, so both
 * require ~up /\ pc = "idle" to start. Derived stores are not modeled: they are
 * restored from `primary` or `secondary` only, and otherwise wiped.
 *)
EXTENDS Naturals

CONSTANTS
    MaxTip,
    MaxCrash,
    ALLOW_FORCE_CLEAN,
    FIX_ROTATION,
    FIX_STAGING_RESCUE,
    FIX_FORCE_LOCK,
    FIX_SECONDARY_FALLBACK

VARIABLES
    up,
    lock,
    live,
    segs,
    prim,
    sec,
    stag,
    pc,
    src,
    crashes,
    snapped,
    lostBoot,
    corrupt,
    faults,
    last_restore

vars == <<up, lock, live, segs, prim, sec, stag, pc, src, crashes, snapped,
          lostBoot, corrupt, faults, last_restore>>

Tips      == 0..MaxTip
MaxFaults == 2
Slots     == {"primary", "secondary", "staging"}

RotationPCs == {"r_ckpt", "r_rmsec", "r_mvprim", "r_mvstag"}
RestorePCs  == {"s_retire", "s_mvlive", "s_mvnew", "s_trunc", "s_promote", "s_clean", "s_unlock"}

TypeOK ==
    /\ up \in BOOLEAN
    /\ lock \in {"clean", "dirty"}
    /\ live \in Tips
    /\ segs \in Tips
    /\ prim \in Tips
    /\ sec \in Tips
    /\ stag \in Tips
    /\ pc \in {"idle"} \cup RotationPCs \cup RestorePCs
    /\ src \in Tips
    /\ crashes \in 0..MaxCrash
    /\ snapped \in BOOLEAN
    /\ lostBoot \in BOOLEAN
    /\ corrupt \in [Slots -> BOOLEAN]
    /\ faults \in 0..MaxFaults
    /\ last_restore \in
        [taken: BOOLEAN, outcome: {"ok", "failed", "segment_failed", "unavailable"},
         chosen: Slots \cup {"none"}, value: Tips,
         prim: Tips, sec: Tips, primCorrupt: BOOLEAN, secCorrupt: BOOLEAN]

Init ==
    /\ up = FALSE
    /\ lock = "clean"
    /\ live = 1
    /\ segs = 1
    /\ prim = 0
    /\ sec = 0
    /\ stag = 0
    /\ pc = "idle"
    /\ src = 0
    /\ crashes = 0
    /\ snapped = FALSE
    /\ lostBoot = FALSE
    /\ corrupt = [s \in Slots |-> FALSE]
    /\ faults = 0
    /\ last_restore = [taken |-> FALSE, outcome |-> "failed", chosen |-> "none", value |-> 0,
                       prim |-> 0, sec |-> 0, primCorrupt |-> FALSE, secCorrupt |-> FALSE]

SlotVal(s) == CASE s = "primary"   -> prim
                [] s = "secondary" -> sec
                [] s = "staging"   -> stag

Usable(s) ==
    /\ SlotVal(s) # 0
    /\ ~corrupt[s]
    /\ (s = "staging" => FIX_STAGING_RESCUE)

(* latest_verified_canonical!/1. The old code took the first slot with a valid
 * sentinel, and failed if its DB was bad. *)
Selected ==
    IF FIX_SECONDARY_FALLBACK
    THEN IF Usable("primary") THEN "primary"
         ELSE IF Usable("secondary") THEN "secondary"
         ELSE IF Usable("staging") THEN "staging"
         ELSE "none"
    ELSE IF prim # 0 THEN (IF Usable("primary") THEN "primary" ELSE "none")
         ELSE IF sec # 0 THEN (IF Usable("secondary") THEN "secondary" ELSE "none")
         ELSE IF Usable("staging") THEN "staging"
         ELSE "none"

(* The segment check always fails if the segments end before the slot's tip. *)
Restorable == IF Selected = "none" THEN FALSE ELSE SlotVal(Selected) <= segs

(* ---- running node ---- *)

(* Without index/ (live = 0), KV.open creates an empty DB and the chain restarts
 * from genesis. With segments longer than index/ records, opening fails. *)
Boot ==
    /\ ~up
    /\ pc = "idle"
    /\ lock = "clean"
    /\ (live = 0 \/ live = segs)
    /\ up' = TRUE
    /\ lock' = "dirty"
    /\ lostBoot' = (lostBoot \/ live = 0)
    /\ UNCHANGED <<live, segs, prim, sec, stag, pc, src, crashes, snapped,
                   corrupt, faults, last_restore>>

Commit ==
    /\ up
    /\ pc = "idle"
    /\ live > 0
    /\ live < MaxTip
    /\ live' = live + 1
    /\ segs' = live + 1
    /\ UNCHANGED <<up, lock, prim, sec, stag, pc, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

CloseClean ==
    /\ up
    /\ pc = "idle"
    /\ up' = FALSE
    /\ lock' = "clean"
    /\ UNCHANGED <<live, segs, prim, sec, stag, pc, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

(* ---- rotate_checkpoint!/3 ---- *)

(* Clears a leftover staging. *)
Rotate ==
    /\ up
    /\ pc = "idle"
    /\ live > 0
    /\ prim # live
    /\ pc' = "r_ckpt"
    /\ stag' = 0
    /\ corrupt' = [corrupt EXCEPT !["staging"] = FALSE]
    /\ UNCHANGED <<up, lock, live, segs, prim, sec, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

(* The checkpoint is complete once its sentinel is durable. *)
RCkpt ==
    /\ pc = "r_ckpt"
    /\ stag' = live
    /\ pc' = "r_rmsec"
    /\ UNCHANGED <<up, lock, live, segs, prim, sec, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

RRmSec ==
    /\ pc = "r_rmsec"
    /\ pc' = "r_mvprim"
    /\ IF FIX_ROTATION /\ prim = 0
       THEN UNCHANGED <<sec, corrupt>>
       ELSE /\ sec' = 0
            /\ corrupt' = [corrupt EXCEPT !["secondary"] = FALSE]
    /\ UNCHANGED <<up, lock, live, segs, prim, stag, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

RMvPrim ==
    /\ pc = "r_mvprim"
    /\ pc' = "r_mvstag"
    /\ IF prim # 0
       THEN /\ sec' = prim
            /\ prim' = 0
            /\ corrupt' = [corrupt EXCEPT !["secondary"] = corrupt["primary"],
                                          !["primary"] = FALSE]
       ELSE UNCHANGED <<prim, sec, corrupt>>
    /\ UNCHANGED <<up, lock, live, segs, stag, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

RMvStag ==
    /\ pc = "r_mvstag"
    /\ pc' = "idle"
    /\ prim' = stag
    /\ stag' = 0
    /\ snapped' = TRUE
    /\ corrupt' = [corrupt EXCEPT !["primary"] = corrupt["staging"],
                                  !["staging"] = FALSE]
    /\ UNCHANGED <<up, lock, live, segs, sec, src, crashes, lostBoot, faults, last_restore>>

(* ---- do_restore!/4 ---- *)

Attempt(outcome, chosen, value) ==
    [taken |-> TRUE, outcome |-> outcome, chosen |-> chosen, value |-> value,
     prim |-> prim, sec |-> sec,
     primCorrupt |-> corrupt["primary"], secCorrupt |-> corrupt["secondary"]]

RestoreAllowed ==
    /\ ~up
    /\ pc = "idle"
    /\ (lock = "dirty" \/ ALLOW_FORCE_CLEAN)

(* A slot and the segments passed all checks: flush.lock is made durable. *)
RestoreStart ==
    /\ RestoreAllowed
    /\ Restorable
    /\ src' = SlotVal(Selected)
    /\ lock' = IF FIX_FORCE_LOCK THEN "dirty" ELSE lock
    /\ pc' = "s_retire"
    /\ last_restore' = Attempt("ok", Selected, SlotVal(Selected))
    /\ UNCHANGED <<up, live, segs, prim, sec, stag, crashes, snapped, lostBoot,
                   corrupt, faults>>

(* The restore stops before it changes anything. A failure identical to the
 * previous attempt is not repeated. *)
RestoreFail ==
    /\ RestoreAllowed
    /\ \/ /\ Selected = "none"
          /\ last_restore' = Attempt("failed", "none", 0)
       \/ /\ Selected # "none"
          /\ last_restore' = Attempt("segment_failed", "none", 0)
       \/ /\ \E s \in Slots : SlotVal(s) # 0
          /\ last_restore' = Attempt("unavailable", "none", 0)
    /\ last_restore' # last_restore
    /\ UNCHANGED <<up, lock, live, segs, prim, sec, stag, pc, src, crashes, snapped,
                   lostBoot, corrupt, faults>>

(* retire_rejected_slots!/4: removes the damaged slots preferred over the chosen
 * one, one per step, before anything is truncated. *)
SRetire ==
    /\ pc = "s_retire"
    /\ IF prim # 0 /\ last_restore.chosen # "primary"
       THEN /\ prim' = 0
            /\ corrupt' = [corrupt EXCEPT !["primary"] = FALSE]
            /\ UNCHANGED <<sec, pc>>
       ELSE IF sec # 0 /\ last_restore.chosen = "staging"
       THEN /\ sec' = 0
            /\ corrupt' = [corrupt EXCEPT !["secondary"] = FALSE]
            /\ UNCHANGED <<prim, pc>>
       ELSE /\ pc' = "s_mvlive"
            /\ UNCHANGED <<prim, sec, corrupt>>
    /\ UNCHANGED <<up, lock, live, segs, stag, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

(* replace_db_from_snapshot!/4: index/ -> index.old, then index.restore -> index/. *)
SMvLive ==
    /\ pc = "s_mvlive"
    /\ live' = 0
    /\ pc' = "s_mvnew"
    /\ UNCHANGED <<up, lock, segs, prim, sec, stag, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

SMvNew ==
    /\ pc = "s_mvnew"
    /\ live' = src
    /\ pc' = "s_trunc"
    /\ UNCHANGED <<up, lock, segs, prim, sec, stag, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

STrunc ==
    /\ pc = "s_trunc"
    /\ segs' = src
    /\ pc' = "s_promote"
    /\ UNCHANGED <<up, lock, live, prim, sec, stag, src, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

(* promote_staging!/3: the rescued staging becomes primary. *)
SPromote ==
    /\ pc = "s_promote"
    /\ pc' = "s_clean"
    /\ IF last_restore.chosen = "staging"
       THEN /\ prim' = stag
            /\ stag' = 0
            /\ corrupt' = [corrupt EXCEPT !["primary"] = corrupt["staging"],
                                          !["staging"] = FALSE]
       ELSE UNCHANGED <<prim, stag, corrupt>>
    /\ UNCHANGED <<up, lock, live, segs, sec, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

SClean ==
    /\ pc = "s_clean"
    /\ stag' = 0
    /\ corrupt' = [corrupt EXCEPT !["staging"] = FALSE]
    /\ pc' = "s_unlock"
    /\ UNCHANGED <<up, lock, live, segs, prim, sec, src, crashes, snapped, lostBoot,
                   faults, last_restore>>

SUnlock ==
    /\ pc = "s_unlock"
    /\ lock' = "clean"
    /\ pc' = "idle"
    /\ src' = 0
    /\ UNCHANGED <<up, live, segs, prim, sec, stag, crashes, snapped, lostBoot,
                   corrupt, faults, last_restore>>

(* ---- faults ---- *)

Crash ==
    /\ (up \/ pc # "idle")
    /\ crashes < MaxCrash
    /\ crashes' = crashes + 1
    /\ up' = FALSE
    /\ pc' = "idle"
    /\ src' = 0
    /\ UNCHANGED <<lock, live, segs, prim, sec, stag, snapped, lostBoot,
                   corrupt, faults, last_restore>>

Corrupt(s) ==
    /\ ~up
    /\ pc = "idle"
    /\ faults < MaxFaults
    /\ SlotVal(s) # 0
    /\ ~corrupt[s]
    /\ corrupt' = [corrupt EXCEPT ![s] = TRUE]
    /\ faults' = faults + 1
    /\ UNCHANGED <<up, lock, live, segs, prim, sec, stag, pc, src, crashes, snapped,
                   lostBoot, last_restore>>

(* Benign termination: a dirty store that no snapshot can restore needs a resync. *)
Done ==
    /\ ~up
    /\ pc = "idle"
    /\ lock = "dirty"
    /\ ~Restorable
    /\ UNCHANGED vars

Next ==
    \/ Boot
    \/ Commit
    \/ CloseClean
    \/ Rotate
    \/ RCkpt
    \/ RRmSec
    \/ RMvPrim
    \/ RMvStag
    \/ RestoreStart
    \/ RestoreFail
    \/ SRetire
    \/ SMvLive
    \/ SMvNew
    \/ STrunc
    \/ SPromote
    \/ SClean
    \/ SUnlock
    \/ Crash
    \/ \E s \in Slots : Corrupt(s)
    \/ Done

Spec == Init /\ [][Next]_vars

(* Some slot exists that a restore may start from. Whether it is corrupt does not
 * matter here: injected corruption is additional damage. *)
SnapshotOnDisk == prim # 0 \/ sec # 0 \/ (FIX_STAGING_RESCUE /\ stag # 0)

(* Invariants *)
(* Item 2 of the Exnode.Store.Snapshot moduledoc. *)
SnapshotAlwaysAvailable == snapped => SnapshotOnDisk

(* There is never a dirty store with nothing to restore. *)
NeverStranded ==
    (~up /\ pc = "idle" /\ lock = "dirty" /\ snapped) => SnapshotOnDisk

NoBootOnMissingIndex == ~lostBoot

SnapshotNeverAheadOfSegments ==
    /\ (prim # 0 => prim <= segs)
    /\ (sec # 0 => sec <= segs)

(* With a damaged primary and a good secondary, a restore starts from secondary,
 * unless one of the two failures that stop every restore occurs. *)
SecondaryFallbackRecovers ==
    (/\ last_restore.taken
     /\ last_restore.prim # 0
     /\ last_restore.primCorrupt
     /\ last_restore.sec # 0
     /\ ~last_restore.secCorrupt
     /\ last_restore.outcome \notin {"segment_failed", "unavailable"})
    => /\ last_restore.outcome = "ok"
       /\ last_restore.chosen = "secondary"
       /\ last_restore.value = last_restore.sec

(* Every good slot, also a staging checkpoint that was never rotated, is found if
 * the slots preferred over it are missing or damaged. *)
GoodSnapshotIsSelected ==
    (\E s \in Slots : SlotVal(s) # 0 /\ ~corrupt[s]) => Selected # "none"

(* A restore only skips a slot that is missing or proven to be damaged. *)
FallbackOnlyPastDamage ==
    /\ last_restore.chosen \in {"secondary", "staging"}
        => (last_restore.prim = 0 \/ last_restore.primCorrupt)
    /\ last_restore.chosen = "staging"
        => (last_restore.sec = 0 \/ last_restore.secCorrupt)

(* Properties *)
(* Rotation itself never relies on staging: primary or secondary remains. *)
RotationKeepsRotatedSlot ==
    [][(pc \in RotationPCs /\ (prim # 0 \/ sec # 0)) => (prim' # 0 \/ sec' # 0)]_vars

SegmentFailureStopsRestore ==
    [][(last_restore' # last_restore /\ last_restore'.outcome = "segment_failed")
        => UNCHANGED <<prim, sec, stag, live, segs, lock, pc, src>>]_vars

UnavailableStopsRestore ==
    [][(last_restore' # last_restore /\ last_restore'.outcome = "unavailable")
        => UNCHANGED <<prim, sec, stag, live, segs, lock, pc, src>>]_vars
====
