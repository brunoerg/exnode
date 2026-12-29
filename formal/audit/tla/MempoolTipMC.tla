---- MODULE MempoolTipMC ----
(* H5: empty-pool admission lets tip_hash jump ahead of queued :mempool_update messages.
 * Code: mempool.ex tip_behind_chain?/2, spawn_verify_job/5, finish_accept/3, apply_update/3. *)
EXTENDS Naturals, Sequences
CONSTANTS MaxTip, Txs, MONOTONIC_FIX
VARIABLES chain, mp, q, tx, jt, pooled
vars == <<chain, mp, q, tx, jt, pooled>>
Pool == {t \in Txs : tx[t] = "pool"}
TypeOK == /\ chain \in 1..MaxTip /\ mp \in 1..MaxTip /\ q \in Seq(1..MaxTip)
          /\ tx \in [Txs -> {"none", "job", "pool", "rejected"}] /\ jt \in [Txs -> 0..MaxTip] /\ pooled \in [Txs -> 0..MaxTip]
Init == chain = 1 /\ mp = 1 /\ q = <<>> /\ tx = [t \in Txs |-> "none"] /\ jt = [t \in Txs |-> 0] /\ pooled = [t \in Txs |-> 0]
Advance == chain < MaxTip /\ chain' = chain + 1 /\ q' = Append(q, chain + 1) /\ UNCHANGED <<mp, tx, jt, pooled>>
Update == /\ q # <<>> /\ q' = Tail(q)
          /\ mp' = IF MONOTONIC_FIX /\ Head(q) < mp THEN mp ELSE Head(q)
          /\ pooled' = [t \in Txs |-> IF tx[t] = "pool" /\ pooled[t] < Head(q) THEN Head(q) ELSE pooled[t]]
          /\ UNCHANGED <<chain, tx, jt>>
Submit(t) == /\ tx[t] \in {"none", "rejected"}
             /\ IF chain # mp /\ Pool # {} THEN tx' = [tx EXCEPT ![t] = "rejected"] /\ UNCHANGED <<mp, jt>>
                ELSE /\ tx' = [tx EXCEPT ![t] = "job"] /\ jt' = [jt EXCEPT ![t] = chain]
                     /\ mp' = IF Pool = {} THEN chain ELSE mp
             /\ UNCHANGED <<chain, q, pooled>>
(* same tip: verdict stands; other tip: prepared again at the live tip, verdict reused or re-verified there *)
Finish(t) == /\ tx[t] = "job"
             /\ IF chain # mp THEN tx' = [tx EXCEPT ![t] = "rejected"] /\ UNCHANGED <<jt, pooled>>
                ELSE \/ tx' = [tx EXCEPT ![t] = "pool"] /\ pooled' = [pooled EXCEPT ![t] = chain] /\ UNCHANGED jt
                     \/ jt[t] # mp /\ jt' = [jt EXCEPT ![t] = chain] /\ UNCHANGED <<tx, pooled>>
             /\ UNCHANGED <<chain, mp, q>>
Done == chain = MaxTip /\ q = <<>> /\ (\A t \in Txs : tx[t] = "pool") /\ UNCHANGED vars
Next == Advance \/ Update \/ (\E t \in Txs : Submit(t) \/ Finish(t)) \/ Done
Spec == Init /\ [][Next]_vars
TipNeverRegresses == [][mp' >= mp]_vars                             (* H5 *)
AdmittedAtLiveTip == [][\A t \in Txs : (tx[t] # "pool" /\ tx'[t] = "pool") => pooled'[t] = chain]_vars
QuiescentConsistent == q = <<>> => mp = chain
PoolCurrentWhenQuiescent == q = <<>> => \A t \in Pool : pooled[t] = chain
====
