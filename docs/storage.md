# Storage

## An archive instead of a UTXO set

Bitcoin Core stores raw blocks (`blk*.dat`), undo data (`rev*.dat`) and a UTXO
database. exnode stores the chain once, split into parts:

- **Segments**: append-only files of outputs, inputs and witnesses. Blocks,
  outputs and inputs get increasing ids.
- **RocksDB index**: the tx index, block metadata, and spend records
  (`output id + spending block → input id`).

The archive keeps historical outputs and transaction occurrences, including
disconnected branches. Spendability is a selected-chain query: creation and
spending-block membership, plus BIP30 duplicate-txid/overwrite rules, determine
which coin exists. A reorg removes the disconnected blocks' spend records;
block records retain spent-output IDs and overwrite metadata for disconnects.
There are no separate `rev*.dat` undo files, but undo information is still needed.

This gives serving, validation and indexes one historical store. The tradeoff
is permanent history/index growth, lookup work to establish spendability, and
reconstruction work when exact raw blocks are requested. The tx index is always
present because the archive needs it; it is not an optional query-only index.
An in-memory coin overlay/cache (`--dbcache`, 450 MiB by default) accelerates the
selected-chain view and masks uncommitted spends. Like Core's `-dbcache`, the
budget is the cache's own memory (coin entries and the eviction queue); the
node's total memory is higher.

Outputs, which prevout lookup reads, stay in the hot directory. `--datadir-cold`
places input and witness segments elsewhere. `--prune-witness` removes eligible
old witness segments while retaining base transaction history; recent blocks
remain fully servable and older full-witness reads report that data was pruned.
The hot/cold split saves fast-disk space while making reconstruction and index
backfill sensitive to the cold device's read performance.

## Acceptance, activation and durability are different milestones

| Milestone | Meaning |
|---|---|
| Stored | The body is in `pending` and eligible for later activation; validation may still fail. |
| Active (`tip`) | Ordered validation completed under the configured mode and the block joined the selected chain. |
| Committed (`committed`) | Segment sync and the synced atomic KV publication completed. |
| Index-ready | A particular optional index has caught up to the committed target. |

The commit order makes the canonical KV metadata the authority for segment ends
and the durable tip. New segment directory entries are synced before committed
metadata can reference them. Canonical consensus state (`index/`, single-writer,
`sync: true` only with `use_fsync`, `atomic_flush`, `paranoid_checks`, and
`absolute_consistency` WAL recovery) is separated from ephemeral download/header
staging (`staging/`, whose WAL and directory are fsynced before clean-close
unlock and whose cached headers verify their recomputed hash on reload) and
per-index single-writer query stores (`derived/filters/` and
`derived/scripthash/`, each with its own `flush.lock` and quiescent snapshots
taken between batches and on clean shutdown).

Pending admission uses unsynced writes into `staging/`, so a `:stored` reply is
not a promise that every accepted body survives power loss. Missing bodies are
downloaded again after restore. Batching amortizes sync costs while allowing the
active tip to lead the committed tip.

## Clean close, snapshots and restore

`flush.lock` enforces a strict clean-close gate on each store: the lock is
created and fsynced before opening the store and removed only after a clean,
fault-free shutdown. After every canonical commit (or every `--snapshot-every`
commits during IBD, always near tip and on clean shutdown), `exnode` takes a
quiescent RocksDB checkpoint (flushing memtables and hard-linking immutable
SSTs) and rotates `snapshots/primary` and `snapshots/secondary` via atomic
directory renames. After a crash or power loss, the node refuses to open any
dirty store directly; `mix exnode.restore` (or `bin/exnode-restore`) replaces a
dirty `index/` whole from the latest complete snapshot, truncates hot/cold
append-only segments to the snapshot's exact `ends`, wipes ephemeral `staging/`,
restores (or wipes) any dirty derived index store, and clears `flush.lock`. Any
storage I/O error, checksum mismatch, missing/short segment, or archive
integrity failure permanently latches a store fault, halts the node immediately,
and retains `flush.lock` with the fault record. Because local snapshots
hard-link immutable SST files on the same volume and share the append-only
segment files, `--force-from-snapshot` cannot recover from damaged storage media
or corrupted SST/segment data; media faults require replacing failing hardware
and resyncing from the network or restoring an independent off-volume backup.

The commands are in [Running](running.md#recovering-after-a-crash).

## Store lock

While a store is open, and during `mix exnode.restore`, an exclusive OS lock
(`flock(2)`) is held on the empty file `store.lock` in its directory, so a
restore cannot touch the store of a running node and two nodes cannot share one.
The kernel drops the lock when the process dies, however it dies; the file stays
in place and must not be deleted while the node runs. OTP has no file locking, so
[a small helper process](../lib/exnode/store/file_lock.ex) per open store holds the
lock and exits with the node. The helper runs on Perl (preferred), Python 3 or,
on Linux, util-linux `flock`; with none of them installed the node and the restore
refuse to open a store.
