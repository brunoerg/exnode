# Architecture

How exnode is put together, and why. The archive, the commit order and crash
recovery are described in [Storage](storage.md).

## Processes

The node is an OTP supervision tree. Each part is its own BEAM process (or
group of processes) with its own restart policy:

```
Node (rest_for_one)
├─ Shadow.Monitor         optional: Core's engine in a separate OS process, cross-checks every block
├─ Headers                header tree, proof of work, headers presync (anti-DoS)
├─ ScriptExec             shared native script workers for blocks and the mempool
├─ ChainState             the only writer of the archive; picks the best chain, connects and disconnects blocks
├─ Relay                  MempoolVerify, Mempool (cluster mempool), TxRelay
├─ P2P                    AddrMan, AddrRelay, SyncState, BlockDownload, BlockServing,
│                         HighBandwidth, Connman + one process per peer, optional Listener
└─ Services               BIP158 filter index, scripthash index, JSON-RPC, Esplora REST
```

Restart boundaries follow ownership and dependencies. A mempool failure restarts
the relay subtree while peers can stay connected; a chain-state restart also
restarts downstream consumers of its views. Repeated failures can exhaust a
subtree's restart budget and propagate to the node supervisor. These are BEAM
process boundaries; native code loaded into the VM shares its address space.

The supervision layout is defined in [`Exnode.Node`](../lib/exnode/node.ex).

## A block from the network to disk

1. A **peer** process decodes the message (plain v1 or BIP324 encrypted v2)
   and checks for a mutated body before changing download ownership.
2. **Headers** checks the header (PoW, difficulty, timestamps, version) and
   adds it to the header tree. Low-work header chains go through Core's
   presync/redownload state machine first.
3. **BlockDownload** fetches blocks along the best header chain from several
   peers (16 in flight per peer, a 1024-block window, byte estimates and stall
   timeouts). A received block remains reserved while it is checked, preventing
   another peer from selecting it again before it is stored.
4. The peer runs context-free `CheckBlock` work in parallel with other peers.
   **ChainState** applies the acceptance checks and stores the body in `pending`.
   During IBD it replies before activation finishes, so downloads can continue.
5. A persistent activation plan performs contextual/non-script checks in order,
   using earlier provisional blocks' coin-view deltas. Prevout prefetch overlaps
   this work. Script jobs go to **ScriptExec**, which calls libbitcoinkernel on
   dirty CPU schedulers; scripts from several blocks can overlap.
6. Only the successful prefix validated under the configured mode is retired
   into the archive. A failing ancestor discards dependent speculative results.
   Connected blocks accumulate in a batch, with the active tip potentially ahead
   of the durable tip.
7. A commit syncs segment files, then writes one synced atomic RocksDB batch
   containing indexes, archive metadata/tip and pending-body deletions. Recovery
   truncates uncommitted segment tails and replays available pending bodies.
8. Optional indexes follow the committed chain in their own processes. With
   `--shadow`, committed blocks and rejected-block verdicts are cross-checked
   against Core's engine; divergence halts connection by default.

## Design decisions

### Elixir owns the node; Core's kernel executes scripts

Networking, header validation, chain selection, non-script block checks, archive
state and mempool policy are implemented in Elixir. Script execution is delegated
to the pinned Bitcoin Core v32.1 **libbitcoinkernel** through
[`Exnode.Kernel`](../lib/exnode/kernel.ex) and a small C NIF adapter. It receives
the transaction, spent outputs and the applicable consensus flags. Native
transaction/precomputed data is reused across that transaction's inputs.

This keeps the native integration narrow while reusing Core's script engine.
It also leaves responsibility for prevout selection, flags and surrounding
consensus checks with exnode. Dirty scheduling protects ordinary BEAM schedulers
from long CPU calls; it does not isolate native memory corruption or assertions
from the VM. libbitcoinkernel is distinct from the libbitcoin project.

The engine is pluggable ([`Exnode.ScriptEngine`](../lib/exnode/script_engine.ex)).
`--script-engine bitcoin-script` runs scripts with the pure-Elixir
[`bitcoin_script`](../lib/exnode/script_engine/bitcoin_script.ex) interpreter
instead, and `--script-engine libbitcoin-system` runs them with
[libbitcoin-system](../lib/exnode/script_engine/libbitcoin_system.ex), which has to be
[built first](building.md#libbitcoin-system-script-engine). `--script-engine kernel` is the
default. libbitcoinkernel is needed to build exnode whichever engine runs.

### Parallel work, one owner of canonical chain changes

[`Chain.State`](../lib/exnode/chain/state.ex) alone mutates the archive and publishes
the active tip. Its activation plan is persistent state driven by bounded turns
and completion messages. The default path keeps non-script preparation ordered
and overlaps scripts across up to eight provisional blocks. Later blocks can
use earlier deltas, but cannot become active before their ancestors succeed.

Jobs carry plan/body identities so obsolete results cannot publish into a new
branch or body retry. This makes dependencies and rollback explicit without
putting archive writes in every worker. The tradeoff is a serial preparation,
append and commit path: more workers cannot eliminate those costs. The separate
preparation engine/worker remains experimental; `:reference` is the default.

### Resource limits follow real work lifetimes

Blocks and mempool verification share a per-node
[`ScriptExec`](../lib/exnode/validation/script_exec.ex) pool. Oldest-block priority
keeps the retirement head progressing, and mempool work has a reserved share.
Pipeline depth, estimated retained bytes, request bytes and peer slots limit
admission rather than spawning work for every input at once. These are separate
budgets, not a single hard limit on total process memory.

Cancelling a block does not stop an executing dirty NIF. Queued work can be
dropped, but running work retains its slot until native execution returns.
Restart/shutdown handling follows that lifetime. Startup also uses a
[file-descriptor budget](../lib/exnode/fd_budget.ex) for peers, archive readers and
RocksDB table files, fitting the store's open-file allowance to the OS limit.

Large batches are an allocation concern as well as an I/O concern. Spend and
txindex operations are packed into binaries in memory and expanded at the KV
boundary, preserving the on-disk rows. Process-local heap/binary-virtual-heap
settings address BEAM collection behavior; a virtual-heap floor is an accounting
threshold, not preallocated RAM or a physical-memory cap.

### Prefetch is advisory, with an explicit validity window

[`Chain.Prefetch`](../lib/exnode/chain/prefetch.ex) prepares bodies and committed
prevout answers ahead of the owner. A result's archive epoch must still match
when consumed; commits and disconnects advance the epoch. Speculative deltas,
the live overlay and the batch retain precedence over committed answers.
Cache hints may omit redundant reads, but an omitted key is unresolved and
falls back normally if the cache no longer answers it.

This preserves correctness across commits/reorgs and worker failure. The cost
is wasted work when results become stale: prefetch depth is a storage/workload
tuning parameter, not a guaranteed speedup. `--prefetch 0` disables it. The
`perf` log separates used/stale results, worker work and owner resolution.

### Serving and indexes use explicit read contracts

Serving/index workers read through published committed archive readers, avoiding
a round trip through the archive owner for each historical output. Optional
indexes follow the committed chain independently, remember their own tip and
rewind on reorg. They can be rebuilt from the archive without having observed
live validation events. This avoids a separate indexer process/service, but
their CPU, reads and native database work still compete with sync.

`read_block` reconstructs exact raw blocks and checks their base merkle root
and witness commitment; a pruned full-witness block is reported as unavailable.
`read_block_txs` can also reconstruct base transactions from witness-pruned
history. The narrower
[`Archive.read_index_facts`](../lib/exnode/archive.ex) API reads base records,
derives stripped txids and checks their merkle root/record identity for indexing.
It does not read or authenticate witness data and is not a block-admission path.

The [index follower](../lib/exnode/index/follower.ex) publishes each batch of rows
and its index tip atomically with `sync: false`. Index-ready is therefore a query
availability milestone with a different durability policy from the canonical
archive. A node can be chain-synced while its address history is still catching up.

### Local failure is different from consensus invalidity

A proven invalid block can invalidate descendants and affect its source peer.
A kernel API error, worker exception or local processing bug is not that proof:
the block is quarantined, its crash report and mark are persisted, and its
header is not marked consensus-invalid. `mix exnode.reconsider` clears quarantine
while the node is stopped once the cause has been addressed.

Storage errors keep the fatal/recovery path. A partially failed archive append
can already have changed files and ETS state, so restarting from the last commit
is preferable to continuing with an old struct. Supervision provides scoped
recovery where possible, not a guarantee that the entire node always stays up.

With `--shadow`, a separate OS process runs Core's full chainstate engine and
cross-checks connected/rejected verdicts and tips. Its queue applies backpressure
and divergences halt connection by default. This checks exnode's surrounding
consensus implementation, but it shares Core's script engine and adds its own
storage/validation cost; it is not an independent cryptographic implementation.

### Consensus rules and mempool policy have separate boundaries

The cluster mempool implements replacement, fee/size limits, relay and eviction
policy separately from block validity. Its optimal cluster linearizer can differ
from Core's budget-limited linearization in edge cases. Memory limits use exnode's
own estimates rather than Core's C++ allocation accounting.

The kernel C API exposes consensus script flags, not all of Core's policy-only
flags. Consequently some transactions rejected by Core's standardness policy
are accepted by exnode's mempool. These are documented compatibility differences,
not additional block-validity rules. The gaps are listed in the moduledocs of
`Exnode.Mempool.Policy`, `Exnode.Mempool.Pool` and `Exnode.P2P.TxRelay`.
