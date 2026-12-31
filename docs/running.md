# Running

[Build exnode](building.md) first. A [release](building.md#reproducible-release) takes the
same options through `bin/exnoded`, `bin/exnode-restore` and `bin/exnode-reconsider`.

## Starting a node

```sh
mix exnode.node --chain testnet4 --datadir ~/exnode-testnet4 --listen 48333
```

For mainnet:

```sh
mix exnode.node --chain mainnet --datadir ~/exnode --listen 8333
```

`--datadir` is the parent of the network directory: the second command opens
`~/exnode/mainnet/index` and `~/exnode/mainnet/archive`. Starting with the same
datadir resumes the existing chain. Add `--indexscripthash` when address history
is needed; it catches up from committed archive data.

## Common options

| Option | Meaning |
|---|---|
| `--chain` | `mainnet`, `testnet`, `testnet4`, `signet`, `regtest` |
| `--connect host:port` | connect only to these peers (repeatable) |
| `--assumevalid <hash>\|0` | as Core's `-assumevalid`; `0` checks every script |
| `--shadow` | cross-check every block with Core's engine |
| `--dbcache <MiB>` | coin cache size |
| `--prefetch <blocks>` | prevout preparation depth; `0` disables it (default 8) |
| `--datadir-cold <dir>` | inputs and witnesses on a second disk |
| `--prune-witness` | keep witness data for the last 288 blocks only |
| `--rpcport`, `--rpcuser`, `--rpcpassword` | JSON-RPC (cookie auth by default) |
| `--blockfilterindex`, `--peerblockfilters` | BIP158 index, BIP157 serving |
| `--indexscripthash`, `--restport <port>` | address index, Esplora REST API (no auth; keep it local) |
| `--no-v2transport` | disable BIP324 |
| `--no-persistmempool` | start with an empty mempool and do not save it on exit |

`mix help exnode.node` lists all options. `scripts/soak.sh` runs and
monitors a long testnet4 node.

## Assumevalid

Assumevalid skips eligible historical script checks while retaining non-script
checks. `--assumevalid 0` checks every script as blocks are validated; it does
not retroactively revalidate history already stored in the datadir.

## Recovering after a crash

After a crash or power loss the node refuses to open a store that did not close
cleanly. With the node stopped, restore it from its latest snapshot, passing the
same `--datadir` and `--datadir-cold` as the node:

```sh
mix exnode.restore --chain testnet4 --datadir ~/exnode-testnet4
```

If the node halted on a storage fault (I/O error, checksum mismatch, archive
corruption), check the hardware first. `--force-from-snapshot` is only for faults
that did not come from the storage media: snapshots share files with the store, so
damaged media means replacing it and resyncing, or restoring an off-volume backup.
[Storage](storage.md#clean-close-snapshots-and-restore) explains why.

## Quarantined blocks

A block whose processing failed locally (an exception, not a consensus failure) is
quarantined, with a crash report in `<datadir>/<chain>/crashes/<hash>.log`. Once the
cause is fixed, and with the node stopped:

```sh
mix exnode.reconsider --chain testnet4 --datadir ~/exnode-testnet4          # list
mix exnode.reconsider --chain testnet4 --datadir ~/exnode-testnet4 <hash>   # clear one
mix exnode.reconsider --chain testnet4 --datadir ~/exnode-testnet4 --all    # clear all
```

With `--shadow`, a divergence from Core's engine halts block connection by default, and the halt
survives restarts. The list shows it; `--clear-halt` clears it, once you know which
engine was wrong.
