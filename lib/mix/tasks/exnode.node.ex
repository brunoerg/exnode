defmodule Mix.Tasks.Exnode.Node do
  @shortdoc "Runs an exnode node"
  @moduledoc """
  Runs a node until interrupted, printing a status line every 10 seconds.

      mix exnode.node --chain mainnet --datadir ~/.exnode [--connect host:port]... [--listen 8333]
                      [--status-file path]

  Validation options: `--assumevalid <hash>|0`, `--script-workers <n>` (native
  script worker cap; defaults to dirty CPU schedulers minus headroom for chain
  state NIFs), `--sync-mode full|milestone`, `--milestone <hash>:<height>`
  (required when `--sync-mode milestone`), `--milestone-skip-witness` (opt-in
  `MSG_BLOCK` stripped-witness download for milestone ancestors below
  `milestone.height - 288`; requires both `--sync-mode milestone` and
  `--prune-witness`, incompatible with `--shadow`), `--bulk-milestone-ibd`
  (two-phase parallel P2P bulk milestone ingestion with partitioned C hash-join
  and RocksDB `SstFileWriter` / `IngestExternalFile` on a fresh datadir, then
  automatic handover to `Exnode.Node` for `M + 1 .. tip`; requires
  `--sync-mode milestone` and `--milestone`, incompatible with `--shadow`),
  `--script-engine kernel|bitcoin-script|libbitcoin-system` (default `kernel`;
  the last needs its optional library, see docs/building.md),
  `--shadow` (cross-check every verdict with Core's engine),
  `--no-halt-on-divergence`.

  Service options: `--rpcport <port>` (default: Core's port for the chain),
  `--rpcuser` / `--rpcpassword` (besides the `.cookie` file), `--norpc`,
  `--blockfilterindex`, `--peerblockfilters` (BIP157/158), `--indexscripthash`,
  `--restport <port>` (Esplora REST API).

  P2P options: `--no-v2transport` (BIP324 off; on by default, as Core's
  `-v2transport=1`), `--noconnect` (Core's `-noconnect`: no outbound
  connections but those the regtest `addconnection` RPC asks for),
  `--peertimeout <seconds>` (Core's `-peertimeout`: how long a new connection
  has to finish the version handshake and to send and receive a first
  message before it is dropped, default 60), `--asmap <file>` (ASN mapping file for peer bucketing
  and selection; relative paths resolve under `<datadir>/<chain>`),
  `--proxy <host[:port]>` (SOCKS5 proxy for all outbound connections, default
  port 9050; enables Tor v3 `.onion` dialing), `--onion <host[:port]>`
  (SOCKS5 proxy for Tor v3 `.onion` peers only, overrides `--proxy` for
  `.onion`), `--no-proxyrandomize` (disable randomized SOCKS5 credentials for
  Tor stream isolation), `--onlynet <ipv4|ipv6|onion>` (repeatable; restrict
  outbound connections to the listed networks), `--ban <ip|cidr|onion>`
  (repeatable; permanently ban an IP, CIDR subnet, or Tor v3 `.onion` for
  this run without mutating `banlist.json`), `--bantime <seconds>` (default
  manual ban duration in seconds, default 86400), `--banlist <file>`
  (override path to Core-compatible `banlist.json`; relative paths resolve
  under `<datadir>/<chain>`).

  Storage options: `--datadir-cold <dir>` (inputs and witness segments, which
  are rarely read), `--prune-witness` (keep witness data for the last 288
  blocks only), `--dbcache <MiB>` (coin cache budget, default 450 as Core's
  `DEFAULT_KERNEL_CACHE`), `--kv-cache-mib <MiB>` (RocksDB block cache budget,
  default 256), `--batch-blocks <n>` / `--batch-mib <MiB>` (commit
  batch limits, default 1024 blocks / 64 MiB; larger values cut sync overhead
  during IBD at the cost of memory and crash replay), `--snapshot-every <n>`
  (take a canonical snapshot every `n` commits during IBD, default 16; near tip
  and on clean shutdown a snapshot is always taken), `--chain-state-heap-mib
  <MiB>` (the chain state's minimum heap, default 128), `--no-persistmempool`
  (Core's `-persistmempool=0`: neither load `mempool.dat` at the start nor write
  it when the node stops).

  `--decode-budget-mib <MiB>`: payload bytes of large peer messages (64 KiB
  or more) decoded and handled at once across all peers (default 32). A
  decoded block is several times its wire size; this bounds that memory.

  `--status-file` also writes the latest status as JSON (best header height
  and hash, peer count), for scripts that compare against bitcoind.
  """
  use Mix.Task

  @impl true
  def run(argv) do
    Mix.Task.run("app.start")
    Exnode.CLI.node(argv)
  end
end
