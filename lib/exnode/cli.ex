defmodule Exnode.CLI do
  @moduledoc """
  The node's command-line entry points, without Mix: `mix exnode.node` and
  `mix exnode.reconsider` call them, and so do the release's `bin/exnoded`
  and `bin/exnode-reconsider` (see `rel/overlays/bin`). Options are
  documented in those Mix tasks.
  """

  alias Exnode.Chain.Headers
  alias Exnode.Crypto.Hash
  alias Exnode.P2P.{ASMap, Connman, NetAddr, Peer}
  alias Exnode.Store.KV

  @switches [
    chain: :string,
    datadir: :string,
    connect: :keep,
    noconnect: :boolean,
    listen: :integer,
    status_file: :string,
    serve_headers: :boolean,
    status_interval: :integer,
    assumevalid: :string,
    sync_mode: :string,
    milestone: :string,
    milestone_skip_witness: :boolean,
    bulk_milestone_ibd: :boolean,
    shadow: :boolean,
    halt_on_divergence: :boolean,
    datadir_cold: :string,
    prune_witness: :boolean,
    dbcache: :integer,
    kv_cache_mib: :integer,
    commit_at_tip: :boolean,
    prefetch: :integer,
    script_workers: :integer,
    script_engine: :string,
    batch_blocks: :integer,
    batch_mib: :integer,
    snapshot_every: :integer,
    chain_state_heap_mib: :integer,
    decode_budget_mib: :integer,
    max_connections: :integer,
    peertimeout: :integer,
    rpcport: :integer,
    rpcuser: :string,
    rpcpassword: :string,
    norpc: :boolean,
    blockfilterindex: :boolean,
    peerblockfilters: :boolean,
    indexscripthash: :boolean,
    restport: :integer,
    v2transport: :boolean,
    persistmempool: :boolean,
    proxy: :string,
    onion: :string,
    proxyrandomize: :boolean,
    onlynet: :keep,
    ban: :keep,
    bantime: :integer,
    banlist: :string,
    asmap: :string
  ]

  @doc "`mix exnode.node` and `bin/exnoded`: runs a node until it stops."
  def node(argv) do
    {opts, _} = OptionParser.parse!(argv, strict: @switches)
    {:ok, _} = Application.ensure_all_started(:exnode)

    name = Keyword.get(opts, :chain, "mainnet")

    chain =
      Enum.find(Exnode.ChainParams.networks(), &(Atom.to_string(&1) == name)) ||
        fail("unknown chain #{name}; expected one of #{inspect(Exnode.ChainParams.networks())}")

    params = Exnode.ChainParams.get(chain)
    datadir = opts |> Keyword.get(:datadir, Path.expand("~/.exnode")) |> Path.expand()

    asmap = load_asmap_opt(opts[:asmap], Path.join(datadir, Atom.to_string(chain)))

    if Keyword.get(opts, :noconnect, false) and Keyword.has_key?(opts, :connect),
      do: fail("--noconnect and --connect cannot be used together")

    connect =
      for c <- Keyword.get_values(opts, :connect) do
        case NetAddr.parse_target(c, params.default_port) do
          {:ok, target} ->
            target

          :error ->
            fail("invalid --connect address #{inspect(c)}; expected host[:port] or [ipv6]:port")
        end
      end

    proxy = parse_proxy_opt(opts[:proxy], "--proxy")
    onion = parse_proxy_opt(opts[:onion], "--onion")
    onlynet = parse_onlynet_opts(Keyword.get_values(opts, :onlynet))
    static_bans = parse_ban_opts(Keyword.get_values(opts, :ban))
    bantime = parse_bantime_opt(opts[:bantime])
    peertimeout = parse_peertimeout_opt(opts[:peertimeout])
    banlist_path = resolve_banlist_path(opts[:banlist], datadir, chain)

    proxy_cfg = Exnode.P2P.Socks5.config(proxy: proxy, onion: onion)
    reachable_nets = Exnode.P2P.Socks5.reachable_nets(proxy_cfg, onlynet)

    if onlynet != [] and reachable_nets == [] do
      fail(
        "--onlynet #{inspect(Keyword.get_values(opts, :onlynet))} leaves no reachable networks " <>
          "(pass --onion or --proxy to enable onion)"
      )
    end

    if not Exnode.P2P.Socks5.dns_allowed?(proxy_cfg, reachable_nets) do
      for {host, port} = target <- connect,
          Exnode.P2P.NetAddr.from_target(target).net == :dns do
        if Exnode.P2P.NetAddr.onion_host?(host) do
          fail("invalid Tor v3 .onion --connect address #{inspect(host)}")
        else
          fail(
            "--connect #{host}:#{port} requires --proxy when --onlynet disables IPv4/IPv6 " <>
              "(refusing unproxied clearnet DNS lookup)"
          )
        end
      end
    end

    node_opts =
      [
        chain: chain,
        datadir: datadir,
        serve_headers: Keyword.get(opts, :serve_headers, true),
        assume_valid: opts[:assumevalid],
        sync_mode: parse_cli_sync_mode(opts[:sync_mode]),
        milestone: parse_cli_milestone(opts[:milestone]),
        milestone_skip_witness: Keyword.get(opts, :milestone_skip_witness, false),
        shadow: Keyword.get(opts, :shadow, false),
        halt_on_divergence: Keyword.get(opts, :halt_on_divergence, true),
        datadir_cold: opts[:datadir_cold] && Path.expand(opts[:datadir_cold]),
        prune_witness: Keyword.get(opts, :prune_witness, false),
        cache_bytes: Keyword.get(opts, :dbcache, 450) * 1024 * 1024,
        kv_cache_bytes: Keyword.get(opts, :kv_cache_mib, 256) * 1024 * 1024,
        # Test only: --no-commit-at-tip keeps blocks batched at the tip (crash tests).
        commit_at_tip: Keyword.get(opts, :commit_at_tip, true),
        # Commit batch limits: a batch is committed (segment sync + one synced
        # KV write) once it reaches either. Larger batches amortize the syncs
        # during IBD at the cost of memory and more blocks to replay after a crash.
        batch_blocks:
          Keyword.get(opts, :batch_blocks, elem(Exnode.Chain.State.default_batch_limits(), 0)),
        batch_bytes:
          if(opts[:batch_mib],
            do: opts[:batch_mib] * 1024 * 1024,
            else: elem(Exnode.Chain.State.default_batch_limits(), 1)
          ),
        # IBD canonical snapshot cadence in commits (always 1 near tip and on clean shutdown).
        snapshot_every_commits:
          case Keyword.get(
                 opts,
                 :snapshot_every,
                 Exnode.Chain.State.default_snapshot_every_commits()
               ) do
            n when is_integer(n) and n >= 1 -> n
            other -> fail("invalid --snapshot-every #{inspect(other)}; expected integer >= 1")
          end,
        # The chain state's minimum heap, in words.
        chain_state_min_heap:
          if(opts[:chain_state_heap_mib],
            do: div(opts[:chain_state_heap_mib] * 1024 * 1024, :erlang.system_info(:wordsize)),
            else: Exnode.Chain.State.default_min_heap_size()
          ),
        decode_budget_bytes:
          if(opts[:decode_budget_mib],
            do: opts[:decode_budget_mib] * 1024 * 1024,
            else: Exnode.P2P.DecodeBudget.default_bytes()
          ),
        # Blocks the prefetch stage prepares ahead (--prefetch 0 turns it off).
        prefetch_depth: Keyword.get(opts, :prefetch, Exnode.Chain.State.default_prefetch_depth()),
        rpc_port:
          if(opts[:norpc], do: nil, else: Keyword.get(opts, :rpcport, default_rpc_port(chain))),
        rpc_user: opts[:rpcuser],
        rpc_password: opts[:rpcpassword],
        block_filter_index:
          Keyword.get(opts, :blockfilterindex, false) or
            Keyword.get(opts, :peerblockfilters, false),
        peer_block_filters: Keyword.get(opts, :peerblockfilters, false),
        index_scripthash: Keyword.get(opts, :indexscripthash, false),
        rest_port: opts[:restport],
        v2_transport: Keyword.get(opts, :v2transport, true),
        persist_mempool: Keyword.get(opts, :persistmempool, true),
        proxy_randomize: Keyword.get(opts, :proxyrandomize, true),
        asmap: asmap
      ] ++
        cond do
          # Core -noconnect: no automatic outbound connections (addconnection still works).
          opts[:noconnect] -> [connect: []]
          connect == [] -> []
          true -> [connect: connect]
        end ++
        if(proxy, do: [proxy: proxy], else: []) ++
        if(onion, do: [onion: onion], else: []) ++
        if(onlynet == [], do: [], else: [onlynet: onlynet]) ++
        if(static_bans == [], do: [], else: [static_bans: static_bans]) ++
        if(bantime, do: [bantime: bantime], else: []) ++
        if(banlist_path, do: [banlist_path: banlist_path], else: []) ++
        if(opts[:listen], do: [listen: opts[:listen]], else: []) ++
        if(opts[:max_connections], do: [max_connections: opts[:max_connections]], else: []) ++
        if(peertimeout, do: [peer_connect_timeout_s: peertimeout], else: []) ++
        case opts[:script_workers] do
          nil -> []
          n when is_integer(n) and n >= 1 -> [script_workers: n]
          other -> fail("invalid --script-workers #{inspect(other)}; expected integer >= 1")
        end ++
        case opts[:script_engine] do
          nil ->
            []

          "kernel" ->
            [script_engine: Exnode.Kernel]

          "bitcoin-script" ->
            [script_engine: Exnode.ScriptEngine.BitcoinScript]

          "libbitcoin-system" ->
            engine = Exnode.ScriptEngine.LibbitcoinSystem

            if not Exnode.ScriptEngine.available?(engine) do
              fail(
                "--script-engine libbitcoin-system: this build does not include it; " <>
                  "run `make libbitcoin` and `mix compile` (docs/building.md)"
              )
            end

            [script_engine: engine]

          other ->
            fail(
              "invalid --script-engine #{inspect(other)}; " <>
                "expected kernel, bitcoin-script or libbitcoin-system"
            )
        end

    # Under the application supervisor, so SIGTERM (init:stop) shuts the node
    # down in order and terminate callbacks run: Connman writes anchors.dat,
    # AddrMan peers.dat, the mempool mempool.dat, the chain state commits.
    # The descriptor budget first (Exnode.FdBudget): a clear refusal now
    # instead of `emfile` deep into IBD.
    max_conn =
      Keyword.get(node_opts, :max_connections, Exnode.P2P.Connman.default_max_connections())

    with {:error, msg} <- Exnode.FdBudget.plan(Exnode.FdBudget.soft_limit(), max_conn) do
      IO.puts(:stderr, "exnode: " <> msg)
      System.halt(1)
    end

    if Keyword.get(opts, :bulk_milestone_ibd, false) do
      maybe_run_bulk_milestone_ibd(opts, node_opts, params, datadir, chain)
    end

    pid =
      case Supervisor.start_child(Exnode.Supervisor, {Exnode.Node, node_opts}) do
        {:ok, pid} ->
          pid

        {:error, reason} ->
          IO.puts(:stderr, "exnode: the node did not start: #{inspect(reason, limit: 10)}")
          System.halt(1)
      end

    n = Exnode.Node.names()
    Process.put(:node_ref, Process.monitor(pid))

    loop(
      n,
      opts[:status_file],
      System.monotonic_time(:second),
      Keyword.get(opts, :status_interval, 10_000)
    )
  end

  # The node supervisor is temporary: if it gave up, exit with
  # status 1 instead of running on without a node. A shutdown in progress
  # (SIGTERM, init:stop) also stops it; then let the shutdown finish.
  defp node_down(reason) do
    case :init.get_status() do
      {:stopping, _} ->
        Process.sleep(:infinity)

      _ ->
        IO.puts(:stderr, "node supervisor stopped: #{inspect(reason, limit: 10)}; exiting")
        System.halt(1)
    end
  end

  # chainparamsbase.cpp default RPC ports.
  defp default_rpc_port(:mainnet), do: 8332
  defp default_rpc_port(:testnet), do: 18332
  defp default_rpc_port(:testnet4), do: 48332
  defp default_rpc_port(:signet), do: 38332
  defp default_rpc_port(:regtest), do: 18443

  defp loop(n, status_file, t0, interval) do
    ref = Process.get(:node_ref)

    receive do
      {:DOWN, ^ref, :process, _, reason} -> node_down(reason)
    after
      interval -> :ok
    end

    try do
      status(n, status_file, t0)
    catch
      kind, reason -> IO.puts("status unavailable: #{inspect(kind)} #{inspect(reason, limit: 5)}")
    end

    loop(n, status_file, t0, interval)
  end

  # Reads the chain view (ETS) rather than calling the chain-state process,
  # which can be busy for seconds on a large block.
  defp status(n, status_file, t0) do
    best = Headers.best_header(n.headers)
    view = Exnode.Chain.State.view(n.chain_state)
    tip = Exnode.Chain.State.view_tip(view)
    committed = Exnode.Chain.State.view_committed(view)
    peers = Connman.peers(n.connman)
    ready = Enum.count(peers, fn {_, p} -> p.ready end)

    presync =
      peers
      |> Map.keys()
      |> Enum.flat_map(fn pid ->
        try do
          case Peer.info(pid) do
            %{presync: s} when s != nil -> ["#{s}"]
            _ -> []
          end
        catch
          :exit, _ -> []
        end
      end)

    sstats =
      if Process.whereis(n.shadow_monitor), do: Exnode.Shadow.Monitor.stats(n.shadow_monitor)

    shadow = if sstats, do: " shadow=#{sstats.blocks}blk/#{sstats.divergences}div", else: ""
    halted_r = Exnode.Chain.State.view_halted(view)
    halted = if halted_r, do: " HALTED=#{inspect(halted_r)}", else: ""

    line =
      "[#{System.monotonic_time(:second) - t0}s] tip=#{tip.height} committed=#{committed} best_header=#{best.height} #{Hash.to_hex(best.hash)} " <>
        "peers=#{ready}/#{map_size(peers)} presync=#{inspect(presync)}" <> shadow <> halted

    IO.puts(line)

    if status_file do
      tmp = status_file <> ".tmp"

      File.write!(
        tmp,
        Jason.encode!(%{
          height: best.height,
          hash: Hash.to_hex(best.hash),
          peers: ready,
          tip_height: tip.height,
          tip_hash: Hash.to_hex(tip.hash),
          committed_height: committed,
          shadow: sstats,
          halted: halted_r && inspect(halted_r),
          presync: presync,
          time: System.os_time(:second)
        })
      )

      File.rename!(tmp, status_file)
    end
  end

  defp parse_proxy_opt(nil, _flag), do: nil

  defp parse_proxy_opt(s, flag) do
    case NetAddr.parse_target(s, 9050) do
      {:ok, {host, _port} = target} ->
        if Exnode.P2P.NetAddr.onion_host?(host) do
          fail("invalid #{flag} address #{inspect(s)}; proxy host cannot be a .onion address")
        else
          target
        end

      :error ->
        fail("invalid #{flag} address #{inspect(s)}; expected host[:port] or [ipv6]:port")
    end
  end

  defp parse_onlynet_opts(values) do
    Enum.map(values, fn
      "ipv4" -> :ipv4
      "ipv6" -> :ipv6
      "onion" -> :torv3
      other -> fail("unknown --onlynet #{inspect(other)}; expected ipv4, ipv6, or onion")
    end)
    |> Enum.uniq()
  end

  defp parse_ban_opts(values) do
    Enum.map(values, fn s ->
      case Exnode.P2P.SubNet.parse(s) do
        {:ok, subnet} ->
          subnet

        :error ->
          fail(
            "invalid --ban target #{inspect(s)}; expected IP, IP/CIDR, IP/netmask, or Tor v3 .onion"
          )
      end
    end)
    |> Enum.uniq()
  end

  defp parse_bantime_opt(nil), do: nil
  defp parse_bantime_opt(n) when is_integer(n) and n >= 1, do: n

  defp parse_bantime_opt(other),
    do: fail("invalid --bantime #{inspect(other)}; expected integer >= 1 (seconds)")

  defp parse_peertimeout_opt(nil), do: nil
  defp parse_peertimeout_opt(n) when is_integer(n) and n >= 1, do: n

  defp parse_peertimeout_opt(other),
    do: fail("invalid --peertimeout #{inspect(other)}; expected integer >= 1 (seconds)")

  defp resolve_banlist_path(nil, _datadir, _chain), do: nil

  defp resolve_banlist_path("", _datadir, _chain),
    do: fail("invalid --banlist path; expected a non-empty file path")

  defp resolve_banlist_path(path, datadir, chain) do
    Path.expand(path, Path.join([datadir, Atom.to_string(chain)]))
  end

  defp parse_cli_sync_mode(nil), do: nil
  defp parse_cli_sync_mode("full"), do: :full
  defp parse_cli_sync_mode("milestone"), do: :milestone

  defp parse_cli_sync_mode(other),
    do: fail("invalid --sync-mode #{inspect(other)}; expected full or milestone")

  defp parse_cli_milestone(nil), do: nil

  defp parse_cli_milestone(spec) do
    case Exnode.Validation.Milestone.parse(spec) do
      {:ok, ms} ->
        ms

      {:error, reason} ->
        fail(
          "invalid --milestone #{inspect(spec)} (#{inspect(reason)}); expected <64-hex-hash>:<height>"
        )
    end
  end

  defp maybe_run_bulk_milestone_ibd(opts, node_opts, params, datadir, chain) do
    sync_mode = node_opts[:sync_mode]
    milestone = node_opts[:milestone]
    skip_wit? = node_opts[:milestone_skip_witness] == true
    prune_wit? = node_opts[:prune_witness] == true

    cond do
      sync_mode != :milestone or milestone == nil ->
        fail(
          "--bulk-milestone-ibd requires --sync-mode milestone and --milestone <64-hex-hash>:<height>"
        )

      node_opts[:shadow] == true ->
        fail("--bulk-milestone-ibd cannot be combined with --shadow")

      skip_wit? and not prune_wit? ->
        fail("--milestone-skip-witness requires --prune-witness")

      true ->
        :ok
    end

    chain_dir = Path.join(datadir, Atom.to_string(chain))

    if Exnode.BulkIBD.incomplete?(chain_dir) do
      fail(
        "a previous --bulk-milestone-ibd run at #{chain_dir} did not complete; " <>
          "its store is partial and cannot be resumed or restored. " <>
          "Remove #{chain_dir} and run again"
      )
    end

    if Exnode.BulkIBD.P2P.eligible?(chain_dir) do
      cold_dir =
        case node_opts[:datadir_cold] do
          nil -> nil
          d -> Path.join([d, Atom.to_string(chain), "archive"])
        end

      p2p_opts =
        [
          skip_witness: skip_wit?,
          serve_headers: node_opts[:serve_headers],
          v2_transport: node_opts[:v2_transport],
          status_file: opts[:status_file],
          status_interval: Keyword.get(opts, :status_interval, 10_000)
        ] ++
          if(opts[:decode_budget_mib],
            do: [decode_budget_bytes: node_opts[:decode_budget_bytes]],
            else: []
          ) ++
          if(cold_dir, do: [cold_dir: cold_dir], else: []) ++
          Keyword.take(node_opts, [
            :connect,
            :max_connections,
            :proxy,
            :onion,
            :proxy_randomize,
            :onlynet,
            :static_bans,
            :bantime,
            :banlist_path,
            :asmap
          ])

      case Exnode.BulkIBD.P2P.sync(chain_dir, params, milestone, p2p_opts) do
        {:ok, stats} ->
          IO.puts(
            "exnode: bulk milestone IBD complete (#{stats.blocks} blocks, #{stats.txs} txs in " <>
              "#{Float.round(stats.total_ms / 1000, 2)}s); handing over to Exnode.Node for M+1..tip"
          )

        {:error, reason} ->
          fail("bulk milestone IBD failed: #{inspect(reason, limit: 10)}")
      end
    else
      IO.puts(
        "exnode: --bulk-milestone-ibd: existing store at #{chain_dir}; skipping bulk phase and starting node"
      )
    end
  end

  defp load_asmap_opt(nil, _chain_dir), do: nil

  defp load_asmap_opt(path, chain_dir) do
    full_path = Path.expand(path, chain_dir)

    case ASMap.load(full_path) do
      {:ok, asmap} ->
        asmap

      {:error, {:file, :enoent}} ->
        fail("could not find asmap file #{inspect(full_path)}")

      {:error, {:file, reason}} ->
        fail("could not read asmap file #{inspect(full_path)}: #{:file.format_error(reason)}")

      {:error, :invalid_asmap} ->
        fail("could not parse asmap file #{inspect(full_path)}")
    end
  end

  defp fail(msg) do
    IO.puts(:stderr, "exnode: " <> msg)
    System.halt(1)
  end

  @doc "`mix exnode.restore` and `bin/exnode-restore`."
  def restore(argv) do
    {opts, _args} =
      OptionParser.parse!(argv,
        strict: [
          chain: :string,
          datadir: :string,
          datadir_cold: :string,
          force_from_snapshot: :boolean,
          force: :boolean
        ]
      )

    name = Keyword.get(opts, :chain, "mainnet")

    _chain =
      Enum.find(Exnode.ChainParams.networks(), &(Atom.to_string(&1) == name)) ||
        fail("unknown chain #{name}; expected one of #{inspect(Exnode.ChainParams.networks())}")

    datadir = opts |> Keyword.get(:datadir, "~/.exnode") |> Path.expand()
    chain_dir = Path.join(datadir, name)
    hot = Path.join(chain_dir, "archive")

    cold =
      case opts[:datadir_cold] do
        nil -> hot
        dir -> Path.join([Path.expand(dir), name, "archive"])
      end

    if not File.dir?(chain_dir) do
      fail("store directory does not exist: #{chain_dir}")
    end

    try do
      case Exnode.Store.Snapshot.restore!(chain_dir,
             hot: hot,
             cold: cold,
             force_from_snapshot: Keyword.get(opts, :force_from_snapshot, false),
             force: Keyword.get(opts, :force, false)
           ) do
        {:ok, :already_clean} ->
          IO.puts("store at #{chain_dir} closed cleanly; nothing to restore")

        {:ok, %{canonical: :already_clean, derived: derived}} ->
          IO.puts(
            "canonical store at #{chain_dir} closed cleanly; derived indexes: #{format_derived_restore(derived)}"
          )

        {:ok, %{slot: slot, tip: tip} = res} ->
          extra =
            case format_derived_restore(Map.get(res, :derived, %{})) do
              "" -> ""
              s -> " (derived indexes: #{s})"
            end

          IO.puts(
            "restored #{name} store from #{slot} snapshot to height #{tip.height} (#{Hash.to_hex(tip.hash)})#{extra}"
          )
      end
    rescue
      e in Exnode.StorageError ->
        fail(Exception.message(e))
    end
  end

  defp format_derived_restore(derived) when is_map(derived) do
    derived
    |> Enum.sort()
    |> Enum.reject(fn {_name, status} -> status == :clean end)
    |> Enum.map_join(", ", fn
      {name, {:restored, slot}} -> "#{name}=restored(#{slot})"
      {name, :wiped} -> "#{name}=wiped"
    end)
  end

  @doc "`mix exnode.reconsider` and `bin/exnode-reconsider`."
  def reconsider(argv) do
    {opts, args} =
      OptionParser.parse!(argv,
        strict: [chain: :string, datadir: :string, all: :boolean, clear_halt: :boolean]
      )

    name = Keyword.get(opts, :chain, "mainnet")

    _chain =
      Enum.find(Exnode.ChainParams.networks(), &(Atom.to_string(&1) == name)) ||
        fail("unknown chain #{name}; expected one of #{inspect(Exnode.ChainParams.networks())}")

    datadir = opts |> Keyword.get(:datadir, "~/.exnode") |> Path.expand()
    chain_dir = Path.join(datadir, name)
    path = Path.join(chain_dir, "index")

    # Validate CLI hash arguments BEFORE touching flush.lock or opening RocksDB
    # (fail/1 calls System.halt(1), which bypasses `after` blocks).
    parsed_targets =
      if opts[:all] do
        []
      else
        Enum.map(args, &parse_hash_arg!/1)
      end

    case Exnode.Store.Guard.inspect_lock(chain_dir) do
      :clean ->
        :ok

      {:dirty, _} ->
        fail(
          "store at #{chain_dir} did not close cleanly (flush.lock present); " <>
            "run `mix exnode.restore --chain #{name} --datadir #{datadir}` first"
        )

      {:faulted, info} ->
        fail(
          "store at #{chain_dir} halted after a storage fault (#{inspect(info[:reason])}); " <>
            "investigate and restore before running reconsider"
        )

      {:corrupt_lock, reason} ->
        fail("store lock at #{chain_dir} is corrupt (#{inspect(reason)}); restore first")
    end

    {kv, mode, guard} = open_existing_store_for_reconsider(chain_dir, path)

    try do
      clear_halt? = Keyword.get(opts, :clear_halt, false)
      mutated? = false

      mutated? =
        case Exnode.Chain.State.halt_mark(kv) do
          nil ->
            IO.puts("block connection not halted")
            mutated?

          m when clear_halt? ->
            :ok = KV.write(kv, [{:delete, :meta, "halt"}], sync: true)
            IO.puts("cleared halt: #{inspect(m.reason)} (height #{m.height})")
            true

          m ->
            IO.puts(
              "HALTED since #{m.time} at height #{m.height} (#{Hash.to_hex(m.hash)}): #{inspect(m.reason)} " <>
                "(clear with --clear-halt)"
            )

            mutated?
        end

      marks =
        KV.fold_prefix(kv, :poisoned, <<>>, [], fn {k, v}, acc ->
          [{k, :erlang.binary_to_term(v)} | acc]
        end)

      targets =
        cond do
          opts[:all] -> Enum.map(marks, &elem(&1, 0))
          parsed_targets != [] -> parsed_targets
          true -> []
        end

      mutated? =
        if targets == [] do
          if marks == [] and not clear_halt?, do: IO.puts("no quarantined blocks")

          for {h, m} <- marks,
              do: IO.puts("#{Hash.to_hex(h)} height #{m.height} at #{m.time}: #{m.error}")

          mutated?
        else
          existing = MapSet.new(marks, &elem(&1, 0))
          present = targets |> Enum.uniq() |> Enum.filter(&MapSet.member?(existing, &1))

          if present == [] do
            mutated?
          else
            remaining = MapSet.size(existing) - length(present)

            ops =
              for(h <- present, do: {:delete, :poisoned, h}) ++
                [{:put, :meta, "poisoned_count", <<remaining::32>>}]

            :ok = KV.write(kv, ops, sync: true)
            for h <- present, do: IO.puts("cleared #{Hash.to_hex(h)}")
            true
          end
        end

      # Keep canonical snapshot aligned if reconsider mutated a snapshotted v2 store.
      if mutated? and mode == :canonical and
           match?(
             {:ok, _, _, _},
             Exnode.Store.Snapshot.latest_valid(Exnode.Store.Snapshot.snapshots_dir(chain_dir))
           ) do
        {:ok, _} = Exnode.Store.Snapshot.take_canonical_from_kv!(kv, chain_dir)
      end

      if guard != nil, do: Exnode.Store.Guard.mark_clean_close!(guard)
    after
      close_ok? = KV.close(kv) == :ok

      if guard != nil do
        if close_ok?,
          do: _ = Exnode.Store.Guard.release_clean!(guard),
          else: Exnode.Store.Guard.abandon(guard)
      end
    end
  end

  defp open_existing_store_for_reconsider(chain_dir, path) do
    mode =
      case KV.detect_mode(path) do
        {:ok, m} -> m
        {:error, reason} -> fail("cannot open store at #{path}: #{inspect(reason)}")
      end

    guard =
      if mode == :canonical do
        try do
          Exnode.Store.Guard.acquire!(chain_dir, name: "canonical", require_clean_mark: true)
        rescue
          e in Exnode.StorageError -> fail(Exception.message(e))
        end
      end

    case KV.open(path, create_if_missing: false, mode: mode, guard: guard) do
      {:ok, kv} ->
        {kv, mode, guard}

      {:error, reason} ->
        if guard != nil do
          Exnode.Store.Guard.mark_clean_close!(guard)
          Exnode.Store.Guard.release_clean!(guard)
        end

        fail("cannot open store at #{path}: #{inspect(reason)}")
    end
  end

  defp parse_hash_arg!(hex) do
    if is_binary(hex) and byte_size(hex) == 64 do
      case Base.decode16(hex, case: :mixed) do
        {:ok, _} -> Hash.from_hex(hex)
        :error -> fail("invalid block hash #{inspect(hex)}")
      end
    else
      fail("invalid block hash #{inspect(hex)}")
    end
  end
end
