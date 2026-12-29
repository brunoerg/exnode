defmodule Exnode.BulkIBD.P2P do
  @moduledoc """
  Live Bitcoin P2P feeder for `Exnode.BulkIBD` (PR 8: `--bulk-milestone-ibd`).

  Boots a self-contained P2P supervisor reusing Exnode's production P2P stack
  (`Headers`, `AddrMan`, `SyncState`, `BlockDownload` capped at `milestone`,
  `DecodeBudget`, `DecodeSup`, `Connman`, `PeerSup`, `Peer`) paired with
  `Exnode.BulkIBD.Receiver`:

  1. Syncs headers first until `milestone.hash` is authenticated on
     `HeaderIndex.best/1` at `milestone.height`.
  2. Downloads blocks `1..milestone.height` in parallel across peers (using
     `MSG_BLOCK` stripped-witness requests below `milestone.height - prune_keep`
     when `skip_witness: true`), authenticating and pre-encoding in `DecodeSup`
     workers and spooling sequentially into `Exnode.BulkIBD` Phase 1.
  3. Stops the temporary P2P supervisor as soon as block `milestone.height` is
     spooled (freeing all P2P sockets and RAM before Phase 2 starts).
  4. Executes `Exnode.BulkIBD.finish_phase2/1` (Phase 2a parallel bucket join,
     Phase 2b double-spend sort & SST emission, Phase 2c `IngestExternalFile` +
     `:blocks`/`:headers`/`Provenance` + canonical `Snapshot` + clean close).

  Once `sync/4` returns `{:ok, stats}`, the canonical store at `chain_dir` is
  clean-closed at height `milestone.height` and ready for immediate handover to
  `Exnode.Node` for full validation of `M + 1 .. tip`.
  """

  import Bitwise
  require Logger

  alias Exnode.{BulkIBD, ChainParams, Clock, Node}
  alias Exnode.BulkIBD.Receiver
  alias Exnode.Chain.{HeaderIndex, Headers}
  alias Exnode.Crypto.Hash
  alias Exnode.Node.Runtime

  alias Exnode.P2P.{
    AddrMan,
    BanMan,
    BlockDownload,
    BlockServing,
    Connman,
    DecodeBudget,
    HighBandwidth
  }

  alias Exnode.P2P.{Message, SyncState}
  alias Exnode.Store.Guard
  alias Exnode.Validation.Milestone

  @default_prune_keep 288
  @default_status_interval_ms 10_000
  @default_bulk_peers 24
  @default_bulk_window 2_048
  @default_bulk_max_per_peer 16
  @default_bulk_max_bytes 512 * 1024 * 1024
  @default_bulk_decode_budget_bytes 256 * 1024 * 1024
  @default_bulk_hedge_after_ms 1_500
  @default_bulk_max_stall_ms 4_000

  @doc """
  Returns `true` when `chain_dir` is a fresh datadir eligible for initial bulk
  milestone ingestion (no canonical `index/` store yet and no dirty `flush.lock`).
  Existing stores return `false` so normal `Exnode.Node` resume runs instead.
  """
  @spec eligible?(Path.t()) :: boolean()
  def eligible?(chain_dir) do
    not File.dir?(Path.join(chain_dir, "index")) and Guard.inspect_lock(chain_dir) == :clean
  end

  @doc """
  Runs a complete two-phase P2P bulk milestone IBD for `1..milestone.height`
  into a fresh canonical store at `chain_dir`.

  Returns `{:ok, stats}` or `{:error, reason}`.
  """
  @spec sync(Path.t(), ChainParams.t(), term(), keyword()) ::
          {:ok, BulkIBD.stats()} | {:error, term()}
  def sync(chain_dir, %ChainParams{} = params, milestone_spec, opts \\ []) do
    with {:ok, %Milestone{} = milestone} <- Milestone.parse(milestone_spec) do
      run_p2p_sync(chain_dir, params, milestone, opts)
    end
  end

  defp bulk_opts(opts) do
    skip_wit? = Keyword.get(opts, :skip_witness, false) == true

    base =
      Keyword.take(opts, [
        :cold_dir,
        :skip_witness,
        :prune_keep,
        :workers,
        :buckets,
        :spend_ranges,
        :undo_buckets,
        :kv_opts,
        :seg_opts,
        :snapshot
      ])

    if skip_wit? and not Keyword.has_key?(base, :prune_keep) do
      Keyword.put(base, :prune_keep, @default_prune_keep)
    else
      base
    end
  end

  defp run_p2p_sync(chain_dir, params, milestone, opts) do
    run_name = Keyword.get(opts, :name, Exnode.BulkIBD.Node)
    n = Node.names(run_name)
    Runtime.clear_stopping(run_name)

    b_opts = bulk_opts(opts)
    skip_wit? = Keyword.get(b_opts, :skip_witness, false) == true
    clock = Keyword.get_lazy(opts, :clock, &Clock.new/0)
    asmap = Node.resolve_asmap!(opts[:asmap], chain_dir)
    ref = make_ref()

    services =
      Message.service(:witness) |||
        if(skip_wit?,
          do: Message.service(:network_limited),
          else: Message.service(:network)
        ) |||
        if(Keyword.get(opts, :v2_transport, true), do: Message.service(:p2p_v2), else: 0)

    proxies = Exnode.P2P.Socks5.config(opts)
    onlynet = Keyword.get(opts, :onlynet)

    node_ctx = %{
      params: params,
      clock: clock,
      proxies: proxies,
      onlynet: onlynet,
      reachable_nets: Exnode.P2P.Socks5.reachable_nets(proxies, onlynet),
      headers: n.headers,
      addrman: n.addrman,
      banman: n.banman,
      sync: n.sync,
      chain_state: n.chain_state,
      block_download: n.block_download,
      block_serving: n.block_serving,
      tx_relay: nil,
      mempool: nil,
      high_bandwidth: n.high_bandwidth,
      decode_budget: n.decode_budget,
      decode_sup: n.decode_sup,
      local_nonces: n.local_nonces,
      services: services,
      filter_index: nil,
      asmap: asmap,
      user_agent: "/exnode:0.1.0/",
      serve_headers: Keyword.get(opts, :serve_headers, true)
    }

    if asmap do
      Logger.info("Using asmap version #{Exnode.P2P.ASMap.version_hex(asmap)} for IP bucketing")
    end

    bulk_peers = max(Keyword.get(opts, :bulk_peers, @default_bulk_peers), 1)
    default_full = max(1, div(bulk_peers * 3, 5))
    default_block_relay = max(0, bulk_peers - default_full)

    banlist_path =
      case Keyword.get(opts, :banlist_path) do
        nil -> Path.join(chain_dir, "banlist.json")
        path -> Path.expand(path, chain_dir)
      end

    banman_opts =
      [
        name: n.banman,
        magic: params.magic,
        clock: clock,
        discouraged_path: Path.join(chain_dir, "discouraged.dat"),
        banlist_path: banlist_path
      ] ++ Keyword.take(opts, [:bantime, :static_bans])

    connman_opts =
      [
        name: n.connman,
        node: node_ctx,
        node_name: run_name,
        peer_sup: n.peer_sup,
        banman: n.banman,
        magic: params.magic,
        max_outbound_full_relay: Keyword.get(opts, :max_outbound_full_relay, default_full),
        max_block_relay: Keyword.get(opts, :max_block_relay, default_block_relay),
        anchors_path: Path.join(chain_dir, "anchors.dat")
      ] ++
        Keyword.take(opts, [
          :connect,
          :max_connections,
          :proxy,
          :onion,
          :proxy_randomize,
          :onlynet
        ])

    decode_budget_bytes =
      Keyword.get(opts, :decode_budget_bytes, @default_bulk_decode_budget_bytes)

    bd_opts = [
      name: n.block_download,
      headers: n.headers,
      chain: n.chain_state,
      params: params,
      clock: clock,
      milestone: milestone,
      window: Keyword.get(opts, :window, @default_bulk_window),
      max_per_peer: Keyword.get(opts, :max_per_peer, @default_bulk_max_per_peer),
      max_bytes: Keyword.get(opts, :max_bytes, @default_bulk_max_bytes),
      hedge_after_ms: Keyword.get(opts, :hedge_after_ms, @default_bulk_hedge_after_ms),
      max_stall_ms: Keyword.get(opts, :max_stall_ms, @default_bulk_max_stall_ms)
    ]

    children = [
      {Headers, name: n.headers, params: params, kv: nil, now: fn -> Clock.now(clock) end},
      Supervisor.child_spec(
        {Receiver,
         name: n.chain_state,
         owner: self(),
         ref: ref,
         headers: n.headers,
         listeners: [n.block_download, n.connman],
         block_download: n.block_download,
         chain_dir: chain_dir,
         params: params,
         milestone: milestone,
         bulk_opts: b_opts},
        restart: :temporary
      ),
      {AddrMan,
       name: n.addrman,
       path: Path.join(chain_dir, "peers.dat"),
       magic: params.magic,
       asmap: asmap,
       clock: fn -> Clock.now(clock) end},
      {BanMan, banman_opts},
      {SyncState, name: n.sync},
      {BlockDownload, bd_opts},
      {HighBandwidth, name: n.high_bandwidth},
      {BlockServing, name: n.block_serving},
      {Task.Supervisor, name: n.decode_sup},
      {DecodeBudget, name: n.decode_budget, bytes: decode_budget_bytes},
      {Registry, keys: :unique, name: n.local_nonces},
      {DynamicSupervisor, name: n.peer_sup, strategy: :one_for_one},
      {Connman, connman_opts}
    ]

    t0 = System.monotonic_time(:second)
    status_interval = Keyword.get(opts, :status_interval, @default_status_interval_ms)
    status_file = Keyword.get(opts, :status_file)
    timeout_ms = Keyword.get(opts, :timeout_ms, :infinity)

    deadline =
      if timeout_ms == :infinity,
        do: :infinity,
        else: System.monotonic_time(:millisecond) + timeout_ms

    case Supervisor.start_link(children,
           strategy: :rest_for_one,
           max_restarts: 5,
           max_seconds: 60
         ) do
      {:ok, sup} ->
        sup_ref = Process.monitor(sup)

        # The Receiver is a `:temporary` child: if it exits (a crash in
        # Phase 1, or a restart of `Headers` under `:rest_for_one`) nobody
        # restarts it and the supervisor stays up, so only its own DOWN ends
        # the wait. Its done/failed messages are sent before it exits, so they
        # arrive before that DOWN. If it is already gone (it died between the
        # start and here), a DOWN is queued for it the same way.
        recv_ref =
          case Process.whereis(n.chain_state) do
            pid when is_pid(pid) ->
              Process.monitor(pid)

            nil ->
              r = make_ref()
              send(self(), {:DOWN, r, :process, nil, :noproc})
              r
          end

        w = %{
          ref: ref,
          sup: sup,
          sup_ref: sup_ref,
          recv_ref: recv_ref,
          n: n,
          milestone: milestone,
          t0: t0,
          interval: status_interval,
          status_file: status_file,
          deadline: deadline
        }

        try do
          phase1 = await_phase1(w)
          Process.demonitor(recv_ref, [:flush])

          case phase1 do
            {:ok, bundle} ->
              # Read before the stop: the header tree dies with its `Headers` owner.
              above = headers_above_milestone(n.headers, milestone)
              bundle = Map.put(bundle, :staging_headers, above)
              stop_p2p_sup(sup, sup_ref, run_name)

              if above != [] do
                Logger.info(
                  "bulk milestone IBD: carrying #{length(above)} header(s) above the " <>
                    "milestone (to height #{List.last(above).height}) over to the node"
                )
              end

              Logger.info(
                "bulk milestone IBD Phase 1 complete (#{bundle.p1.blocks} blocks in " <>
                  "#{Float.round(bundle.p1.elapsed_ms / 1000, 2)}s); " <>
                  "starting Phase 2 parallel hash-join & SST bulk ingest..."
              )

              case run_phase2(bundle) do
                {:ok, stats} ->
                  Logger.info(
                    "bulk milestone IBD complete: #{stats.blocks} blocks, #{stats.txs} txs, " <>
                      "#{stats.inputs} inputs in #{Float.round(stats.total_ms / 1000, 2)}s " <>
                      "(P1=#{stats.phase1_ms}ms P2a=#{stats.phase2a_ms}ms " <>
                      "P2b=#{stats.phase2b_ms}ms P2c=#{stats.phase2c_ms}ms)"
                  )

                  {:ok, stats}

                {:error, _} = err ->
                  err
              end

            {:error, reason} ->
              stop_p2p_sup(sup, sup_ref, run_name)
              discard_phase1(ref)
              {:error, reason}
          end
        after
          Runtime.clear_stopping(run_name)
          Runtime.delete_handle({Exnode.Chain.Headers, n.headers})
          Runtime.delete_handle({Exnode.Chain.State, n.chain_state})
        end

      {:error, reason} ->
        {:error, {:p2p_sup_start_failed, reason}}
    end
  end

  # A Phase 1 that completed just after the wait ended (e.g. on a timeout) already
  # made this process a holder of the store's OS lock.
  defp discard_phase1(ref) do
    receive do
      {:bulk_phase1_done, ^ref, bundle} -> BulkIBD.abort_phase2(bundle)
    after
      0 -> :ok
    end
  end

  # `finish_phase2/1` cleans up and re-raises on an exception; the caller
  # expects `{:error, reason}` for every failure.
  defp run_phase2(bundle) do
    BulkIBD.finish_phase2(bundle)
  rescue
    e ->
      Logger.error(
        "bulk milestone IBD Phase 2 crashed: " <> Exception.format(:error, e, __STACKTRACE__)
      )

      {:error, {:phase2_crashed, e}}
  catch
    kind, reason ->
      Logger.error(
        "bulk milestone IBD Phase 2 crashed: " <> Exception.format(kind, reason, __STACKTRACE__)
      )

      {:error, {:phase2_crashed, {kind, reason}}}
  end

  defp await_phase1(%{ref: ref, sup: sup, sup_ref: sup_ref, recv_ref: recv_ref} = w) do
    wait_ms =
      case w.deadline do
        :infinity -> w.interval
        dl -> max(0, min(w.interval, dl - System.monotonic_time(:millisecond)))
      end

    receive do
      {:bulk_phase1_done, ^ref, bundle} ->
        {:ok, bundle}

      {:bulk_phase1_failed, ^ref, reason} ->
        {:error, reason}

      {:DOWN, ^recv_ref, :process, _pid, reason} ->
        {:error, {:receiver_exited, reason}}

      {:DOWN, ^sup_ref, :process, ^sup, reason} ->
        {:error, {:p2p_sup_exited, reason}}
    after
      wait_ms ->
        if w.deadline != :infinity and System.monotonic_time(:millisecond) >= w.deadline do
          {:error, :phase1_timeout}
        else
          log_phase1_status(w.n, w.milestone, w.t0, w.status_file)
          await_phase1(w)
        end
    end
  end

  # The best header chain from `milestone.height + 1` to the best header, in
  # height order, or `[]` when the best chain does not descend from the milestone.
  defp headers_above_milestone(headers, %Milestone{height: mh, hash: mhash}) do
    idx = Headers.index(headers)
    best = HeaderIndex.best(idx)

    with true <- best.height > mh,
         %{hash: ^mhash} <- HeaderIndex.ancestor(idx, best, mh) do
      collect_down_to(idx, best, mh, [])
    else
      _ -> []
    end
  catch
    _, _ -> []
  end

  defp collect_down_to(_idx, %{height: h}, mh, acc) when h <= mh, do: acc

  defp collect_down_to(idx, e, mh, acc),
    do: collect_down_to(idx, HeaderIndex.prev(idx, e), mh, [e | acc])

  defp stop_p2p_sup(sup, sup_ref, run_name) do
    Runtime.mark_stopping(run_name)

    if Process.alive?(sup) do
      try do
        Supervisor.stop(sup, :normal, 30_000)
      catch
        :exit, _ -> :ok
      end
    end

    receive do
      {:DOWN, ^sup_ref, :process, ^sup, _} -> :ok
    after
      1_000 -> Process.demonitor(sup_ref, [:flush])
    end
  end

  defp log_phase1_status(n, milestone, t0, status_file) do
    try do
      prog = Receiver.progress(n.chain_state)
      best = Headers.best_header(n.headers)
      peers = Connman.peers(n.connman)
      ready = Enum.count(peers, fn {_, p} -> p.ready end)
      elapsed = max(System.monotonic_time(:second) - t0, 1)
      pct = Float.round(prog.height * 100.0 / max(milestone.height, 1), 1)
      bps = Float.round(prog.height / elapsed, 1)
      tps = round(prog.txs / elapsed)

      IO.puts(
        "[bulk-ibd #{elapsed}s] phase=1 height=#{prog.height}/#{milestone.height} (#{pct}%) " <>
          "best_header=#{best.height} #{Hash.to_hex(best.hash)} " <>
          "peers=#{ready}/#{map_size(peers)} buf=#{prog.buffered}" <>
          "(#{div(prog.buffered_bytes, 1_048_576)}MiB) " <>
          "rate=#{bps}blk/s #{tps}tx/s"
      )

      if status_file do
        tmp = status_file <> ".tmp"

        File.write!(
          tmp,
          Jason.encode!(%{
            phase: "bulk_ibd_phase1",
            tip_height: prog.height,
            milestone_height: milestone.height,
            best_header_height: best.height,
            best_header_hash: Hash.to_hex(best.hash),
            peers_ready: ready,
            peers_total: map_size(peers),
            buffered_blocks: prog.buffered,
            buffered_bytes: prog.buffered_bytes,
            txs_spooled: prog.txs,
            time: System.os_time(:second)
          })
        )

        File.rename!(tmp, status_file)
      end
    catch
      _, _ -> :ok
    end
  end
end
