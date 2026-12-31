defmodule Exnode.Chain.State do
  @moduledoc """
  Chain state: owns the archive and decides which blocks count. Mirrors
  Core v32.1 `Chainstate::ActivateBestChain`, `ConnectTip`, `DisconnectTip`
  and `InvalidBlockFound`.

  * Received blocks are kept on disk (`pending`) until connected (`submit_block/3`).
  * After each submission, the chain moves to the most-work candidate whose
    blocks are all available and not failed, preferring the earliest
    activatable body at equal work (Core nSequenceId). Candidates include
    pending blocks and archived-but-disconnected blocks, rebuilt at startup.
  * A block failing validation is marked failed in the header tree, unless
    the failure is MUTATED (Core does not mark those), and activation is
    retried so the node can fall back to another branch.

  Validation per block: `CheckBlock` + `ContextualCheckBlockHeader` (already
  done at header acceptance) + `ContextualCheckBlock` + `ConnectBlock`.

  Batching (Core `FlushStateToDisk` role): connected blocks stay in the
  archive's in-memory batch and are committed together (`commit/1`) when the
  batch reaches `@batch_blocks` blocks or `@batch_bytes` (options
  `:batch_blocks` / `:batch_bytes`), when the oldest is `@batch_ms` old
  (`@batch_ms_behind` while the tip is at least `@near_tip_blocks` behind
  the best header, option `:near_tip_blocks`), when no header has more work
  than the tip, when a reorg has overtaken the branch it left, near the best
  header before the mempool is told of the blocks, before any
  disconnect or rejection, and on shutdown. A block's
  `pending` copy is deleted in the same KV batch that commits it, so a crash
  loses nothing that cannot be reconnected from `pending`.

  Public ETS view (`Exnode.Chain.View`), quarantine & halt persistence
  (`Exnode.Chain.Quarantine`), and callback / periodic perf telemetry
  (`Exnode.Chain.Telemetry`) live in dedicated submodules.
  """
  use GenServer
  require Logger

  alias Exnode.Archive

  alias Exnode.Chain.{
    GcProbe,
    HeaderIndex,
    Headers,
    Outcome,
    Prefetch,
    Provenance,
    Quarantine,
    Telemetry,
    View
  }

  alias Exnode.Clock
  alias Exnode.Codec.Block
  alias Exnode.Consensus.Pow
  alias Exnode.Crypto.Hash
  alias Exnode.StorageError
  alias Exnode.Store.{Guard, KV, Snapshot}
  alias Exnode.Validation.Block, as: BlockRules
  alias Exnode.Validation.{Connect, Milestone, Policy, ScriptExec, Scripts, Signet}

  @batch_blocks 1024
  @batch_bytes 64 * 1024 * 1024
  @snapshot_every_commits 16
  @batch_ms 5_000
  @batch_ms_behind 300_000
  @near_tip_blocks 128
  @gc_bytes 256 * 1024 * 1024
  @prefetch_depth 8
  @activation_step 32
  @pipeline_depth 8
  @pipeline_bytes 256 * 1024 * 1024
  @pending_memory_bytes 512 * 1024 * 1024
  @turn_ms 50
  @min_blocks_to_keep 288

  defstruct [
    :p,
    :headers,
    :a,
    :kv,
    :staging_kv,
    :guard,
    :chain_dir,
    :durable_epoch,
    :view,
    :exec,
    :exec_private,
    :script_engine,
    :assume_valid,
    :policy,
    :rule_override,
    :test_script_hook,
    :test_archive_hook,
    :test_archive_prep_hook,
    :crash_dir,
    :monitor,
    :availability,
    :last_failure,
    :clock,
    :mempool,
    :mempool_activity,
    :reorg_work,
    # The most work of a tip that was disconnected (which is committed at
    # once), until a tip with more is committed.
    :left_work,
    :plan,
    :pf_wait_since,
    :perf,
    :gc_probe,
    :pending_ets,
    pending_memory_bytes: 0,
    pending_mem_bytes: 0,
    pending_disk: MapSet.new(),
    async_commit: false,
    flushing: nil,
    canonical_headers_count: 0,
    blocks: MapSet.new(),
    script_stats: %{checked: 0, skipped: 0},
    test_skip_scripts: false,
    poisoned: MapSet.new(),
    halted: false,
    round_connected: [],
    round_rejected: [],
    uncommitted: [],
    batch_blocks: @batch_blocks,
    batch_bytes: @batch_bytes,
    batch_ms: @batch_ms,
    batch_ms_behind: @batch_ms_behind,
    near_tip_blocks: @near_tip_blocks,
    snapshots: true,
    snapshot_every_commits: @snapshot_every_commits,
    commits_since_snapshot: 0,
    prefetch_depth: @prefetch_depth,
    prefetch_read_handles: nil,
    pf_stats: %{used: 0, revalidated: 0, reval_dropped: 0, stale: 0, none: 0},
    pf_logged: %{used: 0, revalidated: 0, reval_dropped: 0, stale: 0, none: 0},
    pf_work: %{},
    cs_work: %{},
    pf_window: %{},
    cs_window: %{},
    catch_up_chunk: 128,
    commit_at_tip: true,
    checked: MapSet.new(),
    authenticated: MapSet.new(),
    provenance: nil,
    activation_step: @activation_step,
    turn_ms: @turn_ms,
    pipeline_depth: @pipeline_depth,
    pipeline_bytes: @pipeline_bytes,
    archive_prep: true,
    plan_seq: 0,
    drive_queued: false,
    retarget: true,
    waiters: [],
    current_blocks: %{},
    rejected_seen: %{},
    pstats: %{},
    sources: %{},
    listeners: [],
    disconnected: MapSet.new(),
    next_sequence: 2,
    unlinked: %{},
    mempool_events: [],
    gc_bytes: 0,
    turn_retired: 0
  ]

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @doc """
  Submits a block (decoded `%Block{}`). Returns
  `{:ok, :connected | :stored | :duplicate | :skipped}` or `{:error, {result, reason}}`.
  """
  def submit_block(server, %Block{} = b, opts \\ []) do
    o = %{
      checked: Keyword.get(opts, :checked),
      contextual: Keyword.get(opts, :contextual),
      authenticated: Keyword.get(opts, :authenticated),
      defer: Keyword.get(opts, :defer, false),
      requested: Keyword.get(opts, :requested, false),
      source: Keyword.get(opts, :source)
    }

    GenServer.call(server, {:submit, b, o}, Keyword.get(opts, :timeout, :infinity))
  end

  @doc """
  Deferred IBD submission of an already-checked raw block: sends only
  `header` and `raw` (not the multi-MB decoded `%Block{}` struct tree) so
  `Chain.State` avoids copying and GC-scanning decoded blocks on receipt.
  `opts` must include `:checked` (and `:contextual` when `:checked == :ok`)
  or `:authenticated` (for milestone blocks).
  """
  def submit_raw_block(server, %Exnode.Codec.Header{} = header, raw, opts \\ [])
      when is_binary(raw) do
    o = %{
      checked: Keyword.get(opts, :checked),
      contextual: Keyword.get(opts, :contextual),
      authenticated: Keyword.get(opts, :authenticated),
      pre: Keyword.get(opts, :pre),
      defer: true,
      requested: Keyword.get(opts, :requested, false),
      source: Keyword.get(opts, :source)
    }

    GenServer.call(
      server,
      {:submit, %Block{header: header, txs: nil, raw: raw}, o},
      Keyword.get(opts, :timeout, :infinity)
    )
  end

  @doc """
  Cheap P2P preflight before parallel `CheckBlock` or `authenticate_block`:
  returns `:check` (full validation), `{:authenticate, prev, check_witness?}`
  (milestone authentication), or the duplicate/quarantine/header-error/storage-gate
  reply submission would return.
  """
  def precheck_block(server, header, requested),
    do: GenServer.call(server, {:precheck_block, header, requested}, :infinity)

  @doc """
  Core `CheckBlock` for `b`, run by the caller (a peer process, in parallel
  with other peers) instead of the chain state.

  `opts` are passed to `BlockRules.check_block/3` (e.g. `:check_merkle`);
  `:script_engine` selects the `Exnode.ScriptEngine` module for the signet
  check (default `Exnode.ScriptEngine.default/0`).
  """
  def check_block(%Block{} = b, p, opts \\ []) do
    engine = Keyword.get(opts, :script_engine) || Exnode.ScriptEngine.default()

    BlockRules.check_block(
      b,
      p,
      Keyword.put(opts, :signet_check, &Signet.check(&1, p, engine))
    )
  end

  @doc """
  Milestone block authentication for `b` (PoW, structural safety, Merkle root,
  CVE-2012-2459 / 64-byte leaf ambiguity, and witness commitment), run by the
  caller in parallel before submission.

  When `check_witness: false` (opt-in `--prune-witness` + `MSG_BLOCK` mode),
  witness commitment verification is skipped only when the block carries no
  witness data; blocks arriving with witness data still verify it.
  """
  def authenticate_block(%Block{} = b, prev, p, opts \\ []) do
    check_witness =
      if Keyword.get(opts, :witness_checked, false) do
        false
      else
        Keyword.get(opts, :check_witness, true) or Enum.any?(b.txs, & &1.has_witness)
      end

    BlockRules.authenticate_block(b, prev, p,
      check_pow: Keyword.get(opts, :check_pow, true),
      check_merkle: Keyword.get(opts, :check_merkle, true),
      check_witness: check_witness
    )
  end

  @doc "Returns the durable canonical validation provenance map."
  def provenance(server), do: GenServer.call(server, :provenance, 5_000)

  @doc "Returns the active `Exnode.Validation.Policy`."
  def sync_policy(server), do: GenServer.call(server, :sync_policy, 5_000)

  @doc """
  Prefetch counters since start (tests, diagnostics): blocks whose answers
  were `used` (same epoch), `revalidated` over one commit (`reval_dropped`
  answers dropped), `stale`, or `none` (no prefetch for the block).
  """
  def prefetch_stats(server), do: GenServer.call(server, :prefetch_stats, 5_000)

  @doc """
  Work counters since start (tests, diagnostics): `%{prefetch, chain_state,
  pipeline, exec}`.
  """
  def work_stats(server), do: GenServer.call(server, :work_stats, 5_000)

  @doc "Blocks prefetched ahead when the caller does not set `prefetch_depth`."
  def default_prefetch_depth, do: @prefetch_depth

  @doc "Default commit batch limits: `{blocks, bytes}`."
  def default_batch_limits, do: {@batch_blocks, @batch_bytes}

  @doc "Default IBD canonical snapshot cadence in commits (always 1 near tip and on clean shutdown)."
  def default_snapshot_every_commits, do: @snapshot_every_commits

  @doc "Default in-memory pending block budget in split-store mode (512 MiB)."
  def default_pending_memory_bytes, do: @pending_memory_bytes

  @doc "The node's chain-state minimum heap (words, 128 MiB)."
  def default_min_heap_size, do: div(128 * 1024 * 1024, :erlang.system_info(:wordsize))

  @doc "The node's chain-state minimum binary virtual heap (words)."
  def default_min_bin_vheap_size, do: 10_000_000_000

  def tip(server), do: GenServer.call(server, :tip, :infinity)
  def have_block?(server, hash), do: GenServer.call(server, {:have?, hash}, 5_000)

  @doc "The subset of `hashes` whose block data we have (in memory or archived)."
  def have_many(server, hashes), do: GenServer.call(server, {:have_many, hashes}, :infinity)

  # --- view & quarantine delegations -------------------------------------------

  defdelegate view(server), to: View
  defdelegate view_reader(view), to: View
  defdelegate reader(server), to: View
  defdelegate view_committed(view), to: View
  defdelegate view_halted(view), to: View
  defdelegate view_policy(view), to: View
  defdelegate view_tip(view), to: View
  defdelegate view_ibd?(view, idx, now, params), to: View
  defdelegate view_have?(view, hash), to: View
  defdelegate view_have_many(view, hashes), to: View
  defdelegate halt_mark(kv), to: Quarantine

  @doc "Runs `fun.(archive)` inside the chain-state process (the archive's file handles belong to it)."
  def with_archive(server, fun), do: GenServer.call(server, {:with_archive, fun}, :infinity)

  @doc false
  # Test only: runs `fun.(archive)` without committing the batch first.
  def peek_archive(server, fun), do: GenServer.call(server, {:peek_archive, fun}, :infinity)

  @doc """
  The mempool's view of the chain (Core `CCoinsViewCache` at the tip):
  `{tip, %{outpoint => {:ok, coin} | :missing}}`. Reads lock-free through the
  published `Chain.View` seqlock (overlay + committed reader) when `server` is
  a registered name, falling back to a `GenServer.call` on contention or for
  unnamed test PIDs.
  """
  def mempool_view(server, outpoints) do
    {ok, bad} = Enum.split_with(outpoints, fn {_, v} -> is_integer(v) and v in 0..0xFFFFFFFF end)

    {tip, found} =
      case View.view(server) do
        nil ->
          GenServer.call(server, {:mempool_view, ok}, :infinity)

        view ->
          case View.resolve_active(view, ok) do
            {:ok, res} -> res
            :retry -> GenServer.call(server, {:mempool_view, ok}, :infinity)
          end
      end

    {tip, Enum.reduce(bad, found, &Map.put(&2, &1, :missing))}
  end

  @doc """
  Clears quarantine marks (`:all` or one block hash) once the cause is
  fixed. Returns the hashes cleared.
  """
  def reconsider_poisoned(server, which \\ :all),
    do: GenServer.call(server, {:reconsider_poisoned, which}, :infinity)

  @doc "The quarantined block hashes."
  def poisoned(server), do: GenServer.call(server, :poisoned, 5_000)

  @doc """
  Clears a durable halt (shadow divergence): deletes the mark and resumes
  block connection, held blocks included. Returns the halt reason cleared,
  or `:not_halted`.
  """
  def clear_halt(server), do: GenServer.call(server, :clear_halt, :infinity)

  @doc "Commits the archive batch now."
  def commit_now(server), do: GenServer.call(server, :commit, :infinity)

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    Process.flag(:message_queue_data, :off_heap)
    if n = opts[:min_heap_size], do: Process.flag(:min_heap_size, n)
    if n = opts[:min_bin_vheap_size], do: Process.flag(:min_bin_vheap_size, n)
    gc_probe = if opts[:gc_probe], do: GcProbe.start()
    p = Keyword.fetch!(opts, :params)
    headers = Keyword.fetch!(opts, :headers)

    kv =
      case Keyword.fetch(opts, :kv) do
        {:ok, kv} -> kv
        :error -> Exnode.Node.Runtime.kv(Keyword.fetch!(opts, :node_name))
      end

    staging_kv =
      case Keyword.fetch(opts, :staging_kv) do
        {:ok, skv} ->
          skv

        :error ->
          if node_name = opts[:node_name],
            do: Exnode.Node.Runtime.staging_kv(node_name) || kv,
            else: kv
      end

    guard = Keyword.get(opts, :guard, kv.guard)
    chain_dir = Keyword.get(opts, :chain_dir)
    snapshots? = Keyword.get(opts, :snapshots, true) and chain_dir != nil

    Guard.hold!(guard)
    if chain_dir != nil, do: Guard.clear_clean_close!(guard)

    strict_clean? =
      case Keyword.get(opts, :boot_open) do
        nil -> Keyword.get(opts, :strict_clean, false)
        ref -> :atomics.compare_exchange(ref, 1, 0, 1) == :ok
      end

    durable_epoch = :atomics.new(1, signed: false)

    a =
      Archive.open(
        kv,
        Keyword.fetch!(opts, :hot),
        Keyword.get(opts, :cold),
        p.genesis,
        [
          max: opts[:segment_max],
          cache_bytes: opts[:cache_bytes],
          prune_keep: if(opts[:prune_witness], do: opts[:prune_keep] || 288),
          segwit_height: p.segwit_height,
          strict_clean: strict_clean?,
          defer_prune: snapshots?,
          clock: opts[:clock]
        ]
        |> Enum.reject(&is_nil(elem(&1, 1)))
      )
      |> note_durable(durable_epoch)

    canonical_headers_count =
      case KV.get(kv, :meta, Headers.headers_count_key()) do
        {:ok, <<n::32>>} -> n
        :not_found -> KV.fold_keys(kv, :headers, <<>>, 0, fn _, acc -> acc + 1 end)
      end

    # Ensure a fresh datadir immediately has a valid genesis snapshot on disk
    # so even a crash at height 0 can be restored cleanly.
    if snapshots? and
         match?(
           {:error, :no_valid_snapshot},
           Snapshot.latest_valid(Snapshot.snapshots_dir(chain_dir))
         ) do
      {:ok, _safe} = take_canonical_snapshot!(a, chain_dir)
    end

    script_engine = Keyword.get(opts, :script_engine) || Exnode.ScriptEngine.default()

    {exec, private} =
      case Keyword.get(opts, :script_exec) do
        nil ->
          {:ok, pid} =
            ScriptExec.start_private(
              self(),
              [engine: script_engine] ++
                (Keyword.take(opts, [:script_workers, :script_run])
                 |> Enum.map(fn
                   {:script_workers, n} -> {:workers, n}
                   {:script_run, f} -> {:run, f}
                 end))
            )

          {pid, Process.monitor(pid)}

        exec ->
          {exec, nil}
      end

    view = View.new(kv, opts[:name])

    policy = Policy.new(opts, p)
    View.put_policy(view, policy)
    provenance = Provenance.load(kv)

    if policy.sync_mode == :milestone do
      if policy.milestone_skip_witness do
        cutoff = max(policy.milestone.height - policy.prune_keep, 0)

        Logger.info(
          "milestone synchronization enabled: milestone=#{Milestone.format(policy.milestone)} " <>
            "(opt-in MSG_BLOCK witness-skip mode active for authenticated ancestors at height <= #{cutoff}; " <>
            "last #{policy.prune_keep} block(s) before milestone retain full witness verification)"
        )
      else
        Logger.info(
          "milestone synchronization enabled: milestone=#{Milestone.format(policy.milestone)} " <>
            "(historical consensus validation bypassed only for authenticated ancestors on the best header chain)"
        )
      end
    else
      if msg = Provenance.warning(provenance) do
        Logger.warning(
          "#{msg} Starting in :full mode validates new blocks beyond tip without retroactively validating historical blocks."
        )
      end
    end

    split? = kv != staging_kv

    pending_memory_bytes =
      Keyword.get(opts, :pending_memory_bytes, if(split?, do: @pending_memory_bytes, else: 0))

    pending_ets =
      if pending_memory_bytes > 0,
        do: :ets.new(:pending_blocks, [:set, :protected, read_concurrency: true]),
        else: nil

    monitor = Keyword.get(opts, :shadow_monitor)

    async_commit =
      case Keyword.get(opts, :async_commit) do
        nil -> split? and monitor == nil
        v -> v == true
      end

    st = %__MODULE__{
      p: p,
      headers: headers,
      a: a,
      kv: kv,
      staging_kv: staging_kv,
      pending_ets: pending_ets,
      pending_memory_bytes: pending_memory_bytes,
      async_commit: async_commit,
      guard: guard,
      chain_dir: chain_dir,
      durable_epoch: durable_epoch,
      canonical_headers_count: canonical_headers_count,
      view: view,
      exec: exec,
      exec_private: private && {exec, private},
      script_engine: script_engine,
      assume_valid: policy.assume_valid,
      policy: policy,
      provenance: provenance,
      rule_override: Keyword.get(opts, :rule_override),
      test_skip_scripts: Keyword.get(opts, :test_skip_scripts, false),
      test_script_hook: Keyword.get(opts, :test_script_hook),
      test_archive_hook: Keyword.get(opts, :test_archive_hook),
      test_archive_prep_hook: Keyword.get(opts, :test_archive_prep_hook),
      crash_dir:
        Keyword.get_lazy(opts, :crash_dir, fn ->
          Path.join(Path.dirname(Keyword.fetch!(opts, :hot)), "crashes")
        end),
      monitor: Keyword.get(opts, :shadow_monitor),
      batch_blocks: Keyword.get(opts, :batch_blocks, @batch_blocks),
      batch_bytes: Keyword.get(opts, :batch_bytes, @batch_bytes),
      batch_ms: Keyword.get(opts, :batch_ms, @batch_ms),
      batch_ms_behind: Keyword.get(opts, :batch_ms_behind, @batch_ms_behind),
      near_tip_blocks: Keyword.get(opts, :near_tip_blocks, @near_tip_blocks),
      snapshots: snapshots?,
      snapshot_every_commits:
        max(1, Keyword.get(opts, :snapshot_every_commits, @snapshot_every_commits)),
      prefetch_depth: Keyword.get(opts, :prefetch_depth, @prefetch_depth),
      prefetch_read_handles: Keyword.get(opts, :prefetch_read_handles),
      catch_up_chunk: Keyword.get(opts, :catch_up_chunk, 128),
      commit_at_tip: Keyword.get(opts, :commit_at_tip, true),
      activation_step: Keyword.get(opts, :activation_step, @activation_step),
      turn_ms: Keyword.get(opts, :turn_ms, @turn_ms),
      pipeline_depth: Keyword.get(opts, :pipeline_depth, @pipeline_depth),
      pipeline_bytes: Keyword.get(opts, :pipeline_bytes, @pipeline_bytes),
      archive_prep: Keyword.get(opts, :archive_prep, true),
      listeners: Keyword.get(opts, :listeners, []),
      availability: :ets.new(:block_availability, [:set, :private]),
      clock: Keyword.get(opts, :clock),
      mempool: Keyword.get(opts, :mempool),
      mempool_activity: Keyword.get(opts, :mempool_activity),
      gc_probe: gc_probe,
      halted: Quarantine.load_halt(kv, view),
      poisoned: Quarantine.load_poisoned(kv, view)
    }

    st =
      st
      |> load_candidates()
      |> load_pending()
      |> drive_until_idle()
      |> maybe_commit()
      |> publish()

    Clock.schedule_tick(st.clock, @batch_ms, :commit_tick)
    {:ok, st, {:continue, :shadow_catch_up}}
  end

  @impl true
  def handle_continue(:shadow_catch_up, %__MODULE__{monitor: nil} = st), do: {:noreply, st}

  def handle_continue(:shadow_catch_up, st) do
    {:ok, {sh, shash}} = Exnode.Shadow.Monitor.shadow_tip(st.monitor)
    st = commit(st)
    tip = Archive.tip(st.a)

    if sh > tip.height do
      Exnode.Shadow.Monitor.set_ahead(st.monitor, {sh, shash})
    else
      a = st.a

      start =
        if Archive.id_at(a, sh) && Archive.block_record!(a, Archive.id_at(a, sh)).hash == shash,
          do: sh + 1,
          else: 1

      catch_up(st, start, tip.height)
    end

    {:noreply, flush_round(%{st | round_connected: []})}
  end

  defp catch_up(_st, from, to) when from > to, do: :ok

  defp catch_up(st, from, to) do
    stop = min(to, from + st.catch_up_chunk - 1)

    blocks =
      for h <- from..stop//1,
          id = Archive.id_at(st.a, h),
          do: {Archive.block_record!(st.a, id).hash, Archive.read_block(st.a, id)}

    if Enum.any?(blocks, &match?({_, {:error, _}}, &1)) do
      Logger.error("shadow catch-up impossible from height #{from}: witness data pruned; halting")
      GenServer.cast(self(), {:halt, :shadow_behind_pruned})
    else
      Logger.info("shadow catch-up: feeding archived blocks #{from}..#{stop}")
      Exnode.Shadow.Monitor.round(st.monitor, blocks, [], elem(List.last(blocks), 0))
      catch_up(st, stop + 1, to)
    end
  end

  defp publish(st) do
    View.publish(st.view, st.a)
    st
  end

  defp publish_meta(st) do
    View.publish_meta(st.view, st.a)
    st
  end

  defp hold(st, hash, %Block{raw: raw}, pre) do
    st = store_pending(st, hash, raw, pre)
    View.hold(st.view, hash)
    %{st | blocks: MapSet.put(st.blocks, hash), retarget: true} |> received_block(hash)
  end

  defp store_pending(%__MODULE__{pending_ets: ets} = st, hash, raw, pre)
       when ets != nil and is_binary(raw) do
    prev_sz =
      case :ets.lookup(ets, hash) do
        [{_, prev_raw, prev_pre}] -> byte_size(prev_raw) + Archive.pre_encode_bytes(prev_pre)
        [] -> 0
      end

    entry_sz = byte_size(raw) + Archive.pre_encode_bytes(pre)
    next_bytes = st.pending_mem_bytes - prev_sz + entry_sz

    if next_bytes <= st.pending_memory_bytes do
      :ets.insert(ets, {hash, raw, pre})
      %{st | pending_mem_bytes: next_bytes}
    else
      :ok = KV.write(st.staging_kv, [{:put, :pending, hash, raw}], sync: false)
      %{st | pending_disk: MapSet.put(st.pending_disk, hash)}
    end
  end

  defp store_pending(st, hash, raw, _pre) do
    :ok = KV.write(st.staging_kv, [{:put, :pending, hash, raw}], sync: false)
    %{st | pending_disk: MapSet.put(st.pending_disk, hash)}
  end

  defp drop_pending_mem(%__MODULE__{pending_ets: nil} = st, _hash), do: st

  defp drop_pending_mem(%__MODULE__{pending_ets: ets} = st, hash) do
    case :ets.take(ets, hash) do
      [{_, raw, pre}] ->
        sz = byte_size(raw) + Archive.pre_encode_bytes(pre)
        %{st | pending_mem_bytes: max(0, st.pending_mem_bytes - sz)}

      [] ->
        st
    end
  end

  defp spill_pending_to_disk(%__MODULE__{pending_ets: nil} = st), do: st

  defp spill_pending_to_disk(%__MODULE__{pending_ets: ets} = st) do
    entries = :ets.tab2list(ets)

    if entries == [] do
      st
    else
      ops = for {h, raw, _pre} <- entries, do: {:put, :pending, h, raw}
      :ok = KV.write(st.staging_kv, ops, sync: false)
      :ets.delete_all_objects(ets)
      disk = Enum.reduce(entries, st.pending_disk, fn {h, _, _}, acc -> MapSet.put(acc, h) end)
      %{st | pending_mem_bytes: 0, pending_disk: disk}
    end
  end

  defp persist_quarantined_raw(st, hash, block) do
    raw =
      case block do
        %Block{raw: r} when is_binary(r) ->
          r

        _ ->
          if st.pending_ets != nil do
            case :ets.lookup(st.pending_ets, hash) do
              [{_, r, _}] -> r
              [] -> nil
            end
          end
      end

    st = drop_pending_mem(st, hash)

    if is_binary(raw) and Archive.block_id(st.a, hash) == nil and
         not MapSet.member?(st.pending_disk, hash) do
      :ok = KV.write(st.staging_kv, [{:put, :pending, hash, raw}], sync: false)
      %{st | pending_disk: MapSet.put(st.pending_disk, hash)}
    else
      st
    end
  end

  # --- batching ------------------------------------------------------------

  defp commit(%__MODULE__{flushing: nil, uncommitted: []} = st), do: st

  defp commit(st) do
    st = await_flush(st)

    if st.uncommitted == [] do
      st
    else
      do_sync_commit(st)
    end
  end

  defp do_sync_commit(st) do
    hashes = Enum.map(st.uncommitted, &elem(&1, 0))
    disk_hashes = Enum.filter(hashes, &MapSet.member?(st.pending_disk, &1))

    {extra_ops, new_headers_count} =
      if split_store?(st) do
        # Commit canonical headers for newly archived blocks (plus any missing
        # ancestors back to canonical :headers) atomically in the same synced
        # canonical WriteBatch as the archive records and meta.
        idx = Headers.index(st.headers)
        new_hashes = Map.keys(st.a.batch.blockhash)

        new_entries =
          for h <- new_hashes,
              e = HeaderIndex.lookup(idx, h),
              e != nil,
              do: e

        canonical_header_ops(st, idx, new_entries)
      else
        :ok = Headers.flush(st.headers)
        {for(h <- disk_hashes, do: {:delete, :pending, h}), st.canonical_headers_count}
      end

    retain_last? =
      st.plan != nil and Prefetch.has_epoch?(st.plan.pf, Archive.epoch(st.a))

    extra_ops = [Provenance.encode_op(st.provenance) | extra_ops]

    a =
      Archive.flush(st.a, extra_ops,
        retain_last_commit: retain_last?,
        on_swap: fn swap ->
          View.with_active_mutation(st.view, fn ->
            a = swap.()
            View.unhold_many(st.view, hashes)
            View.put_committed(st.view, a)
            a
          end)
        end
      )
      |> note_durable(st.durable_epoch)

    st = maybe_snapshot_after_commit(st, a)

    if split_store?(st) and disk_hashes != [] do
      :ok =
        KV.write(st.staging_kv, for(h <- disk_hashes, do: {:delete, :pending, h}), sync: false)
    end

    pending_disk =
      Enum.reduce(disk_hashes, st.pending_disk, fn h, acc -> MapSet.delete(acc, h) end)

    %{
      st
      | canonical_headers_count: new_headers_count,
        pending_disk: pending_disk,
        round_connected: if(st.monitor, do: st.uncommitted ++ st.round_connected, else: []),
        uncommitted: []
    }
  end

  defp start_async_commit(%__MODULE__{async_commit: false} = st), do: commit(st)
  defp start_async_commit(%__MODULE__{uncommitted: []} = st), do: st

  defp start_async_commit(st) do
    # Depth-1 backpressure: if a prior commit is still flushing, finish it
    # first before starting the next one (strict single-writer on canonical KV).
    st = await_flush(st)

    cond do
      st.uncommitted == [] ->
        st

      st.a.batch.reconnected or not split_store?(st) ->
        do_sync_commit(st)

      true ->
        hashes = Enum.map(st.uncommitted, &elem(&1, 0))
        disk_hashes = Enum.filter(hashes, &MapSet.member?(st.pending_disk, &1))

        idx = Headers.index(st.headers)
        new_hashes = Map.keys(st.a.batch.blockhash)

        new_entries =
          for h <- new_hashes,
              e = HeaderIndex.lookup(idx, h),
              e != nil,
              do: e

        {extra_ops, new_headers_count} = canonical_header_ops(st, idx, new_entries)

        retain_last? =
          st.plan != nil and Prefetch.has_epoch?(st.plan.pf, Archive.epoch(st.a))

        extra_ops = [Provenance.encode_op(st.provenance) | extra_ops]

        best = HeaderIndex.best(idx)
        tip = Archive.tip(st.a)
        near_tip? = best.height - tip.height < st.near_tip_blocks
        next_since = st.commits_since_snapshot + 1

        snapshot? =
          st.snapshots and
            (st.snapshot_every_commits <= 1 or near_tip? or
               next_since >= st.snapshot_every_commits or st.halted != false)

        {a, job, pending_swap} =
          Archive.begin_flush(st.a, extra_ops,
            retain_last_commit: retain_last?,
            snapshot_dir: if(snapshot?, do: st.chain_dir, else: nil)
          )

        owner = self()
        tag = make_ref()
        guard = st.guard

        # Not linked: it outlives a killed chain state, so it holds the lock itself.
        {pid, mref} =
          spawn_monitor(fn ->
            res =
              try do
                Guard.hold!(guard)
                Archive.run_flush_io(job)
              rescue
                e -> {:error, {:error, e, __STACKTRACE__}}
              catch
                kind, reason -> {:error, {kind, reason, __STACKTRACE__}}
              end

            send(owner, {:flush_done, tag, res})
          end)

        flushing = %{
          tag: tag,
          pid: pid,
          mref: mref,
          pending_swap: pending_swap,
          hashes: hashes,
          disk_hashes: disk_hashes,
          new_headers_count: new_headers_count,
          snapshot?: snapshot?,
          uncommitted_raw: if(st.monitor, do: st.uncommitted, else: [])
        }

        %{st | a: a, flushing: flushing, uncommitted: []}
    end
  end

  defp await_flush(%__MODULE__{flushing: nil} = st), do: st

  defp await_flush(%__MODULE__{flushing: %{tag: tag, mref: mref}} = st) do
    receive do
      {:flush_done, ^tag, res} ->
        finish_async_commit(st, tag, res)

      {:DOWN, ^mref, :process, _pid, reason} ->
        flush_worker_crashed!(reason)
    end
  end

  defp finish_async_commit(%__MODULE__{flushing: %{tag: tag} = fl} = st, tag, {:ok, io_res}) do
    Process.demonitor(fl.mref, [:flush])
    flushed_txindex = fl.pending_swap.batch.txindex

    a =
      Archive.finish_flush(st.a, fl.pending_swap, io_res,
        on_swap: fn swap ->
          View.with_active_mutation(st.view, fn ->
            a = swap.()
            View.unhold_many(st.view, fl.hashes)
            View.put_committed(st.view, a, flushed_txindex)
            a
          end)
        end
      )
      |> note_durable(st.durable_epoch)

    if split_store?(st) and fl.disk_hashes != [] do
      :ok =
        KV.write(st.staging_kv, for(h <- fl.disk_hashes, do: {:delete, :pending, h}), sync: false)
    end

    pending_disk =
      Enum.reduce(fl.disk_hashes, st.pending_disk, fn h, acc -> MapSet.delete(acc, h) end)

    st = %{
      st
      | a: a,
        flushing: nil,
        canonical_headers_count: fl.new_headers_count,
        pending_disk: pending_disk,
        round_connected: if(st.monitor, do: fl.uncommitted_raw ++ st.round_connected, else: [])
    }

    st =
      cond do
        not st.snapshots ->
          st

        fl.snapshot? ->
          us = io_res.snap_us
          snap_work = %{snapshots: 1, snapshot_us: us, snapshot_max_us: us}

          %{
            st
            | commits_since_snapshot: 0,
              cs_work: Telemetry.add_work(st.cs_work, snap_work),
              cs_window: Telemetry.add_work(st.cs_window, snap_work)
          }
          |> update_pstats(%{snap_count: 1, snap_us: us})
          |> hwm(:snap_max_us, us)

        true ->
          %{st | commits_since_snapshot: st.commits_since_snapshot + 1}
      end

    st
  end

  defp finish_async_commit(%__MODULE__{flushing: %{tag: tag} = fl}, tag, {:error, err}) do
    Process.demonitor(fl.mref, [:flush])

    case err do
      {kind, reason, stack} -> :erlang.raise(kind, reason, stack)
      other -> exit({:async_commit_failed, other})
    end
  end

  defp finish_async_commit(st, _tag, _res), do: st

  defp flush_worker_crashed!({e, stack}) when is_list(stack), do: :erlang.raise(:error, e, stack)
  defp flush_worker_crashed!(reason), do: exit({:async_commit_down, reason})

  defp split_store?(%__MODULE__{kv: kv, staging_kv: skv}), do: kv != skv

  defp maybe_snapshot_after_commit(%__MODULE__{snapshots: false} = st, a), do: %{st | a: a}

  defp maybe_snapshot_after_commit(st, a) do
    next_since = st.commits_since_snapshot + 1
    best = HeaderIndex.best(Headers.index(st.headers))
    tip = Archive.committed_tip(a)
    near_tip? = best.height - tip.height < st.near_tip_blocks

    if st.snapshot_every_commits <= 1 or near_tip? or next_since >= st.snapshot_every_commits or
         st.halted != false do
      take_snapshot_and_prune(st, a)
    else
      %{st | a: a, commits_since_snapshot: next_since}
    end
  end

  defp take_snapshot_and_prune(%__MODULE__{snapshots: false} = st, a), do: %{st | a: a}

  defp take_snapshot_and_prune(%__MODULE__{chain_dir: dir} = st, a) do
    t0 = System.monotonic_time(:microsecond)
    {:ok, safe_wpruned} = take_canonical_snapshot!(a, dir)
    a = Archive.finalize_pruned_witness(a, safe_wpruned)
    us = System.monotonic_time(:microsecond) - t0
    snap_work = %{snapshots: 1, snapshot_us: us, snapshot_max_us: us}

    %{
      st
      | a: a,
        commits_since_snapshot: 0,
        cs_work: Telemetry.add_work(st.cs_work, snap_work),
        cs_window: Telemetry.add_work(st.cs_window, snap_work)
    }
    |> update_pstats(%{snap_count: 1, snap_us: us})
    |> hwm(:snap_max_us, us)
  end

  defp take_canonical_snapshot!(a, chain_dir),
    do: Snapshot.take_canonical_from_kv!(a.kv, chain_dir)

  defp note_durable(a, epoch_ref) do
    :atomics.put(epoch_ref, 1, Archive.epoch(a))
    a
  end

  defp durable_current?(%__MODULE__{a: a, durable_epoch: epoch_ref}),
    do: Archive.epoch(a) == :atomics.get(epoch_ref, 1)

  defp maybe_commit(%__MODULE__{uncommitted: [], flushing: nil} = st), do: st
  defp maybe_commit(%__MODULE__{uncommitted: []} = st), do: st

  defp maybe_commit(st) do
    {n, bytes} = Archive.batch_size(st.a)
    now = Clock.mono(st.clock, :millisecond)
    age = now - (Archive.batch_since(st.a) || now)
    idx = Headers.index(st.headers)
    best = HeaderIndex.best(idx)
    tip = Archive.tip(st.a)
    near_tip? = best.height - tip.height < st.near_tip_blocks

    caught_up =
      st.commit_at_tip and
        (no_more_work?(idx, best, tip) or overtaken?(st, idx, tip) or
           (near_tip? and mempool_waits?(st)))

    max_age = if near_tip?, do: st.batch_ms, else: st.batch_ms_behind

    cond do
      caught_up or st.halted != false ->
        commit(%{st | left_work: nil})

      n >= st.batch_blocks or bytes >= st.batch_bytes or age >= max_age ->
        start_async_commit(st)

      true ->
        st
    end
  end

  # By work, not by hash: of two branches with the same work the best header can
  # be on the other one, and then no block is to come that would complete the
  # batch.
  defp no_more_work?(_idx, %{hash: hash}, %{hash: hash}), do: true

  defp no_more_work?(idx, best, tip) do
    entry = HeaderIndex.lookup(idx, tip.hash)
    entry != nil and best.chain_work <= entry.chain_work
  end

  # A reorg's new branch has more work than the one it left. Until it is
  # committed the fork point is the committed tip: less than was there before.
  defp overtaken?(%__MODULE__{left_work: nil}, _idx, _tip), do: false

  defp overtaken?(%__MODULE__{left_work: work}, idx, tip) do
    entry = HeaderIndex.lookup(idx, tip.hash)
    entry != nil and entry.chain_work > work
  end

  # The mempool is about to be told of the batch's blocks (`flush_mempool/1`).
  # RPC shows it next to the committed tip: without these blocks their txs would
  # be in neither. Not in a reorg that has not overtaken the branch it left.
  # Farther behind, commits as frequent would cost the prefetch its answers.
  defp mempool_waits?(%__MODULE__{mempool_events: events, left_work: left}),
    do: events != [] and left == nil

  defp unhold(st, hash) do
    st = drop_pending_mem(st, hash)

    pending_disk =
      if MapSet.member?(st.pending_disk, hash) do
        :ok = KV.write(st.staging_kv, [{:delete, :pending, hash}], sync: false)
        MapSet.delete(st.pending_disk, hash)
      else
        st.pending_disk
      end

    View.unhold(st.view, hash)
    :ets.delete(st.availability, hash)

    %{
      st
      | blocks: MapSet.delete(st.blocks, hash),
        pending_disk: pending_disk,
        sources: Map.delete(st.sources, hash)
    }
  end

  defp unhold_failed(st) do
    idx = Headers.index(st.headers)

    {st, dropped} =
      Enum.reduce(st.blocks, {st, MapSet.new()}, fn h, {st, acc} ->
        case HeaderIndex.lookup(idx, h) do
          %{status: :failed} ->
            {%{unhold(st, h) | checked: MapSet.delete(st.checked, h)}, MapSet.put(acc, h)}

          _ ->
            {st, acc}
        end
      end)

    unlinked =
      if MapSet.size(dropped) == 0 do
        st.unlinked
      else
        for {p, cs} <- st.unlinked,
            kept = Enum.reject(cs, &MapSet.member?(dropped, &1)),
            kept != [],
            into: %{},
            do: {p, kept}
      end

    disconnected =
      Enum.reject(st.disconnected, fn h ->
        match?(%{status: :failed}, HeaderIndex.lookup(idx, h))
      end)
      |> MapSet.new()

    %{st | unlinked: unlinked, disconnected: disconnected}
  end

  defp load_pending(st) do
    hashes = KV.fold_keys(st.staging_kv, :pending, <<>>, [], &[&1 | &2])
    hashes = Enum.reject(hashes, &MapSet.member?(st.poisoned, &1))
    idx = Headers.index(st.headers)

    {dropped, held} =
      Enum.split_with(
        hashes,
        &(Archive.block_id(st.a, &1) != nil or
            match?(e when e == nil or e.status == :failed, HeaderIndex.lookup(idx, &1)))
      )

    if dropped != [],
      do:
        :ok = KV.write(st.staging_kv, for(h <- dropped, do: {:delete, :pending, h}), sync: false)

    View.hold_many(st.view, held)
    held_set = MapSet.new(held)
    st = %{st | blocks: held_set, pending_disk: held_set}

    held
    |> Enum.sort_by(fn h ->
      case HeaderIndex.lookup(idx, h) do
        nil -> {0, h}
        e -> {e.height, h}
      end
    end)
    |> Enum.reduce(st, &link_block(&2, idx, &1, 1))
  end

  defp load_candidates(st) do
    {disconnected, count} =
      KV.fold_prefix(st.kv, :blockhash, <<>>, {MapSet.new(), 0}, fn {hash, <<id::32>>},
                                                                    {acc, n} ->
        active = Archive.on_chain?(st.a, id)
        :ets.insert(st.availability, {hash, if(active, do: 0, else: 1)})
        acc = if active, do: acc, else: MapSet.put(acc, hash)
        {acc, n + 1}
      end)

    expected = st.a.next.block

    if count != expected do
      StorageError.raise_and_latch!(
        st.guard,
        :archive,
        {:blockhash_count_mismatch, count, expected},
        "blockhash scan returned #{count} row(s), expected #{expected}"
      )
    end

    %{st | disconnected: disconnected}
  end

  defp received_block(st, hash), do: link_block(st, Headers.index(st.headers), hash, nil)

  defp link_block(st, idx, hash, loaded_sequence) do
    entry = HeaderIndex.lookup(idx, hash)

    cond do
      :ets.member(st.availability, hash) ->
        st

      entry == nil ->
        st

      :ets.member(st.availability, entry.prev_hash) ->
        seq = loaded_sequence || st.next_sequence
        :ets.insert(st.availability, {hash, seq})
        {children, unlinked} = Map.pop(st.unlinked, hash, [])

        st = %{
          st
          | unlinked: unlinked,
            next_sequence: if(loaded_sequence, do: st.next_sequence, else: seq + 1)
        }

        Enum.reduce(Enum.reverse(children), st, &link_block(&2, idx, &1, loaded_sequence))

      true ->
        %{st | unlinked: Map.update(st.unlinked, entry.prev_hash, [hash], &[hash | &1])}
    end
  end

  defp pending_block(st, hash) do
    raw =
      case st.pending_ets do
        nil ->
          nil

        ets ->
          case :ets.lookup(ets, hash) do
            [{_, r, _}] -> r
            [] -> nil
          end
      end

    case raw do
      r when is_binary(r) ->
        {:ok, b} = Block.decode_exact(r)
        b

      nil ->
        case KV.get(st.staging_kv, :pending, hash) do
          {:ok, r} ->
            {:ok, b} = Block.decode_exact(r)
            b

          :not_found ->
            nil
        end
    end
  end

  defp has_pending_raw?(st, hash) do
    (st.pending_ets != nil and :ets.member(st.pending_ets, hash)) or
      KV.get(st.staging_kv, :pending, hash) != :not_found
  end

  @impl true
  def handle_call(msg, from, st),
    do: Telemetry.timed_cb(msg, st.gc_probe != nil, fn -> do_handle_call(msg, from, st) end)

  defp do_handle_call(:tip, _from, st), do: {:reply, Archive.tip(st.a), st}
  defp do_handle_call({:set_monitor, m}, _from, st), do: {:reply, :ok, %{st | monitor: m}}

  defp do_handle_call(:script_stats, _from, st), do: {:reply, st.script_stats, st}
  defp do_handle_call(:prefetch_stats, _from, st), do: {:reply, st.pf_stats, st}
  defp do_handle_call(:provenance, _from, st), do: {:reply, st.provenance, st}
  defp do_handle_call(:sync_policy, _from, st), do: {:reply, st.policy, st}

  defp do_handle_call(:work_stats, _from, st) do
    st = Telemetry.take_cs_work(st)

    {:reply,
     %{
       prefetch: st.pf_work,
       chain_state: st.cs_work,
       pipeline: st.pstats,
       exec: ScriptExec.stats(st.exec)
     }, st}
  end

  defp do_handle_call(:debug, _from, st) do
    idx = Headers.index(st.headers)
    held = for h <- st.blocks, e = HeaderIndex.lookup(idx, h), do: {e.height, e.status}

    {:reply,
     %{
       held: Enum.sort(held),
       disconnected: MapSet.size(st.disconnected),
       last_failure: st.last_failure
     }, st}
  end

  defp do_handle_call(:debug_live, _from, st), do: {:reply, Telemetry.debug_live(st), st}

  defp do_handle_call({:have?, hash}, _from, st), do: {:reply, have?(st, hash), st}

  defp do_handle_call({:have_many, hashes}, _from, st) do
    {known, rest} =
      Enum.reduce(hashes, {MapSet.new(), []}, fn h, {k, r} ->
        if MapSet.member?(st.blocks, h) or MapSet.member?(st.poisoned, h),
          do: {MapSet.put(k, h), r},
          else: {k, [h | r]}
      end)

    res =
      if rest == [],
        do: known,
        else: MapSet.union(known, Archive.have_block_data_many(st.a, rest))

    {:reply, res, st}
  end

  defp do_handle_call({:with_archive, fun}, _from, st) do
    st = commit(st)
    {:reply, fun.(st.a), st}
  end

  defp do_handle_call({:peek_archive, fun}, _from, st), do: {:reply, fun.(st.a), st}

  defp do_handle_call({:mempool_view, ops}, _from, st) do
    st = if ops != [] and Archive.has_uncommitted_id_only?(st.a), do: commit(st), else: st
    {:reply, {Archive.tip(st.a), Archive.resolve_many(st.a, ops)}, st}
  end

  defp do_handle_call({:precheck_block, header, requested}, _from, st) do
    reply =
      case submission_entry(st, header, requested) do
        {:ok, entry, idx} ->
          if Policy.milestone_eligible?(st.policy, idx, entry) do
            skip_wit = Policy.skip_witness?(st.policy, idx, entry)
            {:authenticate, HeaderIndex.prev(idx, entry), not skip_wit}
          else
            :check
          end

        other ->
          other
      end

    {:reply, reply, st}
  end

  defp do_handle_call(:commit, _from, st), do: {:reply, :ok, st |> commit() |> flush_round()}

  defp do_handle_call({:submit, %Block{} = b, opts}, from, st) do
    t0 = System.monotonic_time(:microsecond)
    {reply, st} = do_submit(st, b, opts)

    st =
      case reply do
        :connect ->
          %{
            st
            | waiters: [{:submit, from, b.header.hash, b.raw} | st.waiters],
              current_blocks: Map.put(st.current_blocks, b.header.hash, b)
          }
          |> queue_drive()

        _ ->
          st
      end

    st = st |> flush_round() |> flush_mempool() |> maybe_clear_reorg_work()
    us = System.monotonic_time(:microsecond) - t0
    st = st |> update_pstats(%{submits: 1, submit_us: us}) |> hwm(:submit_max_us, us)
    gc = st.gc_bytes + byte_size(b.raw || <<>>)

    {st, gc} =
      if gc >= @gc_bytes do
        tg = System.monotonic_time(:microsecond)
        :erlang.garbage_collect()
        gc_us = System.monotonic_time(:microsecond) - tg

        {st
         |> update_pstats(%{explicit_gcs: 1, explicit_gc_us: gc_us})
         |> hwm(:explicit_gc_max_us, gc_us), 0}
      else
        {st, gc}
      end

    st = %{st | gc_bytes: gc}
    if reply == :connect, do: {:noreply, st}, else: {:reply, reply, st}
  end

  defp do_handle_call(:halted, _from, st), do: {:reply, st.halted, st}

  defp do_handle_call(:clear_halt, _from, %__MODULE__{halted: false} = st),
    do: {:reply, :not_halted, st}

  defp do_handle_call(:clear_halt, _from, st) do
    st = await_flush(st)
    Quarantine.clear_halt_mark(st.kv, st.view)
    st = take_snapshot_and_prune(st, st.a)
    Logger.warning("block connection halt cleared (was #{inspect(st.halted)})")
    {:reply, st.halted, queue_drive(%{st | halted: false, retarget: true})}
  end

  defp do_handle_call(:poisoned, _from, st), do: {:reply, MapSet.to_list(st.poisoned), st}

  defp do_handle_call({:reconsider_poisoned, which}, from, st) do
    st = await_flush(st)
    {hashes, poisoned} = Quarantine.clear_poisoned(st.kv, st.view, st.poisoned, which)
    st = take_snapshot_and_prune(st, st.a)
    st = %{st | poisoned: poisoned}

    st =
      Enum.reduce(hashes, st, fn h, st ->
        id = Archive.block_id(st.a, h)

        cond do
          has_pending_raw?(st, h) ->
            View.hold(st.view, h)

            pending_disk =
              if st.pending_ets != nil and :ets.member(st.pending_ets, h),
                do: st.pending_disk,
                else: MapSet.put(st.pending_disk, h)

            %{st | blocks: MapSet.put(st.blocks, h), pending_disk: pending_disk}
            |> received_block(h)

          id != nil and not Archive.on_chain?(st.a, id) ->
            %{st | disconnected: MapSet.put(st.disconnected, h)}

          true ->
            st
        end
      end)

    st = %{st | retarget: true, waiters: [{:reply, from, hashes} | st.waiters]} |> queue_drive()
    {:noreply, st}
  end

  @impl true
  def handle_info(msg, st),
    do: Telemetry.timed_cb(msg, st.gc_probe != nil, fn -> do_handle_info(msg, st) end)

  defp do_handle_info(:drive, st), do: {:noreply, drive(%{st | drive_queued: false})}

  defp do_handle_info({:script_exec, tag, outcome, wstats}, st),
    do: {:noreply, script_result(st, tag, outcome, wstats)}

  defp do_handle_info({:prefetch_done, tag, result}, st),
    do: {:noreply, prefetch_result(st, tag, result)}

  defp do_handle_info({:archive_prep_done, tag, result}, st),
    do: {:noreply, archive_prep_result(st, tag, result)}

  defp do_handle_info({:flush_done, tag, result}, st),
    do: {:noreply, finish_async_commit(st, tag, result)}

  defp do_handle_info(
         {:DOWN, mref, :process, _, reason},
         %__MODULE__{exec_private: {_, mref}} = st
       ),
       do: {:stop, {:script_exec_down, reason}, st}

  defp do_handle_info({:DOWN, mref, :process, _, _} = down, st),
    do: {:noreply, elem(handle_down(st, mref, down), 1)}

  defp do_handle_info(:commit_tick, st) do
    Clock.schedule_tick(st.clock, @batch_ms, :commit_tick)
    {:noreply, st |> maybe_commit() |> flush_round()}
  end

  defp do_handle_info({Clock, :tick, from, ref}, st) do
    st = st |> maybe_commit() |> flush_round()
    Clock.ticked({from, ref})
    {:noreply, st}
  end

  defp do_handle_info({:EXIT, _pid, reason}, st) do
    cond do
      reason in [:normal, :shutdown] -> {:noreply, st}
      match?({:shutdown, _}, reason) -> {:noreply, st}
      true -> {:stop, reason, st}
    end
  end

  defp do_handle_info(_msg, st), do: {:noreply, st}

  @impl true
  def terminate(reason, st) do
    st = cancel_plan(st, wait?: true)

    # An orderly node stop (including `{:shutdown, :storage_fault}` caused by
    # an unrelated derived index store when canonical `st.guard` itself is
    # healthy) flushes, snapshots, and marks canonical clean close.
    clean_reason? = reason in [:normal, :shutdown, {:shutdown, :storage_fault}]

    if clean_reason? and durable_current?(st) and not Guard.faulted?(st.guard) do
      try do
        st = commit(st)
        st = spill_pending_to_disk(st)
        # On clean shutdown with snapshots enabled, ensure any deferred IBD
        # snapshot or 1-snapshot-deferred witness pruning is captured before close.
        st =
          if st.snapshots and
               (st.commits_since_snapshot > 0 or st.a.wpruned > st.a.wpruned_deleted) do
            take_snapshot_and_prune(st, st.a)
          else
            st
          end

        Archive.close(st.a)
        Guard.mark_clean_close!(st.guard)
      catch
        kind, err ->
          Logger.warning(
            "chain state stopped without completing clean close (retaining flush.lock): " <>
              Exception.format_banner(kind, err, __STACKTRACE__)
          )
      end
    else
      if st.flushing != nil do
        # The worker is not killed: it holds the lock while it writes.
        %{pid: pid, mref: mref} = st.flushing
        await_down(renew_monitor(pid, mref), 30_000)
      end

      Logger.warning(
        "chain state stopped without committing (reason=#{inspect(reason)}, " <>
          "durable_current=#{durable_current?(st)}, faulted=#{Guard.faulted?(st.guard)})"
      )
    end

    case st.exec_private do
      {pid, mref} ->
        Process.demonitor(mref, [:flush])

        if Process.alive?(pid),
          do: catch_exit(fn -> GenServer.stop(pid, :shutdown, :infinity) end)

      nil ->
        :ok
    end

    :ok
  end

  @impl true
  def handle_cast(msg, st),
    do: Telemetry.timed_cb(msg, st.gc_probe != nil, fn -> do_handle_cast(msg, st) end)

  defp do_handle_cast({:halt, reason}, %__MODULE__{halted: false} = st) do
    st = await_flush(st)
    Logger.error("block connection halted: #{inspect(reason)}")
    Quarantine.put_halt_mark(st.kv, st.view, reason, Archive.tip(st.a))
    st = take_snapshot_and_prune(st, st.a)
    ack_halt(st)
    {:noreply, queue_drive(%{st | halted: reason})}
  end

  defp do_handle_cast({:halt, _reason}, st) do
    ack_halt(st)
    {:noreply, st}
  end

  defp ack_halt(%__MODULE__{monitor: nil}), do: :ok
  defp ack_halt(st), do: Exnode.Shadow.Monitor.halt_ack(st.monitor)

  defp activation_pending?(%__MODULE__{plan: plan, retarget: retarget, drive_queued: dq}),
    do: plan != nil or retarget or dq

  defp mid_reorg?(%__MODULE__{reorg_work: nil}, _tip_hash), do: false

  defp mid_reorg?(%__MODULE__{reorg_work: w} = st, tip_hash) do
    if activation_pending?(st) do
      tip = HeaderIndex.lookup(Headers.index(st.headers), tip_hash)
      tip == nil or tip.chain_work <= w
    else
      false
    end
  end

  defp maybe_clear_reorg_work(%__MODULE__{reorg_work: nil} = st), do: st

  defp maybe_clear_reorg_work(st) do
    if not activation_pending?(st) and st.round_connected == [] and st.mempool_events == [] do
      %{st | reorg_work: nil}
    else
      st
    end
  end

  defp flush_mempool(%__MODULE__{mempool_events: []} = st), do: st

  defp flush_mempool(st) do
    tip_hash = Archive.tip(st.a).hash

    if mid_reorg?(st, tip_hash) do
      st
    else
      case st.mempool && GenServer.whereis(st.mempool) do
        pid when is_pid(pid) ->
          send(pid, {:mempool_update, tip_hash, Enum.reverse(st.mempool_events)})

        _ ->
          :ok
      end

      %{st | mempool_events: []}
    end
  end

  defp mempool_event(%__MODULE__{mempool: nil} = st, _ev), do: st
  defp mempool_event(st, ev), do: %{st | mempool_events: [ev | st.mempool_events]}

  defp ibd_mempool_idle?(%__MODULE__{mempool: nil}, _height), do: false
  defp ibd_mempool_idle?(%__MODULE__{mempool_activity: nil}, _height), do: false

  defp ibd_mempool_idle?(%__MODULE__{mempool_activity: ref} = st, height) do
    :atomics.get(ref, 1) == 0 and
      case HeaderIndex.best(Headers.index(st.headers)) do
        nil -> false
        best -> best.height - height >= st.near_tip_blocks
      end
  end

  defp flush_round(%__MODULE__{round_connected: [], round_rejected: []} = st), do: st

  defp flush_round(%__MODULE__{monitor: nil} = st),
    do: %{st | round_connected: [], round_rejected: []}

  defp flush_round(st) do
    # If a reorg just finished with its winning tip still uncommitted (while
    # committed_tip still has work <= reorg_work), commit now so Shadow.Monitor
    # compares against the winning tip rather than an equal-work tie.
    st =
      if st.reorg_work != nil and not activation_pending?(st) and
           Archive.committed_tip(st.a).hash != Archive.tip(st.a).hash do
        commit(st)
      else
        st
      end

    tip_hash = Archive.committed_tip(st.a).hash

    if mid_reorg?(st, tip_hash) do
      st
    else
      Exnode.Shadow.Monitor.round(
        st.monitor,
        Enum.reverse(st.round_connected),
        Enum.reverse(st.round_rejected),
        tip_hash
      )

      %{st | round_connected: [], round_rejected: []}
    end
  end

  defp add_round_rejected(st, hash, raw, {kind, _} = r, duplicate?) do
    if Outcome.shadow_reportable_rejection?(kind, duplicate?) and
         not Enum.any?(st.round_rejected, &(elem(&1, 0) == hash)) do
      %{st | round_rejected: [{hash, raw, r} | st.round_rejected]}
    else
      st
    end
  end

  defp add_round_rejected(st, _hash, _raw, _r, _duplicate?), do: st

  defp do_submit(st, %Block{} = b, %{checked: checked} = opts) do
    hash = b.header.hash
    authenticated = Map.get(opts, :authenticated)

    case submission_entry(st, b.header, opts.requested) do
      {:ok, entry, idx} ->
        milestone? = Policy.milestone_eligible?(st.policy, idx, entry)
        skip_wit? = Policy.skip_witness?(st.policy, idx, entry)

        case run_submit_checks(
               b,
               entry,
               idx,
               checked,
               Map.get(opts, :contextual),
               authenticated,
               milestone?,
               skip_wit?,
               st.p,
               st.script_engine
             ) do
          :ok ->
            st = hold(st, hash, b, Map.get(opts, :pre))

            st =
              if milestone? do
                %{st | authenticated: MapSet.put(st.authenticated, hash)}
              else
                %{
                  st
                  | checked: MapSet.put(st.checked, hash),
                    authenticated: MapSet.put(st.authenticated, hash)
                }
              end

            if opts.defer do
              st =
                if is_pid(opts.source),
                  do: %{st | sources: Map.put(st.sources, hash, opts.source)},
                  else: st

              {{:ok, :stored}, queue_drive(st)}
            else
              {:connect, st}
            end

          {:error, stage, {kind, _} = reason} ->
            cond do
              Outcome.quarantine?(kind) ->
                crash = {:crash, {:error, %Scripts.LocalError{reason: reason}}, []}
                # Durably persist the `:poisoned` mark before staging raw bytes in `:pending`,
                # so a fault/crash cannot leave an unchecked block in `:pending` without quarantine.
                st = quarantine_block(st, entry, b, crash)

                {{:error, reason}, st}

              Outcome.header_invalidation?(stage, kind) ->
                fail_submitted(st, hash, b.raw, reason)

              true ->
                {{:error, reason}, add_round_rejected(st, hash, b.raw, reason, false)}
            end
        end

      {:ok, :duplicate} = reply ->
        # A mutated duplicate (e.g. a peer re-sending the current tip with
        # corrupted txs) is rejected back to the caller, never invalidated and
        # never sent to Shadow.Monitor as a consensus rejection.
        case checked || authenticated || check_block(b, st.p, script_engine: st.script_engine) do
          :ok -> {reply, st}
          {:ok, _} -> {reply, st}
          {:error, reason} -> {{:error, reason}, st}
        end

      {:error, reason} = reply ->
        {reply, add_round_rejected(st, hash, b.raw, reason, false)}

      reply ->
        {reply, st}
    end
  end

  defp submission_entry(st, header, requested) do
    hash = header.hash

    cond do
      MapSet.member?(st.poisoned, hash) ->
        {:error, {:quarantined, "block is quarantined after a local validation crash"}}

      have?(st, hash) ->
        {:ok, :duplicate}

      true ->
        idx = Headers.index(st.headers)
        tip = HeaderIndex.lookup(idx, Archive.tip(st.a).hash)

        # Fast path: during IBD, headers are already in the lock-free ETS
        # HeaderIndex, avoiding a synchronous GenServer.call to Headers.
        case HeaderIndex.lookup(idx, hash) do
          %HeaderIndex.Entry{status: :failed} when hash != st.p.genesis_hash ->
            {:error, {:cached_invalid, "duplicate-invalid"}}

          %HeaderIndex.Entry{} = entry ->
            case accept_unrequested(entry, tip, requested, st.p) do
              :store -> {:ok, entry, idx}
              :skip -> {:ok, :skipped}
            end

          nil ->
            with {:ok, _} <-
                   Headers.process_headers(st.headers, [header],
                     min_pow_checked: min_pow_checked?(idx, header, tip, st.p)
                   ),
                 idx = Headers.index(st.headers),
                 entry = HeaderIndex.lookup(idx, hash),
                 :store <- accept_unrequested(entry, tip, requested, st.p) do
              {:ok, entry, idx}
            else
              :skip -> {:ok, :skipped}
              {:error, reason, _last} -> {:error, reason}
            end
        end
    end
  end

  defp min_pow_checked?(idx, header, tip_entry, p) do
    case HeaderIndex.lookup(idx, header.prev_hash) do
      nil ->
        false

      prev ->
        prev.chain_work + Pow.bits_proof(header.bits) >=
          HeaderIndex.anti_dos_work_threshold(tip_entry, p)
    end
  end

  defp accept_unrequested(_entry, _tip_entry, true, _p), do: :store

  defp accept_unrequested(entry, tip_entry, false, p) do
    has_more_or_same_work = tip_entry == nil or entry.chain_work >= tip_entry.chain_work
    active_height = if tip_entry, do: tip_entry.height, else: -1
    too_far_ahead = entry.height > active_height + @min_blocks_to_keep

    cond do
      not has_more_or_same_work -> :skip
      too_far_ahead -> :skip
      entry.chain_work < p.minimum_chain_work -> :skip
      true -> :store
    end
  end

  defp run_submit_checks(
         b,
         entry,
         idx,
         _checked,
         _contextual,
         authenticated,
         true,
         skip_wit?,
         p,
         _script_engine
       ) do
    prev = HeaderIndex.prev(idx, entry)
    need_witness? = not skip_wit? or (is_list(b.txs) and Enum.any?(b.txs, & &1.has_witness))

    res =
      case authenticated do
        {:ok, checked_witness?} when checked_witness? or not need_witness? ->
          :ok

        :ok when not need_witness? ->
          :ok

        {:error, _} = err ->
          err

        _ ->
          decoded = if b.txs == nil, do: elem(Block.decode_exact(b.raw), 1), else: b
          authenticate_block(decoded, prev, p, check_witness: not skip_wit?)
      end

    case res do
      :ok -> :ok
      {:error, reason} -> {:error, :check_block, reason}
    end
  end

  defp run_submit_checks(
         b,
         entry,
         idx,
         checked,
         contextual,
         _authenticated,
         false,
         _skip_wit?,
         p,
         script_engine
       ) do
    case checked || check_block(b, p, script_engine: script_engine) do
      :ok ->
        prev = HeaderIndex.prev(idx, entry)

        ctx_res =
          case {contextual, prev} do
            {{prev_hash, res}, %{hash: prev_hash}} ->
              res

            _ ->
              decoded = if b.txs == nil, do: elem(Block.decode_exact(b.raw), 1), else: b
              BlockRules.contextual_check_block(decoded, prev, p, idx)
          end

        case ctx_res do
          :ok -> :ok
          {:error, reason} -> {:error, :contextual, reason}
        end

      {:error, reason} ->
        {:error, :check_block, reason}
    end
  end

  defp fail_submitted(st, hash, raw, reason) do
    st =
      st
      |> invalidate_headers(hash)
      |> unhold_failed()
      |> add_round_rejected(hash, raw, reason, false)

    {{:error, reason}, st}
  end

  defp invalidate_headers(st, hash) do
    failed = Headers.invalidate_entries(st.headers, hash, Archive.tip(st.a).hash)

    if split_store?(st) and failed != [] do
      st = await_flush(st)
      idx = Headers.index(st.headers)
      {ops, new_count} = canonical_header_ops(st, idx, failed)
      :ok = KV.write(st.kv, ops, sync: true)
      st = take_snapshot_and_prune(st, st.a)
      %{st | canonical_headers_count: new_count}
    else
      st
    end
  end

  # Builds canonical `:headers` ops + exact `"headers_count"` update for
  # `entries`, automatically closing over any ancestor headers above genesis
  # that are not yet present in canonical `:headers` (preventing `:missing_parent`
  # in `Headers.load_canonical/2` on restart when a side-fork header is
  # invalidated before its ancestors were committed).
  #
  # IBD fast path: when canonical `:headers` holds only the active chain up to
  # `committed_tip.height` (no side-fork headers) and `entries` form a chain
  # strictly above `committed_tip`, every entry is guaranteed new and ancestor-
  # closed back to `committed_tip` — avoiding bottommost-level SST miss probes
  # on `:headers` (`optimize_filters_for_hits: true`).
  defp canonical_header_ops(st, _idx, []), do: {[], st.canonical_headers_count}

  defp canonical_header_ops(st, idx, entries) do
    initial = Map.new(entries, &{&1.hash, &1})
    committed_tip = Archive.committed_tip(st.a)

    linear_new_chain? =
      st.canonical_headers_count == committed_tip.height and
        Enum.all?(entries, fn e ->
          e.height > committed_tip.height and
            (e.prev_hash == committed_tip.hash or Map.has_key?(initial, e.prev_hash))
        end)

    {all_entries, added} =
      if linear_new_chain? do
        {Map.values(initial), map_size(initial)}
      else
        {closed, added_ancestors} =
          close_canonical_ancestors(st.kv, idx, initial, Map.values(initial), 0)

        initial_hashes = Map.keys(initial)

        existing_initial =
          st.kv
          |> KV.multi_get(:headers, initial_hashes)
          |> Enum.count(&match?({:ok, _}, &1))

        {Map.values(closed), map_size(initial) - existing_initial + added_ancestors}
      end

    new_count = st.canonical_headers_count + added

    ops =
      Headers.canonical_ops(all_entries) ++
        [{:put, :meta, Headers.headers_count_key(), <<new_count::32>>}]

    {ops, new_count}
  end

  defp close_canonical_ancestors(kv, idx, acc, frontier, added) do
    parent_hashes =
      frontier
      |> Enum.filter(&(&1.height > 1))
      |> Enum.map(& &1.prev_hash)
      |> Enum.uniq()
      |> Enum.reject(&Map.has_key?(acc, &1))

    if parent_hashes == [] do
      {acc, added}
    else
      missing_parents =
        parent_hashes
        |> Enum.zip(KV.multi_get(kv, :headers, parent_hashes))
        |> Enum.flat_map(fn
          {h, :not_found} ->
            case HeaderIndex.lookup(idx, h) do
              nil -> []
              e -> [e]
            end

          _ ->
            []
        end)

      if missing_parents == [] do
        {acc, added}
      else
        acc = Enum.reduce(missing_parents, acc, &Map.put(&2, &1.hash, &1))
        close_canonical_ancestors(kv, idx, acc, missing_parents, added + length(missing_parents))
      end
    end
  end

  defp have?(st, hash),
    do: MapSet.member?(st.blocks, hash) or Archive.have_block_data?(st.a, hash)

  # --- activation --------------------------------------------------------------

  defp queue_drive(%__MODULE__{drive_queued: true} = st), do: st

  defp queue_drive(st) do
    send(self(), :drive)
    %{st | drive_queued: true}
  end

  defp drive(st) do
    t0 = System.monotonic_time(:microsecond)
    {st, state} = turn(%{st | turn_retired: 0})
    st = hwm(st, :turn_retired_max, st.turn_retired)
    t1 = System.monotonic_time(:microsecond)
    Telemetry.cs_time(:turn, t1 - t0)

    st =
      st
      |> maybe_commit()
      |> publish_meta()
      |> then(&if(state == :more, do: queue_drive(&1), else: &1))
      |> flush_round()
      |> flush_mempool()
      |> maybe_clear_reorg_work()

    Telemetry.cs_time(:epilogue, System.monotonic_time(:microsecond) - t1)

    case state do
      :waiting -> Telemetry.mark_wait(wait_reason(st))
      :idle -> Telemetry.mark_wait(:no_work)
      :more -> :ok
    end

    st = note_turn(st, System.monotonic_time(:microsecond) - t0)

    case state do
      :more -> st
      :idle -> answer_waiters(st)
      :waiting -> st
    end
  end

  defp drive_until_idle(st) do
    {st, state} = turn(st)
    st = maybe_commit(st)
    parent = List.first(Process.get(:"$ancestors", []))

    case state do
      :idle ->
        await_flush(st)

      :more ->
        drive_until_idle(st)

      :waiting ->
        st =
          receive do
            {:script_exec, tag, outcome, wstats} ->
              script_result(st, tag, outcome, wstats)

            {:prefetch_done, tag, result} ->
              prefetch_result(st, tag, result)

            {:archive_prep_done, tag, result} ->
              archive_prep_result(st, tag, result)

            {:flush_done, tag, result} ->
              finish_async_commit(st, tag, result)

            {:DOWN, mref, :process, _, reason} = down ->
              any_down(st, mref, reason, down)

            {:EXIT, ^parent, reason} when parent != nil ->
              cancel_plan(st, wait?: true)
              exit(reason)

            {:EXIT, _pid, reason} when reason in [:normal, :shutdown] ->
              st

            {:EXIT, _pid, {:shutdown, _}} ->
              st

            {:EXIT, _pid, reason} ->
              cancel_plan(st, wait?: true)
              exit(reason)
          end

        drive_until_idle(st)
    end
  end

  defp turn(st) do
    budget = %{
      retire: st.activation_step,
      prepare: st.activation_step + st.pipeline_depth,
      deadline: System.monotonic_time(:millisecond) + st.turn_ms
    }

    turn(st, budget)
  end

  defp turn(%__MODULE__{halted: h} = st, _budget) when h != false, do: {cancel_plan(st), :idle}

  defp turn(st, budget) do
    cond do
      budget.retire <= 0 or budget.prepare <= 0 or
          System.monotonic_time(:millisecond) >= budget.deadline ->
        {st, :more}

      st.plan == nil ->
        if st.retarget do
          case new_plan(%{st | retarget: false}) do
            {:ok, st} -> turn(st, budget)
            :none -> {%{st | retarget: false}, :idle}
          end
        else
          {st, :idle}
        end

      true ->
        case step(st) do
          {:retired, st} -> turn(retired(st), %{budget | retire: budget.retire - 1})
          {:failed, st} -> turn(retired(st), %{budget | retire: budget.retire - 1})
          {:prepared, st} -> turn(st, %{budget | prepare: budget.prepare - 1})
          {:done, st} -> turn(%{st | plan: nil, retarget: true}, budget)
          {:extended, st} -> turn(st, budget)
          {:waiting, st} -> {note_wait(st), :waiting}
        end
    end
  end

  defp retired(st), do: %{st | turn_retired: st.turn_retired + 1}

  defp new_plan(st) do
    idx = Headers.index(st.headers)
    tip_entry = HeaderIndex.lookup(idx, Archive.tip(st.a).hash)

    case timed_find_target(st, idx, tip_entry) do
      {nil, _st} ->
        :none

      {target, st} ->
        fork = HeaderIndex.last_common_ancestor(idx, tip_entry, target)

        st =
          if fork.height < tip_entry.height and (st.mempool != nil or st.monitor != nil),
            do: %{st | reorg_work: max(st.reorg_work || 0, tip_entry.chain_work)},
            else: st

        st =
          if fork.height < tip_entry.height,
            do: %{st | left_work: max(st.left_work || 0, tip_entry.chain_work)},
            else: st

        st = disconnect_to(st, fork)
        path = path(idx, fork, target)
        archived = Enum.any?(path, &(Archive.block_id(st.a, &1.hash) != nil))
        depth = if archived, do: 0, else: st.prefetch_depth

        ctx = %{
          kv: st.staging_kv,
          pending_ets: st.pending_ets,
          params: st.p,
          idx: idx,
          policy: st.policy,
          current: current_block(st),
          hint: Archive.overlay_hint(st.a),
          read_handles: st.prefetch_read_handles,
          keep_decoded:
            st.rule_override != nil or st.test_archive_hook != nil or
              st.test_archive_prep_hook != nil
        }

        plan = %{
          gen: make_ref(),
          todo: path,
          last: List.last(path),
          order: :queue.new(),
          items: %{},
          n: 0,
          bytes: 0,
          new_outputs: 0,
          archived: archived,
          final: false,
          pf: nil
        }

        st = %{st | plan: plan}
        pf = Prefetch.start(path, depth, Archive.reader(st.a), ctx, admit_fun(st))
        {:ok, put_in(st.plan.pf, pf)}
    end
  end

  defp peek_head(%{order: order, items: items}) do
    case :queue.peek(order) do
      {:value, ref} -> {:ok, Map.fetch!(items, ref)}
      :empty -> :empty
    end
  end

  defp step(st) do
    t0 = System.monotonic_time(:microsecond)
    st = dispatch_archive_preps(st)
    Telemetry.cs_time(:dispatch, System.monotonic_time(:microsecond) - t0)

    case peek_head(st.plan) do
      {:ok, %{state: s} = head} when s in [:ready, :failed] ->
        case await_archive_prep(st, head) do
          {:ok, st, head} -> Telemetry.cs_timed(:retire, fn -> retire(st, head) end)
          :pending -> advance(st)
        end

      _ ->
        advance(st)
    end
  end

  defp advance(st) do
    plan = st.plan

    cond do
      plan.todo != [] and not plan.final and admitted?(st) ->
        case Telemetry.cs_timed(:prepare, fn -> prepare_next(st) end) do
          {:wait, st} -> {:waiting, st}
          {:ok, st} -> {:prepared, st}
        end

      plan.n == 0 and (plan.todo == [] or plan.final) ->
        {:done, cancel_plan(st)}

      plan.todo == [] and not plan.final and st.retarget ->
        extend_plan(%{st | retarget: false})

      true ->
        {:waiting, st}
    end
  end

  # --- archive preparation -------------------------------------------------

  defp dispatch_archive_preps(%__MODULE__{archive_prep: false} = st), do: st

  defp dispatch_archive_preps(st) do
    plan = st.plan

    {items, _, launched} =
      :queue.fold(
        fn
          _ref, {items, nil, l} ->
            {items, nil, l}

          ref, {items, ids, l} ->
            case Map.fetch!(items, ref) do
              %{apre_next: next} when next != nil ->
                {items, next, l}

              %{res: nil} ->
                {items, nil, l}

              %{state: :failed} ->
                {items, nil, l}

              %{archived: true} ->
                {items, ids, l}

              item ->
                item = launch_archive_prep(st, item, ids)
                {Map.put(items, ref, item), item.apre_next, true}
            end
        end,
        {plan.items, Archive.next_ids(st.a), false},
        plan.order
      )

    if launched, do: put_in(st.plan.items, items), else: st
  end

  defp launch_archive_prep(st, %{ref: ref, block: block, res: res, entry: entry} = item, ids) do
    witness_omitted = Map.get(res, :witness_omitted, false)
    pre = Map.get(item, :pre)
    use_pre? = Archive.pre_compatible?(pre, witness_omitted) and st.test_archive_prep_hook == nil

    {nouts, nins} =
      if use_pre? do
        {pre.nouts, pre.nins}
      else
        Enum.reduce(block.txs, {0, 0}, fn tx, {o, i} ->
          {o + length(tx.outputs), i + length(tx.inputs)}
        end)
      end

    next = %{block: ids.block + 1, out: ids.out + nouts, inp: ids.inp + nins}
    owner = self()
    tag = {:apre, st.plan.gen, ref}
    reader = Archive.kv_reader(st.a)

    history =
      cond do
        ids.block == entry.height and unique_txids?(st, entry) -> :unique
        item.history == :unique -> nil
        true -> item.history
      end

    body =
      cond do
        use_pre? -> {:pre, %Block{header: block.header, txs: nil, raw: nil}, pre}
        is_binary(block.raw) -> {:raw, block.raw}
        true -> {:decoded, block}
      end

    %{spent: spent, delta: %{created: created, spent: sp} = res_delta} = res
    delta = %{created: created, spent: sp, id_only: Map.get(res_delta, :id_only, false)}
    height = entry.height
    hook = st.test_archive_prep_hook
    launched = System.monotonic_time(:microsecond)

    {pid, mref} =
      spawn_monitor(fn ->
        result =
          try do
            {block_arg, prep_opts} =
              case body do
                {:pre, min_block, pre_data} ->
                  {min_block, [witness_omitted: witness_omitted, pre: pre_data]}

                {:raw, raw} ->
                  b = elem(Block.decode_exact(raw), 1)
                  if hook, do: hook.(b)
                  {b, [witness_omitted: witness_omitted]}

                {:decoded, b} ->
                  if hook, do: hook.(b)
                  {b, [witness_omitted: witness_omitted]}
              end

            p =
              Archive.prepare_append(
                block_arg,
                height,
                spent,
                ids,
                delta,
                reader,
                history,
                prep_opts
              )

            {:ok,
             Map.merge(p, %{
               launched_at: launched,
               worker_us: System.monotonic_time(:microsecond) - launched
             })}
          rescue
            e in [Exnode.StorageError, Exnode.Store.KV.Error] ->
              reraise e, __STACKTRACE__
          catch
            kind, reason -> {:error, {kind, reason}}
          end

        send(owner, {:archive_prep_done, tag, result})
      end)

    %{item | apre: {:pending, tag, pid, mref}, apre_next: next}
  end

  defp await_archive_prep(st, %{
         ref: ref,
         state: :ready,
         failure: nil,
         apre: {:pending, tag, _, _}
       }) do
    receive do
      {:archive_prep_done, ^tag, result} ->
        st = archive_prep_result(st, tag, result)
        {:ok, st, Map.fetch!(st.plan.items, ref)}
    after
      0 -> :pending
    end
  end

  defp await_archive_prep(st, head), do: {:ok, st, head}

  defp archive_prep_result(st, {:apre, gen, ref} = tag, result) do
    case st.plan do
      %{gen: ^gen, items: %{^ref => %{apre: {:pending, ^tag, _pid, mref}} = item} = items} ->
        Process.demonitor(mref, [:flush])

        {item, us} =
          case result do
            {:ok, p} ->
              Telemetry.cs_time(
                :apre_latency,
                System.monotonic_time(:microsecond) - p.launched_at
              )

              Telemetry.cs_time(:apre_worker, p.worker_us)
              {%{item | apre: {:done, p}}, p.prepare_us}

            {:error, _} ->
              {%{item | apre: :none}, 0}
          end

        st = put_in(st.plan.items, %{items | ref => item})

        st
        |> update_pstats(%{archive_prep_us: us, archive_prep_jobs: 1})
        |> queue_drive()

      _ ->
        update_pstat(st, :archive_prep_stale, 1)
    end
  end

  defp archive_prep_down(%__MODULE__{plan: %{items: items}} = st, mref, reason)
       when reason != :normal do
    case Enum.find_value(items, fn {ref, i} ->
           if match?(%{apre: {:pending, _, _, ^mref}}, i), do: {ref, i}
         end) do
      {ref, item} ->
        case reason do
          {e, stack} when is_list(stack) ->
            if Quarantine.host_fault?(:error, e, stack) do
              :erlang.raise(:error, e, stack)
            end

          _ ->
            :ok
        end

        st = put_in(st.plan.items, %{items | ref => %{item | apre: :none}})
        {:ok, queue_drive(update_pstat(st, :archive_prep_down, 1))}

      nil ->
        :unknown
    end
  end

  defp archive_prep_down(_st, _mref, _reason), do: :unknown

  defp admitted?(st) do
    plan = st.plan

    plan.n == 0 or
      (plan.n < st.pipeline_depth and plan.bytes + pf_retained(plan) < st.pipeline_bytes)
  end

  defp pf_retained(%{pf: %Prefetch{retained: r}}), do: r
  defp pf_retained(_), do: 0

  defp admit_fun(st) do
    max = st.pipeline_bytes
    fn pf -> pf.retained + plan_bytes(st) < max end
  end

  defp plan_bytes(%__MODULE__{plan: %{bytes: b}}), do: b
  defp plan_bytes(_), do: 0

  defp extend_plan(st) do
    plan = st.plan
    idx = Headers.index(st.headers)
    tip_entry = HeaderIndex.lookup(idx, Archive.tip(st.a).hash)

    case timed_find_target(st, idx, tip_entry) do
      {nil, st} ->
        {:waiting, st}

      {target, st} ->
        last = plan.last
        anc = HeaderIndex.ancestor(idx, target, last.height)

        cond do
          target.hash == last.hash ->
            {:waiting, st}

          anc != nil and anc.hash == last.hash and target.height > last.height ->
            ext = path(idx, last, target)

            if plan.archived or Enum.any?(ext, &(Archive.block_id(st.a, &1.hash) != nil)) do
              {:waiting, put_in(st.plan.final, true)}
            else
              pf = Prefetch.extend(plan.pf, ext, idx, Archive.reader(st.a), admit_fun(st))
              st = update_pstat(st, :extensions, 1)
              {:extended, %{st | plan: %{plan | todo: ext, last: List.last(ext), pf: pf}}}
            end

          true ->
            {:waiting, %{st | plan: %{plan | final: true}, retarget: true}}
        end
    end
  end

  defp cancel_plan(st, opts \\ [])
  defp cancel_plan(%__MODULE__{plan: nil} = st, _opts), do: st

  defp cancel_plan(st, opts) do
    plan = st.plan
    wait? = Keyword.get(opts, :wait?, false)
    refs = Map.keys(plan.items)
    if refs != [], do: ScriptExec.cancel(st.exec, refs)
    if plan.pf, do: Prefetch.stop(plan.pf, wait?: wait?)

    pending_apre =
      for {_, %{apre: {:pending, _tag, pid, mref}}} <- plan.items, do: {pid, mref}

    if wait? do
      refs =
        for {pid, mref} <- pending_apre do
          ref = renew_monitor(pid, mref)
          Process.exit(pid, :kill)
          ref
        end

      for ref <- refs, do: await_down(ref, 5_000)
    else
      for {pid, mref} <- pending_apre do
        Process.exit(pid, :kill)
        Process.demonitor(mref, [:flush])
      end
    end

    %{st | plan: nil, a: Archive.clear_last_commit(st.a)}
  end

  # When a callback exits, `terminate/2` gets the state from before it, whose
  # monitors the callback may have removed or whose `:DOWN` it may have taken:
  # waiting on such a ref runs to the timeout, with store.lock held. A new
  # monitor on a dead pid delivers `:noproc` at once (see `Prefetch.stop/2`).
  defp renew_monitor(pid, mref) do
    Process.demonitor(mref, [:flush])
    Process.monitor(pid)
  end

  defp await_down(ref, timeout) do
    receive do
      {:DOWN, ^ref, :process, _, _} -> :ok
    after
      timeout -> Process.demonitor(ref, [:flush])
    end
  end

  defp maybe_clear_last_commit(%__MODULE__{a: %Archive{last_commit: nil}} = st), do: st

  defp maybe_clear_last_commit(%__MODULE__{a: %Archive{last_commit: %{from: from}}} = st) do
    if st.plan == nil or not Prefetch.has_epoch?(st.plan.pf, from) do
      %{st | a: Archive.clear_last_commit(st.a)}
    else
      st
    end
  end

  defp take_prefetched(st, entry, expected_mode) do
    {result, pf} = Prefetch.take(st.plan.pf, entry, Archive.reader(st.a), admit_fun(st))
    st = put_in(st.plan.pf, pf)

    case result do
      :wait ->
        {:wait, st}

      {:ok, block, epoch, tagged_answers, history, stats} ->
        st = %{
          st
          | pf_work: Telemetry.add_counts(st.pf_work, stats),
            pf_window: Telemetry.add_counts(st.pf_window, stats)
        }

        {pf_mode, answers, pre} = unwrap_prefetch_answers(tagged_answers)

        cond do
          pf_mode != expected_mode ->
            # Validation mode changed (e.g. header reorg away from milestone)
            # while prefetch was in flight: ensure decoded block if needed, discard answers.
            block =
              if expected_mode == :full and block.txs == nil,
                do: elem(Block.decode_exact(block.raw), 1),
                else: block

            {block, pre, nil, history,
             maybe_clear_last_commit(update_in(st.pf_stats.stale, &(&1 + 1)))}

          epoch == Archive.epoch(st.a) ->
            {block, pre, answers, history,
             maybe_clear_last_commit(update_in(st.pf_stats.used, &(&1 + 1)))}

          true ->
            reval =
              if expected_mode == :milestone,
                do: Archive.revalidate_ids(st.a, epoch, answers, history),
                else: Archive.revalidate(st.a, epoch, answers, history)

            case reval do
              {:ok, answers, history, dropped} ->
                st =
                  %{
                    st
                    | pf_stats: %{
                        st.pf_stats
                        | revalidated: st.pf_stats.revalidated + 1,
                          reval_dropped: st.pf_stats.reval_dropped + dropped
                      }
                  }
                  |> maybe_clear_last_commit()

                {block, pre, answers, history, st}

              :stale ->
                {block, pre, nil, nil,
                 maybe_clear_last_commit(update_in(st.pf_stats.stale, &(&1 + 1)))}
            end
        end

      :none ->
        st =
          if(pf.depth > 0, do: update_in(st.pf_stats.none, &(&1 + 1)), else: st)
          |> maybe_clear_last_commit()

        {load_block(st, entry), nil, nil, nil, st}
    end
  end

  defp unwrap_prefetch_answers({:ids, answers, pre}), do: {:milestone, answers, pre}
  defp unwrap_prefetch_answers({:full, answers, pre}), do: {:full, answers, pre}
  defp unwrap_prefetch_answers({:ids, answers}), do: {:milestone, answers, nil}
  defp unwrap_prefetch_answers({:full, answers}), do: {:full, answers, nil}
  defp unwrap_prefetch_answers(answers) when is_map(answers), do: {:full, answers, nil}

  defp prepare_next(st) do
    [entry | rest] = st.plan.todo
    idx = Headers.index(st.headers)
    block_policy = Policy.for_block(st.policy, idx, entry, st.p)
    expected_mode = if block_policy == :milestone, do: :milestone, else: :full

    if expected_mode == :full and plan_has_id_only?(st.plan) do
      # Drain in-flight milestone items (id_only deltas) before preparing a
      # :full block so full validation never queries compact ID-only state.
      {:wait, st}
    else
      st =
        if expected_mode == :full and Archive.has_uncommitted_id_only?(st.a),
          do: commit(st),
          else: st

      do_prepare_next(st, entry, rest, idx, block_policy, expected_mode)
    end
  end

  defp plan_has_id_only?(%{items: items}) do
    Enum.any?(items, fn
      {_ref, %{res: %{delta: %{id_only: true}}}} -> true
      _ -> false
    end)
  end

  defp do_prepare_next(st, entry, rest, idx, block_policy, expected_mode) do
    loaded =
      try do
        take_prefetched(st, entry, expected_mode)
      rescue
        e -> {:crash, {:crash, e, __STACKTRACE__}, st}
      catch
        kind, reason -> {:crash, {:crash, {kind, reason}, __STACKTRACE__}, st}
      end

    now = System.monotonic_time(:microsecond)

    case loaded do
      {:wait, st} ->
        {:wait, %{st | pf_wait_since: st.pf_wait_since || now}}

      {:crash, crash, st} ->
        {:ok, add_item(st, entry, rest, nil, nil, crash, 0, false, nil)}

      {block, pre, answers, history, st} ->
        since = st.pf_wait_since
        st = %{st | pf_wait_since: nil}

        if since,
          do: Process.put(:perf_pfwait_us, (Process.get(:perf_pfwait_us) || 0) + now - since)

        t0 = System.monotonic_time(:microsecond)

        view =
          :queue.fold(
            fn ref, acc ->
              case Map.fetch!(st.plan.items, ref).res do
                nil -> acc
                res -> [res.delta | acc]
              end
            end,
            [],
            st.plan.order
          )

        spec_out = Archive.next_ids(st.a).out + st.plan.new_outputs
        archived = Archive.block_id(st.a, entry.hash) != nil

        result =
          try do
            case block_policy do
              :milestone ->
                ta = System.monotonic_time(:microsecond)
                prev = HeaderIndex.prev(idx, entry)
                skip_wit? = Policy.skip_witness?(st.policy, idx, entry)

                with :ok <-
                       tag_stage(
                         :check_block,
                         unchecked_authenticate_block(st, entry, block, prev, skip_wit?)
                       ),
                     _ <- add_us(:perf_auth_us, ta),
                     :ok <- tag_stage(:connect, override(st, block, entry)),
                     _ <-
                       Process.put(
                         :perf_rules_us,
                         (Process.get(:perf_rules_us) || 0) + System.monotonic_time(:microsecond) -
                           ta
                       ) do
                  opts =
                    [
                      view: view,
                      committed_ids: answers,
                      compact_txs: pre && pre.compact_txs
                    ] ++
                      if(archived, do: [], else: [base_out: spec_out])

                  trec = System.monotonic_time(:microsecond)

                  r =
                    case Connect.reconstruct_block(st.a, block, entry, st.p, idx, opts) do
                      {:ok, res} -> {:ok, Map.put(res, :witness_omitted, skip_wit?)}
                      other -> tag_stage(:connect, other)
                    end

                  add_us(:perf_reconstruct_us, trec)
                  r
                end

              {:full, scripts: scripts_opt, reason: _} ->
                tc = System.monotonic_time(:microsecond)

                with :ok <- tag_stage(:check_block, unchecked_check_block(st, entry, block)),
                     _ <- add_us(:perf_checkblock_us, tc),
                     :ok <-
                       tag_stage(
                         :contextual,
                         unchecked_contextual_check_block(st, entry, block, idx)
                       ),
                     :ok <- tag_stage(:connect, override(st, block, entry)),
                     _ <-
                       Process.put(
                         :perf_rules_us,
                         (Process.get(:perf_rules_us) || 0) + System.monotonic_time(:microsecond) -
                           tc
                       ) do
                  scripts = if st.test_skip_scripts, do: false, else: scripts_opt

                  opts =
                    [
                      scripts: scripts,
                      view: view,
                      committed: answers,
                      script_engine: st.script_engine
                    ] ++ if(archived, do: [], else: [base_out: spec_out])

                  tconn = System.monotonic_time(:microsecond)

                  r =
                    tag_stage(
                      :connect,
                      Connect.connect_block(st.a, block, entry, st.p, idx, opts)
                    )

                  Process.put(
                    :perf_connect_us,
                    (Process.get(:perf_connect_us) || 0) + System.monotonic_time(:microsecond) -
                      tconn
                  )

                  r
                end
            end
          rescue
            e -> {:crash, e, __STACKTRACE__}
          catch
            kind, reason -> {:crash, {kind, reason}, __STACKTRACE__}
          end

        validate_us = System.monotonic_time(:microsecond) - t0
        rules_us = Process.delete(:perf_rules_us) || 0
        connect_us = Process.delete(:perf_connect_us) || 0
        checkblock = Process.delete(:perf_checkblock_us) || 0
        auth_us = Process.delete(:perf_auth_us) || 0
        reconstruct_us = Process.delete(:perf_reconstruct_us) || 0

        Telemetry.record_validation_window(checkblock, rules_us, connect_us,
          auth_us: auth_us,
          reconstruct_us: reconstruct_us
        )

        st =
          update_pstats(st, %{
            prep_rules_us: rules_us,
            prep_connect_us: connect_us + reconstruct_us
          })

        case result do
          {:ok, res} ->
            {:ok,
             add_item(st, entry, rest, block, pre, {:ok, res}, validate_us, archived, history)}

          other ->
            {:ok, add_item(st, entry, rest, block, pre, other, validate_us, false, nil)}
        end
    end
  end

  defp wait_reason(%__MODULE__{plan: %{} = plan} = st) do
    head =
      case peek_head(plan) do
        {:ok, %{state: :ready, failure: nil, apre: {:pending, _, _, _}}} -> :apre
        {:ok, %{state: s}} -> s
        :empty -> :empty
      end

    why =
      cond do
        st.pf_wait_since != nil -> :prefetch
        plan.todo == [] or plan.final -> :no_blocks
        not admitted?(st) -> :full
        true -> :other
      end

    {head, why}
  end

  defp wait_reason(_st), do: :no_plan

  defp add_us(key, t0),
    do: Process.put(key, (Process.get(key) || 0) + System.monotonic_time(:microsecond) - t0)

  defp unchecked_check_block(st, entry, block) do
    if MapSet.member?(st.checked, entry.hash) do
      :ok
    else
      case BlockRules.check_block(block, st.p,
             signet_check: &Signet.check(&1, st.p, st.script_engine)
           ) do
        {:error, {:crash, r}} -> raise Scripts.LocalError, reason: r
        other -> other
      end
    end
  end

  defp unchecked_contextual_check_block(st, entry, block, idx) do
    if MapSet.member?(st.checked, entry.hash) do
      :ok
    else
      BlockRules.contextual_check_block(block, HeaderIndex.prev(idx, entry), st.p, idx)
    end
  end

  defp unchecked_authenticate_block(st, entry, block, prev, skip_wit?) do
    if MapSet.member?(st.authenticated, entry.hash) or MapSet.member?(st.checked, entry.hash) do
      :ok
    else
      block = if block.txs == nil, do: elem(Block.decode_exact(block.raw), 1), else: block
      authenticate_block(block, prev, st.p, check_witness: not skip_wit?)
    end
  end

  defp add_item(st, entry, rest, block, pre, result, validate_us, archived, history) do
    plan = st.plan
    ref = make_ref()
    order = st.plan_seq
    now = System.monotonic_time(:microsecond)

    item = %{
      ref: ref,
      order: order,
      entry: entry,
      block: block,
      pre: pre,
      res: nil,
      state: :failed,
      failure: nil,
      pending: 0,
      outcomes: [],
      new_outputs: 0,
      bytes: 0,
      validate_us: validate_us,
      archived: archived,
      history: if(archived, do: nil, else: history),
      apre: nil,
      apre_next: nil,
      prepared_at: now,
      done_at: now,
      head_at: if(plan.n == 0, do: now)
    }

    {item, final} = settle(st, plan.gen, item, block, result)
    item = if archived, do: %{item | new_outputs: 0}, else: item

    plan = %{
      plan
      | todo: rest,
        order: :queue.in(ref, plan.order),
        items: Map.put(plan.items, ref, item),
        n: plan.n + 1,
        bytes: plan.bytes + item.bytes,
        new_outputs: plan.new_outputs + item.new_outputs,
        final: plan.final or final
    }

    st = %{
      st
      | plan: plan,
        plan_seq: order + 1,
        current_blocks: Map.delete(st.current_blocks, entry.hash)
    }

    note_occupancy(st)
  end

  defp settle(st, gen, item, block, result) do
    ref = item.ref
    order = item.order

    case result do
      {:ok, res} ->
        checks = res.checks || []
        chunks = Scripts.chunk_checks(checks, engine: st.script_engine)

        item = %{
          item
          | res: res,
            new_outputs: res.n_outputs,
            bytes: item_bytes(block, res, item.pre)
        }

        if chunks == [] do
          {%{item | state: :ready, res: %{res | checks: nil}}, false}
        else
          hook = st.test_script_hook

          jobs =
            chunks
            |> Enum.with_index()
            |> Enum.map(fn {c, i} ->
              %{
                tag: {:blk, gen, ref, i},
                group: ref,
                prio: {order, i},
                checks: c,
                flags: res.flags,
                pre: if(hook && i == 0, do: fn -> hook.(block) end)
              }
            end)

          ScriptExec.submit(st.exec, jobs)
          {%{item | state: :scripts, pending: length(chunks), res: %{res | checks: nil}}, false}
        end

      {:error, _stage, _} = err ->
        {%{item | state: :failed, failure: err}, true}

      {:error, _} = err ->
        {%{item | state: :failed, failure: err}, true}

      {:crash, _, _} = crash ->
        {%{item | state: :failed, failure: crash}, true}
    end
  end

  defp item_bytes(%Block{raw: raw, txs: txs}, res, pre) do
    raw_b = if is_binary(raw), do: byte_size(raw), else: 0

    body_b =
      if txs == nil,
        do: raw_b + Archive.pre_encode_bytes(pre),
        else: 3 * raw_b + Archive.pre_encode_bytes(pre)

    checks_b =
      Enum.reduce(res.checks || [], 0, fn {_tx, spent}, acc ->
        acc + Enum.reduce(spent, 0, fn {spk, _}, a -> a + byte_size(spk) + 16 end)
      end)

    spent_n =
      case res.delta.spent do
        s when is_list(s) -> length(s)
        %MapSet{} = s -> MapSet.size(s)
      end

    created_b = if Map.get(res.delta, :id_only, false), do: 64, else: 160
    body_b + checks_b + created_b * map_size(res.delta.created) + 48 * spent_n
  end

  defp script_result(st, {:blk, gen, ref, _i}, outcome, wstats) do
    st =
      update_pstats(st, %{
        script_jobs: 1,
        script_native_us: wstats.native_us,
        script_txs: wstats.txs
      })

    case st.plan do
      %{gen: ^gen, items: %{^ref => %{state: :scripts} = item} = items} ->
        item = record_outcome(item, outcome)

        if match?(%{state: :ready, failure: {:invalid, _}}, item),
          do: ScriptExec.cancel(st.exec, [ref])

        queue_drive(put_in(st.plan.items, %{items | ref => item}))

      %{gen: ^gen} ->
        queue_drive(st)

      _ ->
        update_pstat(st, :stale_results, 1)
    end
  end

  defp script_result(st, _tag, _outcome, _wstats), do: update_pstat(st, :stale_results, 1)

  defp record_outcome(item, outcome) do
    item = %{item | pending: item.pending - 1, outcomes: [outcome | item.outcomes]}

    cond do
      match?({:invalid, _}, outcome) ->
        %{item | state: :ready, failure: outcome, done_at: System.monotonic_time(:microsecond)}

      item.pending == 0 ->
        failure =
          case Scripts.combine(item.outcomes) do
            :ok -> nil
            f -> f
          end

        %{item | state: :ready, failure: failure, done_at: System.monotonic_time(:microsecond)}

      true ->
        item
    end
  end

  defp prefetch_result(%__MODULE__{plan: %{pf: %Prefetch{} = pf}} = st, tag, result) do
    case Prefetch.reply(pf, tag, result) do
      {:ok, pf} -> queue_drive(put_in(st.plan.pf, pf))
      :unknown -> st
    end
  end

  defp prefetch_result(st, _tag, _result), do: st

  defp handle_down(%__MODULE__{plan: %{pf: %Prefetch{} = pf}} = st, mref, down) do
    case Prefetch.down(pf, mref) do
      {:ok, pf} -> {:ok, queue_drive(put_in(st.plan.pf, pf))}
      :unknown -> down_other(st, mref, down)
    end
  end

  defp handle_down(st, mref, down), do: down_other(st, mref, down)

  defp down_other(%__MODULE__{flushing: %{mref: mref}}, mref, {:DOWN, _, :process, _, reason})
       when reason != :normal do
    flush_worker_crashed!(reason)
  end

  defp down_other(st, mref, {:DOWN, _, :process, _, reason}) do
    case archive_prep_down(st, mref, reason) do
      {:ok, st} -> {:ok, st}
      :unknown -> {:unknown, st}
    end
  end

  defp any_down(%__MODULE__{exec_private: {_, mref}}, mref, reason, _down),
    do: exit({:script_exec_down, reason})

  defp any_down(st, mref, _reason, down), do: elem(handle_down(st, mref, down), 1)

  defp retire(st, item) do
    {{:value, head_ref}, order} = :queue.out(st.plan.order)
    items = Map.delete(st.plan.items, head_ref)
    now0 = System.monotonic_time(:microsecond)

    items =
      case :queue.peek(order) do
        {:value, next_ref} ->
          Map.update!(items, next_ref, &%{&1 | head_at: &1.head_at || now0})

        :empty ->
          items
      end

    st = update_pstat(st, :head_wait_us, max(0, item.done_at - (item.head_at || item.done_at)))

    plan = %{
      st.plan
      | order: order,
        items: items,
        n: st.plan.n - 1,
        bytes: st.plan.bytes - item.bytes,
        new_outputs: st.plan.new_outputs - item.new_outputs
    }

    st = %{st | plan: plan}
    now = System.monotonic_time(:microsecond)

    st =
      update_pstats(st, %{
        retire_wait_us: now - item.done_at,
        scripts_latency_us: item.done_at - item.prepared_at
      })

    case item.failure do
      nil ->
        case archive_connect(st, item) do
          {:ok, a, archive_us} ->
            {:retired, archive_block(st, item, a, archive_us, item.done_at - item.prepared_at)}

          {:crash, _, _} = crash ->
            st = cancel_plan(st)
            archive_crashed(st, item, crash)
        end

      {:error, stage, reason} ->
        st = cancel_plan(st)

        {:failed,
         %{fail_block(st, item.entry, item.block, stage, {:error, reason}) | retarget: true}}

      {:error, _} = err ->
        st = cancel_plan(st)
        {:failed, %{fail_block(st, item.entry, item.block, :connect, err) | retarget: true}}

      {:invalid, reason} ->
        st = cancel_plan(st)

        {:failed,
         %{
           fail_block(st, item.entry, item.block, :connect, {:error, {:consensus, reason}})
           | retarget: true
         }}

      {:local, reason} ->
        st = cancel_plan(st)
        crash = {:crash, {:error, %Scripts.LocalError{reason: reason}}, []}
        {:failed, %{quarantine_block(st, item.entry, item.block, crash) | retarget: true}}

      {:crash, _, _} = crash ->
        Quarantine.raise_if_host_fault(crash)
        st = cancel_plan(st)
        {:failed, %{quarantine_block(st, item.entry, item.block, crash) | retarget: true}}
    end
  end

  # --- pipeline diagnostics ----------------------------------------------------

  defp update_pstat(st, k, n), do: %{st | pstats: Map.update(st.pstats, k, n, &(&1 + n))}
  defp update_pstats(st, m), do: %{st | pstats: Telemetry.add_counts(st.pstats, m)}

  defp hwm(st, k, v), do: %{st | pstats: Map.update(st.pstats, k, v, &max(&1, v))}

  defp note_occupancy(%__MODULE__{plan: plan} = st) do
    st
    |> hwm(:items_hwm, plan.n)
    |> hwm(:bytes_hwm, plan.bytes + pf_retained(plan))
    |> hwm(:prefetch_hwm, if(plan.pf, do: Prefetch.in_flight(plan.pf), else: 0))
  end

  defp note_turn(st, us) do
    st
    |> update_pstats(%{turns: 1, turn_us: us})
    |> hwm(:turn_max_us, us)
  end

  defp note_wait(%__MODULE__{plan: plan} = st) do
    case plan && peek_head(plan) do
      {:ok, %{state: :scripts}} -> update_pstat(st, :waits_head_scripts, 1)
      _ -> update_pstat(st, :waits_other, 1)
    end
  end

  # --- waiters (synchronous submission, reconsider) ------------------------

  defp answer_waiters(%__MODULE__{waiters: []} = st), do: st

  defp answer_waiters(st) do
    st = await_flush(st)
    {waiters, st} = {Enum.reverse(st.waiters), %{st | waiters: []}}

    st =
      Enum.reduce(waiters, st, fn
        {:submit, from, hash, raw}, st ->
          reply = submit_outcome(st, hash)

          st =
            case reply do
              {:error, r} ->
                if Map.has_key?(st.rejected_seen, hash),
                  do: st,
                  else: add_round_rejected(st, hash, raw, r, false)

              _ ->
                st
            end

          GenServer.reply(from, reply)
          st

        {:reply, from, value}, st ->
          GenServer.reply(from, value)
          st
      end)

    %{st | current_blocks: %{}, rejected_seen: %{}} |> flush_round() |> maybe_clear_reorg_work()
  end

  defp submit_outcome(st, hash) do
    cond do
      MapSet.member?(st.poisoned, hash) ->
        {:error, {:crash, "validation crashed; block quarantined"}}

      Map.has_key?(st.rejected_seen, hash) ->
        {:error, Map.fetch!(st.rejected_seen, hash)}

      Archive.on_chain?(st.a, Archive.block_id(st.a, hash) || -1) ->
        {:ok, :connected}

      true ->
        {:ok, :stored}
    end
  end

  defp current_block(st) do
    case Map.values(st.current_blocks) do
      [b | _] -> b
      [] -> nil
    end
  end

  defp work_key(st, e) do
    seq =
      case :ets.lookup(st.availability, e.hash) do
        [{_, s}] -> s
        [] -> 0
      end

    {-e.chain_work, seq, e.hash}
  end

  defp timed_find_target(st, idx, tip_entry) do
    t0 = System.monotonic_time(:microsecond)
    target = find_target(st, idx, tip_entry)

    {target,
     update_pstats(st, %{retargets: 1, retarget_us: System.monotonic_time(:microsecond) - t0})}
  end

  defp find_target(st, idx, tip_entry) do
    tip_key = work_key(st, tip_entry)

    candidates =
      st.blocks
      |> MapSet.to_list()
      |> Enum.concat(MapSet.to_list(st.disconnected))
      |> Enum.uniq()
      |> Enum.map(&HeaderIndex.lookup(idx, &1))
      |> Enum.reject(
        &(&1 == nil or &1.status == :failed or not :ets.member(st.availability, &1.hash) or
            work_key(st, &1) >= tip_key or
            MapSet.member?(st.poisoned, &1.hash))
      )
      |> Enum.sort_by(&work_key(st, &1))

    candidates
    |> Enum.reduce_while(MapSet.new(), fn c, bad ->
      if MapSet.member?(bad, c.hash) do
        {:cont, bad}
      else
        fork = HeaderIndex.last_common_ancestor(idx, tip_entry, c)
        path = path(idx, fork, c)

        case Enum.split_while(
               path,
               &(&1.status != :failed and have?(st, &1.hash) and
                   not MapSet.member?(st.poisoned, &1.hash))
             ) do
          {_, []} -> {:halt, {:found, c}}
          {_, unusable} -> {:cont, Enum.reduce(unusable, bad, &MapSet.put(&2, &1.hash))}
        end
      end
    end)
    |> case do
      {:found, c} -> c
      _ -> nil
    end
  end

  defp path(idx, fork, target) do
    Stream.unfold(target, fn
      e when e.height <= fork.height -> nil
      e -> {e, HeaderIndex.prev(idx, e)}
    end)
    |> Enum.reverse()
  end

  defp disconnect_to(st, fork) do
    if Archive.tip(st.a).height > fork.height do
      st = commit(st)

      st =
        if st.mempool do
          {:ok, b} = Archive.read_block_txs(st.a, Archive.tip(st.a).id)
          mempool_event(st, {:disconnected, b.txs})
        else
          st
        end

      old = Archive.tip(st.a).hash
      new_height = Archive.tip(st.a).height - 1
      provenance = Provenance.trim_above(st.provenance, new_height)
      # Keep active_gen odd across disconnect_tip (including its KV write) because
      # disconnect_tip lowers committed_live/onchain before deleting spend records
      # from KV, so readers must stay out until the whole disconnect completes.
      a =
        View.with_active_mutation(st.view, fn ->
          {a, _id} = Archive.disconnect_tip(st.a, [Provenance.encode_op(provenance)])
          a = note_durable(a, st.durable_epoch)
          View.publish(st.view, a)
          a
        end)

      st = %{st | provenance: provenance}

      st = take_snapshot_and_prune(st, a)
      if st.a != a, do: View.put_committed(st.view, st.a)
      notify(st, {:block_disconnected, old})
      disconnect_to(%{st | disconnected: MapSet.put(st.disconnected, old)}, fork)
    else
      st
    end
  end

  defp archive_connect(st, %{entry: entry, block: block, res: res} = item) do
    t1 = System.monotonic_time(:microsecond)

    prepared =
      case item do
        %{apre: {:done, p}} -> p
        _ -> nil
      end

    a =
      View.with_active_mutation(st.view, fn ->
        a =
          Archive.connect(st.a, block, entry.height, res.spent,
            delta: res.delta,
            commit: false,
            history: item.history,
            prepared: prepared,
            pre: Map.get(item, :pre),
            unique_txids: unique_txids?(st, entry),
            witness_omitted: Map.get(res, :witness_omitted, false)
          )

        txids =
          case res.delta.txids do
            %MapSet{} = s -> MapSet.to_list(s)
            m when is_map(m) -> Map.keys(m)
            _ -> Enum.map(block.txs, & &1.txid)
          end

        View.put_tip(st.view, Archive.tip(a), txids, Archive.has_uncommitted_id_only?(a))
        a
      end)

    if hook = st.test_archive_hook, do: hook.(block)
    {:ok, a, System.monotonic_time(:microsecond) - t1}
  catch
    kind, reason ->
      if Quarantine.host_fault?(kind, reason, __STACKTRACE__),
        do: :erlang.raise(kind, reason, __STACKTRACE__)

      {:crash, {kind, reason}, __STACKTRACE__}
  end

  defp unique_txids?(st, entry) do
    if Archive.linear?(st.a) do
      idx = Headers.index(st.headers)
      prev = HeaderIndex.prev(idx, entry)
      Connect.bip34_unique_txids?(entry, prev, st.p, idx)
    else
      false
    end
  end

  defp archive_crashed(st, %{entry: entry, block: block}, {:crash, error, stack}) do
    st = await_flush(st)
    hex = Hash.to_hex(entry.hash)
    msg = Quarantine.crash_message(error, stack)

    Logger.critical(
      "block #{hex} at #{entry.height}: archiving crashed, block quarantined (please report); " <>
        "restarting the chain state from its last commit:\n#{msg}"
    )

    st = spill_pending_to_disk(st)
    poison(st, entry, block, error, msg)
    exit({:shutdown, {:archive_crashed, hex}})
  end

  defp archive_block(
         st,
         %{entry: entry, block: block, res: res} = item,
         a,
         archive_us,
         scripts_us
       ) do
    Process.put(:perf_scripts_us, (Process.get(:perf_scripts_us) || 0) + scripts_us)
    mode = Map.get(res, :validation_mode, :full)
    pre = Map.get(item, :pre)
    counts = if pre != nil, do: {pre.n_tx, pre.nins}, else: nil
    st = Telemetry.perf(st, block, item.validate_us, archive_us, mode, counts)
    key = if res.scripts_checked, do: :checked, else: :skipped
    st = %{st | script_stats: Map.update!(st.script_stats, key, &(&1 + 1))}

    provenance =
      Provenance.record(st.provenance, entry.height, mode, st.policy.milestone,
        witness_omitted: Map.get(res, :witness_omitted, false)
      )

    notify(st, {:block_connected, entry.hash, entry.height})

    st =
      cond do
        st.mempool == nil ->
          st

        ibd_mempool_idle?(st, entry.height) ->
          mempool_event(st, {:connected_tip_only})

        true ->
          mempool_block =
            if block.txs == nil, do: elem(Block.decode_exact(block.raw), 1), else: block

          mempool_event(
            st,
            {:connected,
             for(
               tx <- mempool_block.txs,
               do: %{
                 txid: tx.txid,
                 wtxid: tx.wtxid,
                 prevouts: for(i <- tx.inputs, do: {i.prev_hash, i.prev_index})
               }
             )}
          )
      end

    st = drop_pending_mem(st, entry.hash)

    st = %{
      st
      | a: a,
        provenance: provenance,
        blocks: MapSet.delete(st.blocks, entry.hash),
        sources: Map.delete(st.sources, entry.hash),
        disconnected: MapSet.delete(st.disconnected, entry.hash),
        checked: MapSet.delete(st.checked, entry.hash),
        authenticated: MapSet.delete(st.authenticated, entry.hash),
        uncommitted: [{entry.hash, if(st.monitor, do: block.raw, else: nil)} | st.uncommitted]
    }

    {n, bytes} = Archive.batch_size(a)
    if n >= st.batch_blocks or bytes >= st.batch_bytes, do: start_async_commit(st), else: st
  end

  defp tag_stage(_stage, :ok), do: :ok
  defp tag_stage(_stage, {:ok, _} = ok), do: ok
  defp tag_stage(stage, {:error, reason}), do: {:error, stage, reason}

  defp fail_block(st, entry, block, stage, {:error, {result_kind, reason} = r}) do
    Logger.warning("block #{Hash.to_hex(entry.hash)} at #{entry.height} invalid: #{reason}")
    st = commit(st)

    st =
      if Outcome.header_invalidation?(stage, result_kind),
        do: invalidate_headers(st, entry.hash),
        else: st

    notify(st, {:block_invalid, entry.hash, r})
    {source, sources} = Map.pop(st.sources, entry.hash)
    if is_pid(source), do: send(source, {:block_checked, entry.hash, {:error, r}})
    st = unhold(%{st | sources: sources}, entry.hash) |> unhold_failed()
    st = add_round_rejected(st, entry.hash, block.raw, r, false)

    %{
      st
      | disconnected: MapSet.delete(st.disconnected, entry.hash),
        checked: MapSet.delete(st.checked, entry.hash),
        last_failure: r,
        rejected_seen:
          if(st.waiters == [],
            do: st.rejected_seen,
            else: Map.put(st.rejected_seen, entry.hash, r)
          )
    }
  end

  defp quarantine_block(st, entry, block, {:crash, error, stack}) do
    hash = entry.hash
    hex = Hash.to_hex(hash)
    msg = Quarantine.crash_message(error, stack)

    Logger.critical(
      "block #{hex} at #{entry.height}: validation crashed, block quarantined (please report):\n#{msg}"
    )

    st = commit(st)

    block_for_report =
      case block do
        %Block{raw: r} when is_binary(r) ->
          block

        _ ->
          if st.pending_ets != nil do
            case :ets.lookup(st.pending_ets, hash) do
              [{_, r, _}] -> %Block{raw: r}
              [] -> block
            end
          else
            block
          end
      end

    {st, sources} = poison(st, entry, block_for_report, error, msg)
    st = persist_quarantined_raw(st, hash, block_for_report)

    %{
      st
      | poisoned: MapSet.put(st.poisoned, hash),
        blocks: MapSet.delete(st.blocks, hash),
        sources: sources,
        disconnected: MapSet.delete(st.disconnected, hash),
        checked: MapSet.delete(st.checked, hash),
        last_failure: {:crash, "validation crashed"}
    }
  end

  defp poison(st, entry, block, error, msg) do
    hash = entry.hash
    new_count = MapSet.size(MapSet.put(st.poisoned, hash))

    Quarantine.mark_poisoned(
      st.kv,
      st.crash_dir,
      st.view,
      entry,
      block,
      error,
      msg,
      new_count,
      st.staging_kv
    )

    st = take_snapshot_and_prune(st, st.a)
    notify(st, {:block_quarantined, hash, error})
    {source, sources} = Map.pop(st.sources, hash)

    if is_pid(source),
      do: send(source, {:block_checked, hash, {:error, {:crash, "validation crashed locally"}}})

    {st, sources}
  end

  defp load_block(st, entry) do
    case Map.get(st.current_blocks, entry.hash) do
      %Block{} = b ->
        b

      nil ->
        if MapSet.member?(st.blocks, entry.hash),
          do: pending_block(st, entry.hash) || read_archived(st, entry.hash),
          else: read_archived(st, entry.hash)
    end
  end

  defp override(%__MODULE__{rule_override: f}, block, entry) when is_function(f, 2),
    do: f.(block, entry)

  defp override(_st, _block, _entry), do: :ok

  defp read_archived(st, hash) do
    raw =
      case Archive.read_block(st.a, Archive.block_id(st.a, hash)) do
        raw when is_binary(raw) ->
          raw

        {:error, :witness_pruned} ->
          raise "reorg needs block #{Hash.to_hex(hash)}, whose witness data is pruned"
      end

    {:ok, b} = Block.decode_exact(raw)
    b
  end

  defp catch_exit(f) do
    f.()
  catch
    :exit, _ -> :ok
  end

  defp notify(st, msg) do
    Enum.each(st.listeners, fn l -> if pid = GenServer.whereis(l), do: send(pid, msg) end)
  end
end
