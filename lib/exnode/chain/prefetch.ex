defmodule Exnode.Chain.Prefetch do
  @moduledoc """
  The prefetch stage of block connection. While the chain state connects
  block N, worker processes prepare the next `depth` blocks of the path: each reads the block from
  `pending`, decodes it, and computes `Archive.committed_answers/2` for
  every outpoint `Validation.Connect.connect_block/6` will look up (inputs,
  and BIP30 outputs where Core enforces BIP30). That is the txindex lookup,
  the spend record check and the output reads, the largest part of
  connecting a block, now off the chain-state process and in parallel.

  The chain state uses the answers only when they cannot differ from what
  it would compute itself:
  * the archive's committed state is unchanged (`Archive.epoch/1` equal at
    prefetch and at use), or changed by exactly one commit, which
    `Archive.revalidate/4` checks each answer against: the answers it may
    have changed are dropped and looked up again, the rest are kept. Two
    commits, or a disconnect, in between void them;
  * the overlay, the batch and the in-flight blocks still answer first, so
    the answers only stand in for the committed lookup;
  * no prefetch on a path that reconnects already-archived blocks: those
    change which archived blocks are on the chain without a commit.
  Anything else (a stale epoch, a failed or crashed worker, a block not in
  `pending`) falls back to the chain state's own path, as before.

  Cache-aware: outpoints the overlay answers when the worker runs (cached
  coins, uncommitted spends; `ctx.hint`, its native tables only) are not
  looked up (`Archive.prefetch_block/4`). They are absent from the
  answers, so if the overlay drops them before use, the chain state looks
  them up itself: the hint saves I/O, it never supplies an answer.

  The worker also returns the committed txindex rows of the block's own
  txids (`history`, read in the same `multi_get`; where BIP30 applies the
  BIP30 outpoints need them anyway). The block's append reuses them
  instead of reading them again only under the same epoch rule, checked
  again at append (`Archive.connect/5`'s `:history`); otherwise it reads.

  Each result carries the worker's own counters (`stats`): unique outpoints
  `considered`, `omitted` by the hint and `sent` to committed resolution,
  the archive read counters of `Archive.take_stats/0`, and `worker_us`, the
  worker's own busy time. Workers run concurrently, so their times overlap.

  **Asynchronous.** The owner never waits on a worker: a result arrives as
  `{:prefetch_done, tag, result}` (handled with `reply/3`), a crashed
  worker's `:DOWN` with `down/2`, and `take/3` answers `:wait` until the
  next block's result is in. Workers are linked to the owner (they die with
  it); `stop/1` unlinks and kills those left, so the owner sees no exit.
  Results are tagged with a fresh reference per worker, so a late message
  from a stopped prefetch is recognised as stale (`reply/3` returns
  `:unknown`). Admission is bounded by `depth` and by the owner's byte
  budget (`fill/3`'s `admit?`).
  """

  alias Exnode.Archive
  alias Exnode.Archive.Segments
  alias Exnode.Chain.HeaderIndex
  alias Exnode.Codec.Block
  alias Exnode.Store.KV
  alias Exnode.Validation.{Connect, Policy}

  # tasks: FIFO of {hash, tag, epoch}; epochs: %{epoch => count};
  # busy: tag => {pid, mref} (workers currently preparing a block);
  # idle: [{pid, mref}] (persistent workers waiting for their next block,
  # keeping their `Segments` read-FD cache warm across blocks);
  # results: tag => result.
  defstruct todo: [],
            tasks: :queue.new(),
            epochs: %{},
            busy: %{},
            idle: [],
            results: %{},
            retained: 0,
            depth: 0,
            ctx: nil

  @doc """
  Starts prefetching `path` (header entries, in order), keeping up to
  `depth` blocks in progress or ready. `ctx`: `%{kv, params, idx, current, hint}`
  where `current` is a decoded block already in hand (or nil) and `hint`
  is `Archive.overlay_hint/1` of the chain state's archive (or nil).
  `admit?.(pf)` gates each new worker (the owner's byte budget).
  """
  def start(path, depth, reader, ctx, admit? \\ fn _ -> true end)
  def start(_path, depth, _reader, _ctx, _admit?) when depth <= 0, do: %__MODULE__{}

  def start(path, depth, reader, ctx, admit?) do
    fill(%__MODULE__{todo: path, depth: depth, ctx: ctx}, reader, admit?)
  end

  @doc "Appends entries to the path (an extension on the same branch); `ctx.idx` is updated."
  def extend(%__MODULE__{depth: 0} = pf, _entries, _idx, _reader, _admit?), do: pf

  def extend(%__MODULE__{} = pf, entries, idx, reader, admit?),
    do: fill(%{pf | todo: pf.todo ++ entries, ctx: %{pf.ctx | idx: idx}}, reader, admit?)

  @doc "Dispatches blocks to pooled workers while fewer than `depth` are pending or ready and `admit?.(pf)` holds."
  def fill(%__MODULE__{todo: [entry | rest]} = pf, reader, admit?) do
    if :queue.len(pf.tasks) < pf.depth and admit?.(pf) do
      ctx = pf.ctx
      tag = make_ref()
      epoch = Archive.epoch(reader)
      {{pid, mref}, idle} = checkout_worker(pf.idle, ctx)
      send(pid, {:work, tag, reader, entry, ctx})

      fill(
        %{
          pf
          | todo: rest,
            tasks: :queue.in({entry.hash, tag, epoch}, pf.tasks),
            epochs: Map.update(pf.epochs, epoch, 1, &(&1 + 1)),
            busy: Map.put(pf.busy, tag, {pid, mref}),
            idle: idle
        },
        reader,
        admit?
      )
    else
      pf
    end
  end

  def fill(pf, _reader, _admit?), do: pf

  defp checkout_worker([worker | rest], _ctx), do: {worker, rest}

  defp checkout_worker([], ctx) do
    owner = self()
    read_handles = Map.get(ctx, :read_handles)

    pid =
      spawn_link(fn ->
        if is_integer(read_handles) and read_handles > 0 do
          Segments.limit_read_handles(read_handles)
        end

        worker_loop(owner)
      end)

    mref = Process.monitor(pid)
    {{pid, mref}, []}
  end

  defp worker_loop(owner) do
    receive do
      {:work, tag, reader, entry, ctx} ->
        send(owner, {:prefetch_done, tag, prepare(reader, entry, ctx)})
        worker_loop(owner)
    end
  end

  @doc "Records a worker's result and returns the worker to the idle pool. `:unknown` if `tag` is not one of this prefetch's busy workers."
  def reply(%__MODULE__{} = pf, tag, result) do
    case Map.pop(pf.busy, tag) do
      {nil, _} ->
        :unknown

      {{pid, mref}, busy} ->
        {:ok,
         %{
           pf
           | busy: busy,
             idle: [{pid, mref} | pf.idle],
             results: Map.put(pf.results, tag, result),
             retained: pf.retained + result_bytes(result)
         }}
    end
  end

  @doc "A worker's `:DOWN`: if busy, its block falls back (`:none`); if idle, it is dropped from the pool. `:unknown` if not ours."
  def down(%__MODULE__{} = pf, mref) do
    case Enum.find(pf.busy, fn {_tag, {_pid, m}} -> m == mref end) do
      {tag, _} ->
        {:ok, %{pf | busy: Map.delete(pf.busy, tag), results: Map.put(pf.results, tag, :none)}}

      nil ->
        case Enum.split_with(pf.idle, fn {_pid, m} -> m == mref end) do
          {[_ | _], rest} -> {:ok, %{pf | idle: rest}}
          {[], _} -> :unknown
        end
    end
  end

  @doc """
  The result for `entry` (the next block of the path): `{{:ok, block, epoch,
  answers, history, stats}, pf}` (`history`: `Archive.prefetch_block/4`'s
  committed txindex rows of the block's txids, for its append), `{:none,
  pf}` (no prefetch, a failed worker, or a diverged path, which stops the
  prefetch), or `{:wait, pf}` while its worker runs. Taking a result starts
  the next worker.
  """
  def take(%__MODULE__{depth: 0} = pf, _entry, _reader, _admit?), do: {:none, pf}

  def take(%__MODULE__{} = pf, entry, reader, admit?) do
    case :queue.peek(pf.tasks) do
      {:value, {hash, tag, epoch}} when hash == entry.hash ->
        case Map.pop(pf.results, tag) do
          {nil, _} ->
            {:wait, pf}

          {result, results} ->
            epochs =
              case Map.fetch!(pf.epochs, epoch) do
                1 -> Map.delete(pf.epochs, epoch)
                n -> Map.put(pf.epochs, epoch, n - 1)
              end

            pf = %{
              pf
              | tasks: :queue.drop(pf.tasks),
                epochs: epochs,
                results: results,
                retained: pf.retained - result_bytes(result)
            }

            result = if match?({:ok, _, _, _, _, _}, result), do: result, else: :none
            {result, fill(pf, reader, admit?)}
        end

      _ ->
        # The path diverged from what was prefetched: stop.
        stop(pf)
        {:none, %__MODULE__{}}
    end
  end

  @doc "Workers started and not yet taken (running or ready)."
  def in_flight(%__MODULE__{tasks: t}), do: :queue.len(t)

  @doc "True if any running or buffered prefetch task was started at `epoch`."
  def has_epoch?(%__MODULE__{epochs: es}, epoch), do: Map.get(es, epoch, 0) > 0
  def has_epoch?(nil, _epoch), do: false

  @doc "Kills all pooled workers (busy and idle), unlinked first so the owner sees no exit. Pass `wait?: true` on shutdown."
  def stop(%__MODULE__{busy: busy, idle: idle}, opts \\ []) do
    wait? = Keyword.get(opts, :wait?, false)
    all = Map.values(busy) ++ idle

    for {pid, mref} <- all do
      Process.demonitor(mref, [:flush])
      Process.unlink(pid)
    end

    if wait? do
      # Re-monitor with a fresh ref before killing: if `stop/2` already ran
      # once on this struct (e.g. a GenServer exiting after `cancel_plan/1`
      # so `terminate/2` sees the pre-callback state), `Process.monitor/1` on
      # the dead pid delivers `:noproc` immediately instead of waiting 5 s.
      refs =
        for {pid, _mref} <- all do
          ref = Process.monitor(pid)
          Process.exit(pid, :kill)
          ref
        end

      for ref <- refs do
        receive do
          {:DOWN, ^ref, :process, _, _} -> :ok
        after
          5_000 -> Process.demonitor(ref, [:flush])
        end
      end
    else
      for {pid, _mref} <- all, do: Process.exit(pid, :kill)
    end

    :ok
  end

  # Retained bytes of a ready result: the raw block plus its decoded form
  # (or compact pre-encoded refc binaries) and the answer map. An approximation.
  defp result_bytes(
         {:ok, %Block{txs: nil, raw: raw}, _epoch, {:ids, answers, pre}, history, _stats}
       )
       when is_binary(raw) do
    h_bytes = if is_map(history), do: 64 * map_size(history.rows), else: 0
    byte_size(raw) + Archive.pre_encode_bytes(pre) + 64 * map_size(answers) + h_bytes
  end

  defp result_bytes({:ok, %Block{raw: raw}, _epoch, {_mode, answers, pre}, history, _stats})
       when is_binary(raw) do
    h_bytes = if is_map(history), do: 64 * map_size(history.rows), else: 0
    3 * byte_size(raw) + Archive.pre_encode_bytes(pre) + 160 * map_size(answers) + h_bytes
  end

  defp result_bytes({:ok, %Block{raw: raw}, _epoch, {_mode, answers}, history, _stats})
       when is_binary(raw) do
    h_bytes = if is_map(history), do: 64 * map_size(history.rows), else: 0
    3 * byte_size(raw) + 160 * map_size(answers) + h_bytes
  end

  defp result_bytes({:ok, %Block{raw: raw}, _epoch, answers, history, _stats})
       when is_binary(raw) and is_map(answers) do
    h_bytes = if is_map(history), do: 64 * map_size(history.rows), else: 0
    3 * byte_size(raw) + 160 * map_size(answers) + h_bytes
  end

  defp result_bytes(_), do: 0

  # One block: load, decode (only if not already pre-encoded), committed answers.
  # Any failure gives :none.
  defp prepare(reader, entry, ctx) do
    t0 = System.monotonic_time(:microsecond)
    prev = HeaderIndex.prev(ctx.idx, entry)
    milestone? = ctx[:policy] != nil and Policy.milestone_eligible?(ctx.policy, ctx.idx, entry)
    skip_wit? = milestone? and Policy.skip_witness?(ctx.policy, ctx.idx, entry)
    keep_decoded? = Map.get(ctx, :keep_decoded, false)

    unique_txids? =
      Archive.linear?(reader) and Connect.bip34_unique_txids?(entry, prev, ctx.params, ctx.idx)

    case load_block_or_pre(ctx, entry.hash, milestone? and not keep_decoded?, skip_wit?) do
      {:compact, %Block{} = b, pre} ->
        txids = if unique_txids?, do: :unique, else: Connect.txids_from_shapes(pre.tx_shapes_bin)
        ops = Connect.input_ops_from_compact(pre.compact_txs)

        {answers, filter, history} =
          Archive.prefetch_block_ids(reader, ops, Map.get(ctx, :hint), txids)

        stats =
          filter
          |> Map.merge(Archive.take_stats())
          |> Map.put(:worker_us, System.monotonic_time(:microsecond) - t0)

        {:ok, b, Archive.epoch(reader), {:ids, answers, pre}, history, stats}

      {:decoded, %Block{} = b, pre} ->
        txids = if unique_txids?, do: :unique, else: for(tx <- b.txs, do: tx.txid)

        {tagged_answers, filter, history} =
          if milestone? do
            ops = Connect.input_ops(b)

            {answers, filter, history} =
              Archive.prefetch_block_ids(reader, ops, Map.get(ctx, :hint), txids)

            {{:ids, answers, pre}, filter, history}
          else
            ops = Connect.lookup_ops(b, entry, prev, ctx.params, ctx.idx)

            {answers, filter, history} =
              Archive.prefetch_block(reader, ops, Map.get(ctx, :hint), txids)

            {{:full, answers, pre}, filter, history}
          end

        stats =
          filter
          |> Map.merge(Archive.take_stats())
          |> Map.put(:worker_us, System.monotonic_time(:microsecond) - t0)

        {:ok, b, Archive.epoch(reader), tagged_answers, history, stats}

      :none ->
        :none
    end
  rescue
    e in [Exnode.StorageError, Exnode.Store.KV.Error] ->
      reraise e, __STACKTRACE__

    _ ->
      :none
  catch
    _, _ -> :none
  end

  defp load_block_or_pre(
         %{current: %Block{header: %{hash: h}, txs: txs} = b},
         h,
         compact?,
         skip_wit?
       )
       when is_list(txs) do
    pre = Archive.pre_encode_block(b, witness_omitted: skip_wit?)

    if compact?,
      do: {:compact, %Block{header: b.header, txs: nil, raw: b.raw}, pre},
      else: {:decoded, b, pre}
  end

  defp load_block_or_pre(ctx, hash, compact?, skip_wit?) do
    {raw, pre} =
      case Map.get(ctx, :pending_ets) do
        nil ->
          {nil, nil}

        ets ->
          try do
            case :ets.lookup(ets, hash) do
              [{_, r, p}] -> {r, p}
              [{_, r}] -> {r, nil}
              [] -> {nil, nil}
            end
          rescue
            ArgumentError -> {nil, nil}
          end
      end

    {raw, pre} =
      if is_binary(raw) do
        {raw, pre}
      else
        case KV.get(ctx.kv, :pending, hash) do
          {:ok, r} -> {r, nil}
          :not_found -> {nil, nil}
        end
      end

    cond do
      not is_binary(raw) ->
        :none

      compact? and Archive.pre_compatible?(pre, skip_wit?) ->
        # Zero Block.decode_exact! Pre-encoded once in DecodeSup worker.
        {:compact, %Block{header: pre.header, txs: nil, raw: raw}, pre}

      true ->
        case Block.decode_exact(raw) do
          {:ok, b} ->
            pre =
              if Archive.pre_compatible?(pre, skip_wit?),
                do: pre,
                else: Archive.pre_encode_block(b, witness_omitted: skip_wit?)

            if compact?,
              do: {:compact, %Block{header: b.header, txs: nil, raw: raw}, pre},
              else: {:decoded, b, pre}

          _ ->
            :none
        end
    end
  end
end
