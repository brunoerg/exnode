defmodule Exnode.Chain.View do
  @moduledoc """
  Lock-free `:protected` ETS view (`:chain_view`) of a `Chain.State`'s tip,
  committed height, read-only `Archive.reader/1`, held/quarantined block
  hashes, halt state and latched IBD status.

  Published in `Exnode.Node.Runtime` under `{Exnode.Chain.State, name}` when
  the chain state is registered by name so RPC, REST, index followers and
  peers read it without calling into the chain-state process.

  Because the ETS table is `:protected`, only the owning chain-state process
  mutates it. The IBD latch (`m_cached_finished_ibd`) and the active-chain
  seqlock generation live in a 2-slot `:atomics` ref stored in the view:
  * slot 1 (`@ibd_done_slot`): `0` while still in IBD, `1` once finished
    (latched lock-free by any reader via `:atomics.put/3`);
  * slot 2 (`@active_gen_slot`): monotonic seqlock counter for lock-free
    active-chain coin reads.
  """

  alias Exnode.Archive
  alias Exnode.Archive.Overlay
  alias Exnode.Chain.HeaderIndex
  alias Exnode.Node.Runtime

  @handle_ns Exnode.Chain.State
  @ibd_done_slot 1
  @active_gen_slot 2
  @seqlock_retries 6

  @doc "Creates the `:protected` `:chain_view` ETS table and publishes it if `name` is given."
  def new(kv, name \\ nil) do
    t = :ets.new(:chain_view, [:set, :protected, read_concurrency: true])
    batch_txs = :ets.new(:chain_view_batch_txs, [:set, :protected, read_concurrency: true])
    atomics = :atomics.new(2, [])

    :ets.insert(t, [
      {:kv, kv},
      {:halted, false},
      {:atomics, atomics},
      {:batch_txs, batch_txs},
      {:id_only_batch, false}
    ])

    if name, do: Runtime.put_handle({@handle_ns, name}, t)
    t
  end

  @doc """
  The chain view ETS handle for `server` (must be a registered atom name),
  or `nil` if none is published.
  """
  def view(server) when is_atom(server), do: Runtime.get_handle({@handle_ns, server}, nil)
  def view(_server), do: nil

  @doc "The 2-slot `:atomics` ref backing `ibd_done` (slot 1) and `active_gen` (slot 2)."
  def view_atomics(view), do: :ets.lookup_element(view, :atomics, 2)

  @doc "Current `active_gen` seqlock generation (even = quiescent, odd = mutation in progress)."
  def view_active_gen(view), do: :atomics.get(view_atomics(view), @active_gen_slot)

  @doc false
  def bump_active_gen(view), do: :atomics.add_get(view_atomics(view), @active_gen_slot, 1)

  @doc "A read-only archive (committed blocks only) for serving, from the view."
  def view_reader(nil), do: exit({:noproc, {Exnode.Chain.State, :view_reader, [nil]}})

  def view_reader(view) do
    :ets.lookup_element(view, :reader, 2)
  rescue
    ArgumentError -> exit({:noproc, {Exnode.Chain.State, :view_reader, [view]}})
  end

  @doc """
  The read-only archive of `server`'s committed chain, without a call into
  the chain-state process. Its `Archive.tip/1` is the committed tip.
  """
  def reader(server), do: view_reader(view(server))

  @doc "Height of the last committed (durable) tip, from the view."
  def view_committed(view), do: :ets.lookup_element(view, :committed, 2)

  @doc "Halt reason (`false` if none), from the view."
  def view_halted(view), do: :ets.lookup_element(view, :halted, 2)

  @doc "Active tip from the view (no call into the chain-state process)."
  def view_tip(view), do: :ets.lookup_element(view, :tip, 2)

  @doc "Active `Exnode.Validation.Policy` from the view, or `nil` if unavailable."
  def view_policy(nil), do: nil

  def view_policy(view) do
    case :ets.lookup(view, :policy) do
      [{:policy, policy}] -> policy
      _ -> nil
    end
  rescue
    ArgumentError -> nil
  end

  @doc """
  Lock-free active-chain coin lookup (seqlock): reads the active tip and
  resolves `outpoints` against the published overlay and committed reader
  without calling `Chain.State`.

  Returns `{:ok, {tip, %{outpoint => {:ok, coin} | :missing}}}` on a clean
  seqlock read, or `:retry` if `Chain.State` mutated the active state during
  the read (or the view has no published overlay yet).
  """
  def resolve_active(view, outpoints) do
    do_resolve_active(view, Enum.uniq(outpoints), @seqlock_retries)
  end

  defp do_resolve_active(_view, _ops, 0), do: :retry

  defp do_resolve_active(view, ops, retries) do
    atomics = view_atomics(view)
    g1 = :atomics.get(atomics, @active_gen_slot)

    with {:gen, 0} <- {:gen, rem(g1, 2)},
         {:ok, tip, reader, overlay, batch_txs, id_only_batch} <- lookup_active_snapshot(view),
         {:ok, resolved} <- resolve_with_overlay(reader, overlay, batch_txs, id_only_batch, ops),
         ^g1 <- :atomics.get(atomics, @active_gen_slot) do
      {:ok, {tip, resolved}}
    else
      :unavailable ->
        :retry

      busy when busy in [{:gen, 1}, :busy] ->
        :erlang.yield()
        do_resolve_active(view, ops, retries - 1)

      _changed_gen ->
        do_resolve_active(view, ops, retries - 1)
    end
  rescue
    # View or reader ETS tables (:chain_view / :chain_view_batch_txs /
    # :archive_chain / :archive_onchain) can vanish mid-read if Chain.State
    # restarts; fall back cleanly.
    ArgumentError -> :retry
  end

  defp lookup_active_snapshot(view) do
    with [{:tip, tip}] <- :ets.lookup(view, :tip),
         [{:reader, reader}] <- :ets.lookup(view, :reader),
         [{:overlay, overlay}] when overlay != nil <- :ets.lookup(view, :overlay),
         [{:batch_txs, batch_txs}] <- :ets.lookup(view, :batch_txs),
         [{:id_only_batch, id_only_batch}] <- :ets.lookup(view, :id_only_batch) do
      {:ok, tip, reader, overlay, batch_txs, id_only_batch}
    else
      _ -> :unavailable
    end
  end

  defp resolve_with_overlay(_reader, _overlay, _batch_txs, _id_only_batch, []), do: {:ok, %{}}

  defp resolve_with_overlay(reader, overlay, batch_txs, id_only_batch, ops) do
    case Enum.reduce_while(ops, {:ok, %{}, []}, fn {txid, _} = op, {:ok, known, rest} ->
           case Overlay.try_lookup(overlay, op) do
             {:ok, coin} ->
               {:cont, {:ok, Map.put(known, op, {:ok, coin}), rest}}

             :spent ->
               {:cont, {:ok, Map.put(known, op, :missing), rest}}

             :unknown ->
               if :ets.member(batch_txs, txid) do
                 if id_only_batch,
                   do: {:halt, :unavailable},
                   else: {:cont, {:ok, Map.put(known, op, :missing), rest}}
               else
                 {:cont, {:ok, known, [op | rest]}}
               end

             :busy ->
               {:halt, :busy}
           end
         end) do
      :busy ->
        :busy

      :unavailable ->
        :unavailable

      {:ok, known, []} ->
        {:ok, known}

      {:ok, known, rest} ->
        {:ok, Map.merge(known, Archive.committed_answers(reader, rest))}
    end
  end

  @doc """
  Core `IsInitialBlockDownload`, the one answer for peers and RPC: the
  tip's work is below the chain's minimum, or the tip is older than 24 h
  at `now` (seconds). Once false it stays false for this chain state's
  life (Core `m_cached_finished_ibd`), latched lock-free in the view's
  `:atomics` slot so the ETS table remains `:protected`.
  """
  def view_ibd?(view, idx, now, params) do
    atomics = view_atomics(view)

    if :atomics.get(atomics, @ibd_done_slot) == 1 do
      false
    else
      ibd =
        case HeaderIndex.lookup(idx, view_tip(view).hash) do
          nil -> true
          e -> e.chain_work < params.minimum_chain_work or e.time < now - 24 * 3600
        end

      if not ibd, do: :atomics.put(atomics, @ibd_done_slot, 1)
      ibd
    end
  end

  @doc """
  Whether `hash`'s block data is held in memory, archived (see
  `Archive.have_block_data?/2`), or quarantined (no call).
  """
  def view_have?(view, hash) do
    :ets.member(view, {:held, hash}) or :ets.member(view, {:quarantined, hash}) or
      Archive.have_block_data?(view_reader(view), hash)
  end

  @doc """
  Subset of `hashes` whose block data is held in memory, archived (see
  `Archive.have_block_data?/2`), or quarantined (no call).
  """
  def view_have_many(view, hashes) do
    {known, rest} =
      Enum.reduce(hashes, {MapSet.new(), []}, fn h, {k, r} ->
        if :ets.member(view, {:held, h}) or :ets.member(view, {:quarantined, h}),
          do: {MapSet.put(k, h), r},
          else: {k, [h | r]}
      end)

    if rest == [],
      do: known,
      else: MapSet.union(known, Archive.have_block_data_many(view_reader(view), rest))
  end

  # --- writer updates (owned by Chain.State) -----------------------------------

  @doc false
  def publish(view, %Archive{} = a) do
    batch_txs = :ets.lookup_element(view, :batch_txs, 2)
    :ets.delete_all_objects(batch_txs)

    if map_size(a.batch.txindex) > 0 do
      :ets.insert(batch_txs, for(txid <- Map.keys(a.batch.txindex), do: {txid}))
    end

    if a.flushing != nil and map_size(a.flushing.txindex) > 0 do
      :ets.insert(batch_txs, for(txid <- Map.keys(a.flushing.txindex), do: {txid}))
    end

    :ets.insert(view, {:id_only_batch, Archive.has_uncommitted_id_only?(a)})
    publish_meta(view, a)
  end

  # Updates tip/committed/reader/overlay without rebuilding `batch_txs`.
  # Used on every `Chain.State.drive/1` turn where `put_tip/3` already
  # maintained `batch_txs` incrementally and `put_committed/2` cleared it on
  # commit (avoiding O(B^2) full-table rebuilds and an unlocked wipe race).
  @doc false
  def publish_meta(view, %Archive{} = a) do
    :ets.insert(view, [
      {:tip, Archive.tip(a)},
      {:committed, Archive.committed_tip(a).height},
      {:reader, Archive.reader(a)},
      {:overlay, Overlay.hint(a.overlay)}
    ])

    :ok
  end

  @doc false
  def put_tip(view, tip, new_txids \\ nil, id_only_batch \\ false) do
    if is_list(new_txids) and new_txids != [] do
      batch_txs = :ets.lookup_element(view, :batch_txs, 2)
      :ets.insert(batch_txs, Enum.map(new_txids, &{&1}))
    end

    :ets.insert(view, [{:tip, tip}, {:id_only_batch, id_only_batch}])
    :ok
  end

  @doc false
  def put_committed(view, %Archive{} = a, flushed_txindex \\ nil) do
    batch_txs = :ets.lookup_element(view, :batch_txs, 2)

    cond do
      map_size(a.batch.txindex) == 0 ->
        :ets.delete_all_objects(batch_txs)

      is_map(flushed_txindex) ->
        for txid <- Map.keys(flushed_txindex),
            not is_map_key(a.batch.txindex, txid),
            do: :ets.delete(batch_txs, txid)

      true ->
        :ets.delete_all_objects(batch_txs)
        :ets.insert(batch_txs, for(txid <- Map.keys(a.batch.txindex), do: {txid}))
    end

    :ets.insert(view, [
      {:committed, Archive.committed_tip(a).height},
      {:reader, Archive.reader(a)},
      {:overlay, Overlay.hint(a.overlay)},
      {:id_only_batch, Archive.has_uncommitted_id_only?(a)}
    ])

    :ok
  end

  @doc false
  def with_active_mutation(view, fun) do
    bump_active_gen(view)
    res = fun.()
    bump_active_gen(view)
    res
  rescue
    e ->
      :ets.insert(view, {:overlay, nil})
      bump_active_gen(view)
      reraise e, __STACKTRACE__
  catch
    kind, reason ->
      :ets.insert(view, {:overlay, nil})
      bump_active_gen(view)
      :erlang.raise(kind, reason, __STACKTRACE__)
  end

  @doc false
  def put_halted(view, halted) do
    :ets.insert(view, {:halted, halted})
    :ok
  end

  @doc false
  def put_policy(view, policy) do
    :ets.insert(view, {:policy, policy})
    :ok
  end

  @doc false
  def hold(view, hash) do
    :ets.insert(view, {{:held, hash}})
    :ok
  end

  @doc false
  def hold_many(view, hashes) do
    for h <- hashes, do: :ets.insert(view, {{:held, h}})
    :ok
  end

  @doc false
  def unhold(view, hash) do
    :ets.delete(view, {:held, hash})
    :ok
  end

  @doc false
  def unhold_many(view, hashes) do
    for h <- hashes, do: :ets.delete(view, {:held, h})
    :ok
  end

  @doc false
  def quarantine(view, hash) do
    :ets.delete(view, {:held, hash})
    :ets.insert(view, {{:quarantined, hash}})
    :ok
  end

  @doc false
  def quarantine_many(view, hashes) do
    for h <- hashes, do: :ets.insert(view, {{:quarantined, h}})
    :ok
  end

  @doc false
  def unquarantine_many(view, hashes) do
    for h <- hashes, do: :ets.delete(view, {:quarantined, h})
    :ok
  end
end
