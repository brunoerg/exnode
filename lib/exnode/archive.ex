defmodule Exnode.Archive do
  @moduledoc """
  The archive is the store (rbitcoin architecture): headers, outputs, inputs,
  witnesses and spend records. Historical blocks are reconstructed from these
  parts. There is no separate UTXO database.

  Layout, key points:
  * block ids, output ids and input ids are monotonic in archive order
  * `spends`: `<<output_id::64>> => <<block_id::32, input_id::64>>`, so
    spent checks are one batched `multi_get` and rollback deletes a block's
    undo list
  * an output is unspent on the selected chain iff its block is on chain,
    it is not unspendable / overwritten (BIP30), and no spend record with an
    on-chain block exists
  * per commit: segments, then fsync, then one atomic KV batch that also
    advances the persisted tip. With `commit: false`, connected blocks
    accumulate in an in-memory batch (Core `CCoinsViewCache` role) and
    `flush/2` commits them together. Until then, reads see them through the
    batch maps and `Archive.Overlay`.

  Wire codecs live in `Exnode.Archive.Codec`; serving, undo, indexer and
  block-reconstruction queries live in `Exnode.Archive.Query` (re-exported
  here via `defdelegate`).

  This struct is owned by a single writer process (the chain state). The
  segment readers it holds are raw file handles of that process.
  """

  alias Exnode.Archive.{Codec, Overlay, Query, Segments, SpentBitset}
  alias Exnode.Codec.{Block, Header}
  alias Exnode.{Script, StorageError}
  alias Exnode.Store.{Guard, KV, Snapshot}

  @sparse 64
  @format_version 2
  @no_prev_id 0xFFFFFFFF

  def format_version, do: @format_version

  # Witness pruning: `prune_keep` (blocks to keep, nil = off), `wpruned` (the
  # highest deleted witness segment) and `wseg_max` (segment => highest block
  # height with witness data in it). `wpruned_live` (atomics, shared with
  # every reader made from this archive) is the same prune point, raised
  # before the files are deleted: readers carry a copy of `wpruned` from
  # their commit, and a read racing a prune used to open a deleted file and
  # crash.
  # `committed_live` (atomics) is the committed tip's height, raised after a
  # commit's KV write and lowered before a disconnect touches the chain
  # tables. Readers get it as `visible`: the chain tables are shared and
  # also hold the uncommitted batch's blocks (above that height), which a
  # reader must not see (their records and spend rows are not in the KV).
  # `epoch` counts changes to the committed archive (each commit and each
  # disconnect): answers computed against the committed state (prefetch)
  # are valid only while it is unchanged.
  defstruct [
    :kv,
    :segs,
    :readers,
    :next,
    :tip,
    :chain,
    :onchain,
    :genesis_hash,
    :overlay,
    spent_bitset: nil,
    batch: nil,
    flushing: nil,
    prune_keep: nil,
    defer_prune: false,
    wpruned: -1,
    wpruned_deleted: -1,
    wpruned_live: nil,
    committed_live: nil,
    visible: nil,
    wseg_max: %{},
    committed: nil,
    committed_next: nil,
    epoch: 0,
    # What the last commit changed in the committed state (see
    # `revalidate/4`): `%{from: epoch before it, txids: its batch's txindex
    # map, spent: MapSet of the output ids its blocks spent}`; nil after a
    # disconnect.
    last_commit: nil,
    overwritten: MapSet.new(),
    # Blocks at or above it are read back expecting their witness
    # commitment (Core DeploymentActiveAfter(SEGWIT)); 0: every block.
    segwit_height: 0
  ]

  # --- query & codec delegations -----------------------------------------------

  defdelegate tx_location(a, txid), to: Query
  defdelegate tx_location_in_block(a, txid, block_id), to: Query
  defdelegate output(a, txid, vout), to: Query
  defdelegate outputs(a, outpoints), to: Query
  defdelegate spenders(a, outpoints), to: Query
  defdelegate read_tx(a, txid), to: Query
  defdelegate read_tx_strict(a, id, pos), to: Query
  defdelegate spent_outputs(a, block_id), to: Query
  defdelegate spent_outputs_slice(a, rec, skip, count), to: Query
  defdelegate read_block_txs(a, id), to: Query
  defdelegate read_block_txs(a, id, rec), to: Query
  defdelegate block_scripts(a, id), to: Query
  defdelegate undo_outputs(a, rec), to: Query
  defdelegate read_index_facts(a, id), to: Query
  defdelegate read_index_facts(a, id, rec), to: Query
  defdelegate output_origin(a, out_id), to: Query
  defdelegate read_block(a, id), to: Query
  defdelegate utxo_digest(a), to: Query

  defdelegate decode_output(bin), to: Codec
  defdelegate decode_input(bin), to: Codec
  defdelegate decode_witness(bin), to: Codec

  @doc false
  defdelegate encode_txindex(list), to: Codec
  @doc false
  defdelegate decode_txindex(bin), to: Codec

  # The uncommitted batch: KV ops (reversed list of per-block op lists) and
  # the maps reads need before they are committed.
  defp empty_batch,
    do: %{
      ops: [],
      blocks: %{},
      blockhash: %{},
      txindex: %{},
      n: 0,
      bytes: 0,
      since: nil,
      reconnected: false,
      has_id_only: false
    }

  # --- open / recovery ---------------------------------------------------------

  @doc """
  Opens the archive. `hot` holds outputs; `cold` (defaults to `hot`) holds
  inputs and witness. Truncates segments to the last committed block and
  rebuilds the in-memory selected chain. A new archive gets `genesis`
  (a decoded block) as block 0.
  """
  def open(kv, hot, cold \\ nil, %Block{} = genesis, opts \\ []) do
    cold = cold || hot
    guard = kv.guard
    strict_clean? = Keyword.get(opts, :strict_clean, false)
    defer_prune? = Keyword.get(opts, :defer_prune, false)
    seg_opts = Keyword.take(opts, [:max]) ++ [guard: guard, strict_clean: strict_clean?]
    cache_bytes = Keyword.get(opts, :cache_bytes, 450 * 1024 * 1024)

    # An existing archive's committed segment ends are checked before any
    # segment file is opened (or created): a missing or short committed
    # segment is corruption, and fails here.
    meta =
      case KV.get(kv, :meta, "archive") do
        {:ok, bin} ->
          decode_meta!(bin, guard)

        :not_found ->
          nil
      end

    if meta != nil and kv.mode == :canonical do
      case Map.get(meta, :format_version) do
        @format_version ->
          :ok

        other ->
          StorageError.raise_and_latch!(
            guard,
            :archive,
            {:unsupported_format_version, other},
            "unsupported canonical store format version #{inspect(other)} (expected #{@format_version}); " <>
              "a fresh resync is required"
          )
      end
    end

    wpruned = if meta, do: Map.get(meta, :wpruned, -1), else: -1

    seg_opts_for = fn k ->
      min_seg = if k == :witness, do: wpruned + 1, else: 0

      if meta,
        do: [{:committed, Map.fetch!(meta.ends, k)}, {:min_seg, min_seg} | seg_opts],
        else: seg_opts
    end

    segs = %{
      outputs: Segments.open(hot, :outputs, seg_opts_for.(:outputs)),
      inputs: Segments.open(cold, :inputs, seg_opts_for.(:inputs)),
      witness: Segments.open(cold, :witness, seg_opts_for.(:witness))
    }

    wpruned_live = :atomics.new(1, signed: true)
    committed_live = :atomics.new(1, signed: true)
    :atomics.put(wpruned_live, 1, -1)
    :atomics.put(committed_live, 1, -1)

    a = %__MODULE__{
      kv: kv,
      segs: segs,
      readers: %{
        outputs: Segments.open_reader(hot, :outputs, guard),
        inputs: Segments.open_reader(cold, :inputs, guard),
        witness: Segments.open_reader(cold, :witness, guard, wpruned_live)
      },
      chain: :ets.new(:archive_chain, [:set, :protected, read_concurrency: true]),
      onchain: :ets.new(:archive_onchain, [:set, :protected, read_concurrency: true]),
      genesis_hash: genesis.header.hash,
      overlay: Overlay.new(cache_bytes),
      batch: empty_batch(),
      prune_keep: Keyword.get(opts, :prune_keep),
      defer_prune: defer_prune?,
      wpruned_live: wpruned_live,
      committed_live: committed_live,
      segwit_height: Keyword.get(opts, :segwit_height, 0)
    }

    case meta do
      nil ->
        a = %{a | next: %{block: 0, out: 0, inp: 0}, tip: nil, spent_bitset: SpentBitset.new()}
        archive_genesis(a, genesis)

      %{next: next, ends: ends, tip: tip_id} ->
        segs =
          if strict_clean? do
            a.segs
          else
            Map.new(a.segs, fn {k, s} ->
              min_seg = if k == :witness, do: wpruned + 1, else: 0
              {k, Segments.truncate_to(s, Map.fetch!(ends, k), min_seg)}
            end)
          end

        a = %{
          a
          | segs: segs,
            next: next,
            wpruned: wpruned,
            # With deferred snapshot pruning, witness segments <= wpruned may
            # still be present on disk (retained for secondary snapshot) across
            # an in-process restart; Segments.remove/2 ignores :enoent.
            wpruned_deleted: if(defer_prune?, do: -1, else: wpruned),
            wseg_max: Map.get(meta, :wseg_max, %{}),
            overwritten: MapSet.new(Map.get(meta, :overwritten, []))
        }

        :atomics.put(a.wpruned_live, 1, a.wpruned)

        unless defer_prune? do
          # Standalone (no snapshots): clean up any leftover witness files <= wpruned.
          for seg <- 0..a.wpruned//1, do: Segments.remove(a.segs.witness, seg)
        end

        rebuild_chain(a, tip_id)
    end
  end

  defp decode_meta!(bin, guard) do
    case :erlang.binary_to_term(bin) do
      %{next: _, ends: _, tip: _} = meta ->
        meta

      other ->
        StorageError.raise_and_latch!(
          guard,
          :archive,
          {:corrupt_meta, other},
          "corrupt archive metadata record"
        )
    end
  rescue
    e in ArgumentError ->
      StorageError.raise_and_latch!(
        guard,
        :archive,
        {:corrupt_meta, e},
        "corrupt archive metadata term"
      )
  end

  defp rebuild_chain(a, tip_id) do
    rec = block_record!(a, tip_id)

    case KV.get(a.kv, :meta, "ci" <> <<tip_id::32>>) do
      {:ok, <<_h::32, _p::32, _n::32>>} ->
        walk_fast(a, tip_id, rec)

      _ ->
        walk(a, tip_id, rec)
    end

    sum_chain_tx(a, rec.height)
    tip = %{id: tip_id, height: rec.height, hash: rec.hash}
    :atomics.put(a.committed_live, 1, tip.height)
    %{a | tip: tip, committed: tip, committed_next: a.next}
  end

  # Fast O(N) sequential scan of compact 12-byte `:meta` `"ci" <> <<id::32>>`
  # rows (`<<height::32, prev_id::32, n_tx::32>>`), avoiding decoding tens of GB
  # of full `:blocks` ETF records on startup.
  #
  # On a linear chain (`id == height`, `prev_id == id - 1`), streams directly
  # into ETS with zero intermediate map allocation. If any fork/reorg or legacy
  # gap is detected, falls back cleanly to a `prev_id` walk over the `"ci"` map
  # (and `block_record!/2` for any pre-upgrade block missing a `"ci"` row).
  defp walk_fast(a, tip_id, tip_rec) do
    linear_ok? =
      if tip_id == tip_rec.height do
        status =
          KV.fold_prefix(a.kv, :meta, "ci", {:linear, 0}, fn
            {"ci" <> <<id::32>>, <<h::32, prev::32, n_tx::32>>}, {:linear, exp}
            when id == exp and h == exp and exp <= tip_id ->
              exp_prev = if exp == 0, do: @no_prev_id, else: exp - 1

              if prev == exp_prev do
                :ets.insert(a.chain, {h, id, n_tx})
                :ets.insert(a.onchain, {id, h})
                {:linear, exp + 1}
              else
                :non_linear
              end

            {"ci" <> <<id::32>>, <<_h::32, _prev::32, _n_tx::32>>}, {:linear, exp}
            when id > tip_id and exp == tip_id + 1 ->
              {:linear, exp}

            _, _acc ->
              :non_linear
          end)

        status == {:linear, tip_id + 1}
      else
        false
      end

    unless linear_ok? do
      :ets.delete_all_objects(a.chain)
      :ets.delete_all_objects(a.onchain)

      ci_map =
        KV.fold_prefix(a.kv, :meta, "ci", %{}, fn
          {"ci" <> <<id::32>>, <<h::32, prev::32, n_tx::32>>}, acc ->
            Map.put(acc, id, {h, if(prev == @no_prev_id, do: nil, else: prev), n_tx})

          {k, bad}, _acc ->
            StorageError.raise_and_latch!(
              a.kv.guard,
              :archive,
              {:corrupt_chain_index, k, byte_size(bad)},
              "corrupt archive chain index row (#{byte_size(bad)} bytes)"
            )
        end)

      walk_with_ci(a, tip_id, ci_map)
    end
  end

  defp walk_with_ci(a, id, ci_map) do
    case Map.get(ci_map, id) do
      {h, prev_id, n_tx} ->
        :ets.insert(a.chain, {h, id, n_tx})
        :ets.insert(a.onchain, {id, h})
        if prev_id != nil, do: walk_with_ci(a, prev_id, ci_map)

      nil ->
        rec = block_record!(a, id)
        n_tx = Map.get_lazy(rec, :n_tx, fn -> length(rec.txs) end)
        :ets.insert(a.chain, {rec.height, id, n_tx})
        :ets.insert(a.onchain, {id, rec.height})
        if rec.prev_id != nil, do: walk_with_ci(a, rec.prev_id, ci_map)
    end
  end

  # From the tip down; each `chain` row first holds its block's tx count.
  defp walk(a, id, rec) do
    n_tx = Map.get_lazy(rec, :n_tx, fn -> length(rec.txs) end)
    :ets.insert(a.chain, {rec.height, id, n_tx})
    :ets.insert(a.onchain, {id, rec.height})
    if rec.prev_id != nil, do: walk(a, rec.prev_id, block_record!(a, rec.prev_id))
  end

  # Then from genesis up, the counts become running totals (chain_tx_count/2).
  defp sum_chain_tx(a, tip_height) do
    Enum.reduce(0..tip_height//1, 0, fn h, total ->
      total = total + :ets.lookup_element(a.chain, h, 3)
      :ets.update_element(a.chain, h, {3, total})
      total
    end)
  end

  defp archive_genesis(a, genesis) do
    # Core never adds the genesis coinbase to the UTXO set. Its txid is not
    # indexed, so its outputs can never be resolved or spent.
    {a, 0} = append(a, genesis, 0, nil, index_txs: false)
    a = %{a | batch: %{a.batch | n: 1}}

    a
    |> update_chain(%{id: 0, height: 0, hash: genesis.header.hash}, length(genesis.txs))
    |> flush()
  end

  def close(%__MODULE__{segs: segs, readers: rs} = a) do
    if a.batch.n > 0 or a.flushing != nil,
      do: raise("archive closed with #{a.batch.n} uncommitted blocks")

    Overlay.close(a.overlay)
    Enum.each(segs, fn {_, s} -> Segments.close(s) end)
    Enum.each(rs, fn {_, r} -> Segments.close_reader(r) end)
  end

  # --- chain queries -----------------------------------------------------------

  def tip(%__MODULE__{tip: t}), do: t

  def block_id(%__MODULE__{kv: kv, batch: batch, flushing: flushing}, hash) do
    case batch.blockhash do
      %{^hash => id} ->
        id

      _ ->
        case flushing && flushing.blockhash do
          %{^hash => id} ->
            id

          _ ->
            case KV.get(kv, :blockhash, hash) do
              {:ok, <<id::32>>} ->
                id

              {:ok, bad} ->
                StorageError.raise_and_latch!(
                  kv.guard,
                  :archive,
                  {:corrupt_blockhash, byte_size(bad)},
                  "corrupt blockhash row (#{byte_size(bad)} bytes)"
                )

              :not_found ->
                nil
            end
        end
    end
  end

  def on_chain?(a, id), do: match?({:ok, _}, chain_height(a, id))

  # Single atomic ETS lookup returning `{:ok, height}` when `id` is on the
  # visible selected chain, or `:off_chain` (avoids TOCTOU between checking
  # membership and reading height while `disconnect_tip/1` mutates `onchain`).
  @doc false
  def chain_height(%__MODULE__{onchain: t, visible: v}, id) do
    case :ets.lookup(t, id) do
      [{_, h}] -> if visible?(v, h), do: {:ok, h}, else: :off_chain
      [] -> :off_chain
    end
  end

  def id_at(%__MODULE__{chain: t, visible: v}, height) do
    case :ets.lookup(t, height) do
      [{_, id, _}] -> if visible?(v, height), do: id
      [] -> nil
    end
  end

  # The row is read before the committed height: a row above it when read
  # can only fall at or below it later by being committed (a disconnect
  # commits the batch first), so an uncommitted block is never returned.
  defp visible?(nil, _height), do: true
  defp visible?(v, height), do: height <= :atomics.get(v, 1)

  @doc """
  Transactions in the selected chain from genesis to `height`, inclusive
  (Core `CBlockIndex::m_chain_tx_count`); nil above the tip.
  """
  def chain_tx_count(%__MODULE__{chain: t, visible: v}, height) do
    case :ets.lookup(t, height) do
      [{_, _, n}] -> if visible?(v, height), do: n
      [] -> nil
    end
  end

  def block_record!(%__MODULE__{kv: kv, batch: batch, flushing: flushing}, id) do
    case batch.blocks do
      %{^id => rec} ->
        rec

      _ ->
        case flushing && flushing.blocks do
          %{^id => rec} ->
            rec

          _ ->
            case KV.get(kv, :blocks, <<id::32>>) do
              {:ok, bin} ->
                try do
                  :erlang.binary_to_term(bin)
                rescue
                  e in ArgumentError ->
                    StorageError.raise_and_latch!(
                      kv.guard,
                      :archive,
                      {:corrupt_block_record, id, e},
                      "corrupt block record #{id}"
                    )
                end

              :not_found ->
                StorageError.raise_and_latch!(
                  kv.guard,
                  :archive,
                  {:missing_block_record, id},
                  "missing block record #{id}"
                )
            end
        end
    end
  end

  @doc "Transaction count from block metadata, including witness-pruned blocks."
  def block_tx_count(a, hash) do
    case KV.get(a.kv, :meta, "ntx" <> hash) do
      {:ok, <<n::32>>} ->
        n

      {:ok, bad} ->
        StorageError.raise_and_latch!(
          a.kv.guard,
          :archive,
          {:corrupt_ntx, byte_size(bad)},
          "corrupt block tx count metadata (#{byte_size(bad)} bytes)"
        )

      :not_found ->
        # Compatible with archives written before the small count record.
        # Even that fallback reads metadata only, never block segments.
        case block_id(a, hash) do
          nil ->
            0

          id ->
            rec = block_record!(a, id)
            Map.get_lazy(rec, :n_tx, fn -> length(rec.txs) end)
        end
    end
  end

  @doc """
  A read-only view for other processes (block serving): KV, segment
  readers, the selected-chain ETS tables and the witness prune point; no
  batch and no writers. Only committed blocks are visible.
  """
  def reader(%__MODULE__{} = a),
    do: %__MODULE__{
      kv: a.kv,
      readers: a.readers,
      chain: a.chain,
      onchain: a.onchain,
      genesis_hash: a.genesis_hash,
      wpruned: a.wpruned,
      wpruned_live: a.wpruned_live,
      visible: a.committed_live,
      batch: empty_batch(),
      tip: a.committed || a.tip,
      next: a.committed_next || a.next,
      epoch: a.epoch,
      overwritten: a.overwritten,
      spent_bitset: a.spent_bitset,
      segwit_height: a.segwit_height
    }

  @doc """
  Only the store and the epoch of `a`: enough for `prepare_append/7` to read
  committed txindex rows (and small to send to another process).
  """
  def kv_reader(%__MODULE__{kv: kv, epoch: e}), do: %__MODULE__{kv: kv, epoch: e}

  @doc "The committed-state epoch (see the struct): bumped by every commit and disconnect."
  def epoch(%__MODULE__{epoch: e}), do: e

  @doc "Next ids the archive will assign: `%{block, out, inp}`."
  def next_ids(%__MODULE__{next: n}), do: n

  @doc """
  True when every archived block is on the selected chain (`next.block == tip.height + 1`),
  so no off-chain (disconnected) block exists in `:txindex`. Works on both the
  owner `%Archive{}` and a `reader/1`.
  """
  def linear?(%__MODULE__{tip: %{height: h}, next: %{block: n}}), do: n == h + 1
  def linear?(%__MODULE__{}), do: false

  @doc "True when either the active batch or an in-flight async flush holds compact ID-only blocks."
  def has_uncommitted_id_only?(%__MODULE__{batch: b, flushing: nil}), do: b.has_id_only

  def has_uncommitted_id_only?(%__MODULE__{batch: b, flushing: f}),
    do: b.has_id_only or f.has_id_only

  defp batch_has_txid?(%__MODULE__{batch: b, flushing: nil}, txid),
    do: is_map_key(b.txindex, txid)

  defp batch_has_txid?(%__MODULE__{batch: b, flushing: f}, txid),
    do: is_map_key(b.txindex, txid) or is_map_key(f.txindex, txid)

  defp batch_txindex_empty?(%__MODULE__{batch: b, flushing: nil}),
    do: map_size(b.txindex) == 0

  defp batch_txindex_empty?(%__MODULE__{batch: b, flushing: f}),
    do: map_size(b.txindex) == 0 and map_size(f.txindex) == 0

  @doc "Uncommitted blocks in the batch: `{count, raw bytes}`."
  def batch_size(%__MODULE__{batch: b}), do: {b.n, b.bytes}

  @doc "Monotonic time (ms) the oldest uncommitted block was connected, or nil."
  def batch_since(%__MODULE__{batch: b}), do: b.since

  @doc "Base ids the block would get (or already has) in the archive: `{base_out, base_in}`."
  def base_ids(%__MODULE__{} = a, hash) do
    case block_id(a, hash) do
      nil -> {a.next.out, a.next.inp}
      id -> (fn r -> {r.base_out, r.base_in} end).(block_record!(a, id))
    end
  end

  # --- outpoint resolution -----------------------------------------------------

  @doc """
  Resolves `{txid, vout}` against the selected chain. Returns
  `{:ok, coin}` or `:missing` (unknown, overwritten, unspendable or spent).
  `coin`: `%{output_id, value, script_pubkey, height, coinbase}`.

  Reference path: reads the committed archive only (no overlay), so it
  requires an empty batch. `resolve_many/2` is the fast path.
  """
  def resolve(%__MODULE__{batch: %{n: n}}, _txid, _vout) when n > 0,
    do: raise("resolve/3 with an uncommitted batch")

  def resolve(%__MODULE__{flushing: f}, _txid, _vout) when f != nil,
    do: raise("resolve/3 with an in-flight async flush")

  def resolve(%__MODULE__{} = a, txid, vout) do
    with {:ok, entry} <- newest_on_chain_entry(a, txid),
         {block_id, pos, base_out, nout, _base_in} = entry,
         true <- (vout >= 0 and vout < nout) || :missing,
         out_id = base_out + vout,
         false <- spent_on_chain?(a, out_id) do
      {value, spk} = read_output(a, out_id)

      if Script.unspendable?(spk) do
        :missing
      else
        [{_, height}] = :ets.lookup(a.onchain, block_id)

        {:ok,
         %{
           output_id: out_id,
           value: value,
           script_pubkey: spk,
           height: height,
           coinbase: pos == 0
         }}
      end
    else
      _ -> :missing
    end
  end

  @doc """
  Batched `resolve/3` for a block's worth of outpoints, with the same
  semantics. The overlay answers first: cached and uncommitted coins, and
  outpoints spent by uncommitted blocks. An outpoint of a txid the batch
  archived is decided by the overlay alone (the newest txindex entry is in
  the batch). The rest is one `multi_get` for the txindex, one iterator for
  all spent checks, and output reads grouped by sparse-index location.
  Returns `%{{txid, vout} => {:ok, coin} | :missing}`.

  `committed`, if given, holds answers `committed_answers/2` computed against
  this archive's committed state in the same epoch (the caller checks it).
  They replace the committed lookups; the overlay and the batch still
  answer first, so uncommitted blocks are seen exactly as without them.
  """
  def resolve_many(a, outpoints, committed \\ nil)

  def resolve_many(%__MODULE__{batch: %{has_id_only: true}}, _outpoints, _committed),
    do: raise(ArgumentError, "resolve_many/3 with an uncommitted id_only batch; flush first")

  def resolve_many(%__MODULE__{flushing: %{has_id_only: true}}, _outpoints, _committed),
    do: raise(ArgumentError, "resolve_many/3 with an uncommitted id_only batch; flush first")

  def resolve_many(%__MODULE__{} = a, outpoints, committed) do
    ops = Enum.uniq(outpoints)
    {coins, spent_ops, unknown} = Overlay.lookup_many(a.overlay, ops)

    known = Enum.reduce(spent_ops, coins, fn op, acc -> Map.put(acc, op, :missing) end)

    {known, rest} =
      if batch_txindex_empty?(a) do
        {known, unknown}
      else
        Enum.reduce(unknown, {known, []}, fn {txid, _} = op, {k, r} ->
          if batch_has_txid?(a, txid),
            do: {Map.put(k, op, :missing), r},
            else: {k, [op | r]}
        end)
      end

    {given, missing} =
      case committed do
        nil ->
          {%{}, rest}

        c ->
          Enum.reduce(rest, {%{}, []}, fn op, {g, m} ->
            if is_map_key(c, op), do: {Map.put(g, op, c[op]), m}, else: {g, [op | m]}
          end)
      end

    if label = Process.get({__MODULE__, :label}) do
      count({label, :overlay}, map_size(known))
      count({label, :given}, map_size(given))
      count({label, :lookup}, length(missing))
    end

    known |> Map.merge(given) |> Map.merge(resolve_committed(a, missing))
  end

  @doc """
  Lightweight outpoint -> `output_id` resolution for milestone state
  reconstruction. Returns `%{{txid, vout} => output_id | :missing}`.

  Checks `Overlay` first via `Overlay.lookup_ids_many/2` (single C call returning
  plain `output_id` integers with zero coin-map or `script_pubkey` copies), then
  `committed_ids` (from `prefetch_block_ids/4`), then falls back to a single
  `:txindex` `multi_get` with `0 <= vout < nout` bounds validation. Performs
  ZERO `:spends` reads, ZERO `:locs` reads, and ZERO `:outputs` segment `pread`s.
  """
  def resolve_output_ids(%__MODULE__{} = a, outpoints, committed_ids \\ nil) do
    {ids, spent_ops, unknown} = Overlay.lookup_ids_many(a.overlay, outpoints)

    known =
      if spent_ops == [] do
        ids
      else
        Enum.reduce(spent_ops, ids, &Map.put(&2, &1, :missing))
      end

    {known, rest} =
      if unknown == [] or batch_txindex_empty?(a) do
        {known, unknown}
      else
        Enum.reduce(unknown, {known, []}, fn {txid, _} = op, {k, r} ->
          if batch_has_txid?(a, txid),
            do: {Map.put(k, op, :missing), r},
            else: {k, [op | r]}
        end)
      end

    {given, missing} =
      case {rest, committed_ids} do
        {[], _} ->
          {%{}, []}

        {_, nil} ->
          {%{}, rest}

        {_, c} ->
          Enum.reduce(rest, {%{}, []}, fn op, {g, m} ->
            if is_map_key(c, op), do: {Map.put(g, op, c[op]), m}, else: {g, [op | m]}
          end)
      end

    if label = Process.get({__MODULE__, :label}) do
      count({label, :overlay}, map_size(known))
      count({label, :given}, map_size(given))
      count({label, :lookup}, length(missing))
    end

    case {given, missing} do
      {g, []} when map_size(g) == 0 -> known
      {g, []} -> Map.merge(known, g)
      {g, m} when map_size(g) == 0 -> Map.merge(known, resolve_committed_ids(a, m))
      {g, m} -> known |> Map.merge(g) |> Map.merge(resolve_committed_ids(a, m))
    end
  end

  @doc """
  Runs `fun` with resolution counters labelled `label` (`:inputs` or
  `:bip30`): `resolve_many/3` then counts, per label, outpoints answered by
  the overlay or batch (`overlay`), by prefetched committed answers
  (`given`) and by this process's committed lookups (`lookup`); the
  output-read groups of those lookups go to `<label>_output_groups`.
  """
  def labeled(label, fun) when label in [:inputs, :bip30, :milestone_ids] do
    prev = Process.put({__MODULE__, :label}, label)

    try do
      fun.()
    after
      if prev,
        do: Process.put({__MODULE__, :label}, prev),
        else: Process.delete({__MODULE__, :label})
    end
  end

  @doc false
  # Adds `n` to this process's labelled counter (Connect: `view` answers).
  def count_labeled(kind, n) when kind in [:view] do
    if label = Process.get({__MODULE__, :label}), do: count({label, kind}, n)
    :ok
  end

  @doc """
  The committed-state part of `resolve_many/3` for `outpoints`: what the
  committed archive alone says (txindex, spend records, outputs), ignoring
  the overlay and batch. Read-only; any process may call it on a `reader/1`
  (prefetch). Valid for `resolve_many/3` only in the same `epoch/1`.
  """
  def committed_answers(%__MODULE__{} = a, outpoints),
    do: resolve_committed(a, Enum.uniq(outpoints))

  @doc """
  `committed_answers/2` for the prefetch workers, with an advisory I/O
  filter. Outpoints are deduplicated, then those the overlay `hint`
  (`overlay_hint/1`) answers now are omitted: `resolve_many/3` asks the
  overlay first, so their committed answers would not be used. An omitted
  outpoint is **absent** from the returned map (never `:missing`), and no
  overlay answer is ever put in it, so it stays a committed-only map. `hint`
  nil omits nothing. Returns `{answers, %{considered, omitted, sent}}`.
  """
  def prefetch_answers(%__MODULE__{} = a, outpoints, hint) do
    a = live_chain(a)
    ops = Enum.uniq(outpoints)
    sent = if hint, do: Overlay.filter_unknown(hint, ops), else: ops
    n = length(ops)
    s = length(sent)
    {resolve_committed(a, sent), %{considered: n, omitted: n - s, sent: s}}
  end

  @doc """
  `prefetch_answers/3` plus the committed txindex rows of `txids` (a
  block's own txids) for `connect/5`'s `:history`: `{answers, stats,
  history}`. One `multi_get` reads the rows of the answers' txids and of
  `txids` together.
  """
  def prefetch_block(%__MODULE__{} = a, outpoints, hint, txids) do
    a = live_chain(a)
    ops = Enum.uniq(outpoints)
    sent = if hint, do: Overlay.filter_unknown(hint, ops), else: ops
    n = length(ops)
    s = length(sent)
    lookup = sent |> Enum.map(&elem(&1, 0)) |> Enum.sort() |> Enum.dedup()

    {txids_list, all, history} =
      if txids == :unique do
        rows = Map.new(Enum.zip(lookup, KV.multi_get(a.kv, :txindex, lookup)))
        {[], lookup, {:unique, rows}}
      else
        txids_list = txids |> Enum.sort() |> Enum.dedup()
        all = (lookup ++ txids_list) |> Enum.sort() |> Enum.dedup()
        rows = Map.new(Enum.zip(all, KV.multi_get(a.kv, :txindex, all)))
        {txids_list, all, {%{epoch: a.epoch, rows: Map.take(rows, txids_list)}, rows}}
      end

    {hist, rows} = history

    {resolve_committed(a, sent, rows),
     %{
       considered: n,
       omitted: n - s,
       sent: s,
       history_rows: length(txids_list),
       history_extra: length(all) - length(lookup)
     }, hist}
  end

  @doc """
  Milestone prefetch equivalent of `prefetch_block/4`: reads only `:txindex`
  rows (no `:spends`, no `:locs`, no `:outputs` segment reads) and returns
  `{id_answers, stats, history}` where `id_answers` maps
  `{txid, vout} => output_id | :missing`.
  """
  def prefetch_block_ids(%__MODULE__{} = a, outpoints, hint, txids) do
    a = live_chain(a)
    ops = Enum.uniq(outpoints)
    sent = if hint, do: Overlay.filter_unknown_ids(hint, ops), else: ops
    n = length(ops)
    s = length(sent)
    lookup = sent |> Enum.map(&elem(&1, 0)) |> Enum.sort() |> Enum.dedup()

    {txids_list, all, {hist, rows}} =
      if txids == :unique do
        rows = Map.new(Enum.zip(lookup, KV.multi_get(a.kv, :txindex, lookup)))
        {[], lookup, {:unique, rows}}
      else
        txids_list = txids |> Enum.sort() |> Enum.dedup()
        all = (lookup ++ txids_list) |> Enum.sort() |> Enum.dedup()
        rows = Map.new(Enum.zip(all, KV.multi_get(a.kv, :txindex, all)))
        {txids_list, all, {%{epoch: a.epoch, rows: Map.take(rows, txids_list)}, rows}}
      end

    {resolve_committed_ids(a, sent, rows),
     %{
       considered: n,
       omitted: n - s,
       sent: s,
       history_rows: length(txids_list),
       history_extra: length(all) - length(lookup)
     }, hist}
  end

  @doc """
  Carries `prefetch_block_ids/4` results computed at `epoch` over the one
  commit since: `{:ok, id_answers, history, dropped}` or `:stale`.
  """
  def revalidate_ids(%__MODULE__{epoch: cur, last_commit: lc} = a, epoch, id_answers, history) do
    case lc do
      %{from: ^epoch, txids: txids, spent: spent} when cur == epoch + 1 ->
        kept =
          :maps.filter(
            fn
              {txid, _}, _ when is_map_key(txids, txid) -> false
              _, id when is_integer(id) -> not MapSet.member?(spent, id)
              _, _ -> true
            end,
            id_answers
          )

        history =
          case history do
            :unique ->
              if linear?(a), do: :unique, else: nil

            %{rows: rows} ->
              if Enum.any?(Map.keys(rows), &is_map_key(txids, &1)),
                do: nil,
                else: %{history | epoch: cur}

            nil ->
              nil
          end

        {:ok, kept, history, map_size(id_answers) - map_size(kept)}

      _ ->
        :stale
    end
  end

  # The prefetch answers stand in for the chain-state process's own
  # committed lookups, which see the whole chain table (the batch's blocks
  # included), so they read it unbounded too.
  defp live_chain(a), do: %{a | visible: nil}

  @doc """
  Carries `prefetch_block/4` results computed at `epoch` over the one
  commit since, instead of discarding them: `{:ok, answers, history,
  dropped}` valid at the current epoch, or `:stale`.
  """
  def revalidate(%__MODULE__{epoch: cur, last_commit: lc} = a, epoch, answers, history) do
    case lc do
      %{from: ^epoch, txids: txids, spent: spent} when cur == epoch + 1 ->
        kept =
          :maps.filter(
            fn
              {txid, _}, _ when is_map_key(txids, txid) -> false
              _, {:ok, %{output_id: id}} -> not MapSet.member?(spent, id)
              _, _ -> true
            end,
            answers
          )

        history =
          case history do
            :unique ->
              if linear?(a), do: :unique, else: nil

            %{rows: rows} ->
              if Enum.any?(Map.keys(rows), &is_map_key(txids, &1)),
                do: nil,
                else: %{history | epoch: cur}

            nil ->
              nil
          end

        {:ok, kept, history, map_size(answers) - map_size(kept)}

      _ ->
        :stale
    end
  end

  @doc "Drops the retained `last_commit` diff once no prefetch worker references its epoch."
  def clear_last_commit(%__MODULE__{last_commit: nil} = a), do: a
  def clear_last_commit(%__MODULE__{} = a), do: %{a | last_commit: nil}

  @doc "The overlay's read-only hint for `prefetch_answers/3` (nil without an overlay, as on a `reader/1`)."
  def overlay_hint(%__MODULE__{overlay: nil}), do: nil
  def overlay_hint(%__MODULE__{overlay: ov}), do: Overlay.hint(ov)

  # Commit latency histogram (whole flush, sync included): counts per
  # upper bound in ms.
  @commit_buckets [
    {4, :commit_le_4ms},
    {16, :commit_le_16ms},
    {64, :commit_le_64ms},
    {256, :commit_le_256ms},
    {1024, :commit_le_1s}
  ]

  @plain_counters [
    :committed_ops,
    :committed_id_ops,
    :output_groups,
    :commits,
    :commit_blocks,
    :commit_sync_us,
    :commit_materialize_us,
    :commit_last_us,
    :commit_kv_us,
    :commit_us,
    :append_encode_us,
    :append_segments_us,
    :append_txindex_us,
    :append_overwritten_us,
    :append_record_us,
    :append_ops,
    :append_repeated,
    :append_prepared,
    :append_prepared_mismatch,
    :txindex_reads,
    :txindex_read_us,
    :txindex_found,
    :txindex_reused,
    :txindex_skipped,
    :txindex_hint_stale,
    :append_tx_ops_us,
    :append_spend_ops_us,
    :append_ops_list_us,
    :append_batch_us,
    :connect_us,
    :connect_lookup_us,
    :connect_overlay_us,
    :connect_chain_us,
    :commit_overlay_us,
    :commit_prune_us,
    :facts_blocks,
    :facts_read_us,
    :facts_txid_us,
    :facts_merkle_us
  ]

  @doc """
  Takes (and resets) this process's archive work counters.
  """
  def take_stats do
    seg = Segments.take_stats()

    labeled =
      for l <- [:inputs, :bip30, :milestone_ids],
          k <- [:view, :overlay, :given, :lookup, :output_groups],
          into: %{},
          do: {:"#{l}_#{k}", pop_count({l, k})}

    plain =
      Map.new(
        @plain_counters ++ Enum.map(@commit_buckets, &elem(&1, 1)) ++ [:commit_gt_1s],
        &{&1, pop_count(&1)}
      )

    seg
    |> Map.merge(KV.take_stats())
    |> Map.merge(Overlay.take_stats())
    |> Map.merge(labeled)
    |> Map.merge(plain)
  end

  @doc false
  def bump_stat(key, n), do: count(key, n)

  defp count(key, n),
    do: Process.put({__MODULE__, key}, (Process.get({__MODULE__, key}) || 0) + n)

  defp pop_count(key), do: Process.delete({__MODULE__, key}) || 0

  # `rows`: the txindex rows of the outpoints' txids, already read (or nil).
  defp resolve_committed(a, outpoints, rows \\ nil)
  defp resolve_committed(_a, [], _rows), do: %{}

  defp resolve_committed(a, outpoints, rows) do
    count(:committed_ops, length(outpoints))
    txids = outpoints |> Enum.map(&elem(&1, 0)) |> Enum.sort() |> Enum.dedup()

    read =
      if rows,
        do: Enum.map(txids, &Map.fetch!(rows, &1)),
        else: KV.multi_get(a.kv, :txindex, txids)

    entries =
      txids
      |> Enum.zip(read)
      |> Map.new(fn {t, r} -> {t, newest_on_chain_with_height(a, r)} end)

    # outpoint -> {out_id, block_id, pos, height}
    candidates =
      for {t, v} = op <- outpoints,
          {height, {block_id, pos, base_out, nout, _}} <- List.wrap(entries[t]),
          v >= 0 and v < nout,
          into: %{},
          do: {op, {base_out + v, block_id, pos, height}}

    spent = spent_many(a, candidates |> Map.values() |> Enum.map(&elem(&1, 0)))

    live =
      for {op, {id, _, _, _} = c} <- candidates,
          not MapSet.member?(spent, id),
          into: %{},
          do: {op, c}

    outputs = read_outputs(a, live |> Map.values() |> Enum.map(&elem(&1, 0)))

    Map.new(outpoints, fn op ->
      with {id, _block_id, pos, height} <- live[op],
           {value, spk} = Map.fetch!(outputs, id),
           false <- Script.unspendable?(spk) do
        {op,
         {:ok,
          %{output_id: id, value: value, script_pubkey: spk, height: height, coinbase: pos == 0}}}
      else
        _ -> {op, :missing}
      end
    end)
  end

  defp resolve_committed_ids(a, outpoints, rows \\ nil)
  defp resolve_committed_ids(_a, [], _rows), do: %{}

  defp resolve_committed_ids(a, outpoints, rows) do
    count(:committed_id_ops, length(outpoints))
    txids = outpoints |> Enum.map(&elem(&1, 0)) |> Enum.sort() |> Enum.dedup()

    read =
      if rows,
        do: Enum.map(txids, &Map.fetch!(rows, &1)),
        else: KV.multi_get(a.kv, :txindex, txids)

    entries =
      txids
      |> Enum.zip(read)
      |> Map.new(fn {t, r} -> {t, newest_on_chain_with_height(a, r)} end)

    Map.new(outpoints, fn {t, v} = op ->
      case entries[t] do
        {_height, {_block_id, _pos, base_out, nout, _}} when v >= 0 and v < nout ->
          {op, base_out + v}

        _ ->
          {op, :missing}
      end
    end)
  end

  @doc false
  def newest_on_chain(_a, :not_found), do: nil

  def newest_on_chain(a, {:ok, bin}) do
    case newest_on_chain_with_height(a, {:ok, bin}) do
      nil -> nil
      {_h, e} -> e
    end
  end

  defp newest_on_chain_with_height(_a, :not_found), do: nil

  defp newest_on_chain_with_height(a, {:ok, bin}) do
    on =
      for {b, _, _, _, _} = e <- decode_txindex!(a.kv.guard, bin),
          {:ok, h} <- [chain_height(a, b)],
          do: {h, e}

    case on do
      [] -> nil
      _ -> Enum.max_by(on, &elem(&1, 0))
    end
  end

  @doc "Output ids (of `ids`) that have a spend record in an on-chain block. Uses the native spent bitset when active, else a single `multi_get`."
  def spent_many(_a, []), do: MapSet.new()

  def spent_many(%__MODULE__{spent_bitset: bs} = a, ids) when bs != nil do
    Guard.check!(a.kv.guard)

    case SpentBitset.filter_spent(bs, ids) do
      {:ok, spent_ids} ->
        base =
          if MapSet.size(a.overwritten) == 0 do
            MapSet.new()
          else
            Enum.reduce(ids, MapSet.new(), fn id, acc ->
              if MapSet.member?(a.overwritten, id), do: MapSet.put(acc, id), else: acc
            end)
          end

        Enum.reduce(spent_ids, base, &MapSet.put(&2, &1))

      :fallback ->
        spent_many_kv(a, ids)
    end
  end

  def spent_many(a, ids), do: spent_many_kv(a, ids)

  defp spent_many_kv(a, ids) do
    u = ids |> Enum.sort() |> Enum.dedup()
    keys = for id <- u, do: <<id::64>>
    base = MapSet.intersection(a.overwritten, MapSet.new(u))

    u
    |> Enum.zip(KV.multi_get(a.kv, :spends, keys))
    |> Enum.reduce(base, fn
      {id, {:ok, <<b::32, _::64>>}}, acc ->
        if on_chain?(a, b), do: MapSet.put(acc, id), else: acc

      {id, {:ok, bad}}, _acc ->
        StorageError.raise_and_latch!(
          a.kv.guard,
          :archive,
          {:corrupt_spend_row, id, byte_size(bad)},
          "corrupt spend row for output #{id} (#{byte_size(bad)} bytes)"
        )

      {_, :not_found}, acc ->
        acc
    end)
  end

  # Reads outputs grouped by their sparse-index base: one pread run per group,
  # the groups in physical order ({segment, offset} ascending) for locality.
  @doc false
  def read_outputs(_a, []), do: %{}

  def read_outputs(a, ids) do
    groups = ids |> Enum.uniq() |> Enum.group_by(&div(&1, @sparse))
    bases = Map.keys(groups)
    count(:output_groups, length(bases))

    if label = Process.get({__MODULE__, :label}),
      do: count({label, :output_groups}, length(bases))

    located =
      bases
      |> Enum.zip(KV.multi_get(a.kv, :locs, Enum.map(bases, &Codec.loc_key(:outputs, &1))))
      |> Enum.map(fn
        {base, {:ok, bin}} ->
          {unpack_loc!(a.kv.guard, bin), base}

        {base, :not_found} ->
          StorageError.raise_and_latch!(
            a.kv.guard,
            :archive,
            {:missing_loc, :outputs, base},
            "missing sparse output location for base #{base}"
          )
      end)
      |> Enum.sort()

    Enum.reduce(located, %{}, fn {loc, base}, acc ->
      gids = Map.fetch!(groups, base)
      lo = Enum.min(gids) - base * @sparse
      hi = Enum.max(gids) - base * @sparse
      # ~40 bytes per output record; start small, read_run grows the chunk if needed.
      chunk = max(1024, (hi + 1) * 64)

      recs =
        Segments.read_run(
          a.readers.outputs,
          loc,
          lo,
          hi - lo + 1,
          &Codec.decode_output/1,
          chunk
        )

      recs_by_id =
        recs |> Enum.with_index(base * @sparse + lo) |> Map.new(fn {r, i} -> {i, r} end)

      Enum.reduce(gids, acc, &Map.put(&2, &1, Map.fetch!(recs_by_id, &1)))
    end)
  end

  # BIP30 overwrite semantics: the newest on-chain entry of a txid wins.
  defp newest_on_chain_entry(a, txid) do
    case KV.get(a.kv, :txindex, txid) do
      :not_found ->
        :missing

      {:ok, bin} ->
        case newest_on_chain_with_height(a, {:ok, bin}) do
          nil -> :missing
          {_h, e} -> {:ok, e}
        end
    end
  end

  @doc "True if a spend record of `out_id` belongs to a block on the selected chain."
  def spent_on_chain?(a, out_id) do
    MapSet.member?(a.overwritten, out_id) or
      case KV.get(a.kv, :spends, <<out_id::64>>) do
        {:ok, <<b::32, _::64>>} ->
          on_chain?(a, b)

        {:ok, bad} ->
          StorageError.raise_and_latch!(
            a.kv.guard,
            :archive,
            {:corrupt_spend_row, out_id, byte_size(bad)},
            "corrupt spend row for output #{out_id} (#{byte_size(bad)} bytes)"
          )

        :not_found ->
          false
      end
  end

  @doc "Reads output `id`: `{value, script_pubkey}`."
  def read_output(a, id), do: read_record(a, :outputs, id, &Codec.decode_output/1)

  defp read_record(a, kind, id, decode) do
    loc = fetch_loc!(a, kind, div(id, @sparse))
    Segments.read_nth(a.readers[kind], loc, rem(id, @sparse), decode)
  end

  @doc false
  def read_records(a, kind, first, count, decode) do
    if count == 0 do
      []
    else
      loc = fetch_loc!(a, kind, div(first, @sparse))

      Segments.read_run(
        a.readers[kind],
        loc,
        rem(first, @sparse),
        count,
        decode
      )
    end
  end

  defp fetch_loc!(a, kind, base) do
    case KV.get(a.kv, :locs, Codec.loc_key(kind, base)) do
      {:ok, bin} ->
        unpack_loc!(a.kv.guard, bin)

      :not_found ->
        StorageError.raise_and_latch!(
          a.kv.guard,
          :archive,
          {:missing_loc, kind, base},
          "missing sparse #{kind} location for base #{base}"
        )
    end
  end

  defp unpack_loc!(guard, bin) do
    Codec.unpack_loc(bin)
  rescue
    e in StorageError ->
      Exnode.Store.Guard.latch_fault(guard, e.source || :archive, e.reason, Exception.message(e))
      reraise e, __STACKTRACE__
  end

  @doc false
  def decode_txindex!(guard, bin) do
    Codec.decode_txindex(bin)
  rescue
    e in StorageError ->
      Exnode.Store.Guard.latch_fault(guard, e.source || :archive, e.reason, Exception.message(e))
      reraise e, __STACKTRACE__
  end

  # --- connect / disconnect ----------------------------------------------------

  @doc """
  Connects `block` at the tip. `spent` lists, in block input order, the
  output id each non-coinbase input spends (from `resolve_many/2`, or an
  output of an earlier tx in the same block).

  New blocks are archived (segments, KV entries). Blocks archived before
  (disconnected by a reorg) only get their spend records and the tip
  rewritten.
  """
  def connect(%__MODULE__{} = a, %Block{} = block, height, spent, opts \\ []) do
    t0 = System.monotonic_time(:microsecond)
    known = block_id(a, block.header.hash)
    count(:connect_lookup_us, System.monotonic_time(:microsecond) - t0)

    witness_omitted = Keyword.get(opts, :witness_omitted, false) == true

    prepared =
      case {known, opts[:prepared]} do
        {nil, %{} = p} ->
          p = usable_prepared(a, block, height, p, witness_omitted)
          count(if(p, do: :append_prepared, else: :append_prepared_mismatch), 1)
          p

        _ ->
          nil
      end

    {a, id} =
      case known do
        nil ->
          append(a, block, height, spent,
            index_txs: true,
            history: opts[:history],
            prepared: prepared,
            pre: opts[:pre],
            unique_txids: opts[:unique_txids],
            witness_omitted: witness_omitted
          )

        id ->
          block = if block.txs == nil, do: elem(Block.decode_exact(block.raw), 1), else: block
          # Core AddCoins adds these outputs anew. Any earlier destruction
          # mark for this exact occurrence no longer applies on reconnect.
          rec = block_record!(a, id)

          ops_to_check =
            for tx <- block.txs, v <- 0..(length(tx.outputs) - 1)//1, do: {tx.txid, v}

          rec = Map.merge(rec, %{undo: spent, overwritten: overwritten_outputs(a, ops_to_check)})

          ops = [
            {:put, :blocks, <<id::32>>, :erlang.term_to_binary(rec)}
            | spend_ops(id, rec.base_in, block, spent)
          ]

          count = Enum.reduce(rec.txs, 0, fn {_, _, _, n, _}, acc -> acc + n end)

          marks =
            MapSet.reject(a.overwritten, &(&1 >= rec.base_out and &1 < rec.base_out + count))

          a = add_to_batch(%{a | overwritten: marks}, id, rec, ops, %{}, nil)
          # Its txids go on chain again without batch txindex lists: the
          # commit's effect is not what `revalidate/4` checks.
          {put_in(a.batch.reconnected, true), id}
      end

    t1 = System.monotonic_time(:microsecond)

    a =
      case opts[:delta] do
        %{id_only: true, created: created, spent: sp} ->
          overlay =
            case prepared do
              %{overlay: %{gen: ^id, id_only: true} = rows} ->
                Overlay.apply_prepared(a.overlay, rows)

              _ ->
                Overlay.apply_block_ids(a.overlay, id, created, sp)
            end

          %{a | overlay: overlay, batch: %{a.batch | has_id_only: true}}

        %{created: created, spent: sp} ->
          case prepared do
            %{overlay: %{gen: ^id, id_only: false} = rows} ->
              %{a | overlay: Overlay.apply_prepared(a.overlay, rows)}

            _ ->
              %{a | overlay: Overlay.apply_block(a.overlay, id, created, sp)}
          end

        nil ->
          # Uncommitted spends must stay masked, so batching needs the delta.
          if opts[:commit] == false,
            do: raise(ArgumentError, "connect with commit: false needs :delta")

          %{a | overlay: Overlay.clear(a.overlay)}
      end

    t2 = System.monotonic_time(:microsecond)

    a = %{
      a
      | batch: %{
          a.batch
          | n: a.batch.n + 1,
            bytes: a.batch.bytes + byte_size(block.raw || <<>>),
            since: a.batch.since || System.monotonic_time(:millisecond)
        }
    }

    n_tx =
      cond do
        prepared != nil -> length(prepared.tx_meta)
        opts[:pre] != nil -> opts[:pre].n_tx
        is_list(block.txs) -> length(block.txs)
        true -> Map.fetch!(a.batch.blocks, id).n_tx
      end

    a = update_chain(a, %{id: id, height: height, hash: block.header.hash}, n_tx)
    t3 = System.monotonic_time(:microsecond)
    count(:connect_overlay_us, t2 - t1)
    count(:connect_chain_us, t3 - t2)
    count(:connect_us, t3 - t0)
    if Keyword.get(opts, :commit, true), do: flush(a), else: a
  end

  @doc """
  Commits the batch: fsync segments, then one atomic KV batch with every
  block's entries, `extra_ops` (e.g. deleting their `pending` copies) and the
  persisted tip. A no-op when the batch is empty and `extra_ops` is `[]`.

  Options:
    * `:on_swap` — `fn swap -> ... end` wrapper executed around the fast
      in-memory visibility/overlay swap (after `Segments.sync/1` and
      `KV.write/3` complete, before witness file pruning). Used by
      `Chain.State` to keep `Chain.View`'s seqlock (`active_gen`) even across
      disk fsyncs so lock-free `View.resolve_active/2` reads do not stall.
  """
  def flush(a, extra_ops \\ [], opts \\ [])
  def flush(%__MODULE__{batch: %{n: 0}, flushing: nil} = a, [], _opts), do: a

  def flush(%__MODULE__{flushing: f}, _extra_ops, _opts) when f != nil,
    do: raise(ArgumentError, "flush/3 called while an async flush is already in flight")

  def flush(%__MODULE__{} = a, extra_ops, opts) do
    {a, job, pending_swap} = begin_flush(a, extra_ops, opts)
    {:ok, io_res} = run_flush_io(job, segs: a.segs)
    finish_flush(a, pending_swap, io_res, opts)
  end

  @doc """
  Stage 1 of a pipelined depth-1 commit: freezes the current uncommitted batch
  into an immutable I/O `job` (for `run_flush_io/2`) and a `pending_swap`
  metadata map (for `finish_flush/4`), resetting `a.batch` so `Chain.State` can
  immediately start filling batch N+1 while `run_flush_io/2` executes off-writer.
  """
  def begin_flush(a, extra_ops \\ [], opts \\ [])

  def begin_flush(%__MODULE__{flushing: f}, _extra_ops, _opts) when f != nil,
    do: raise(ArgumentError, "begin_flush/3 called while an async flush is already in flight")

  def begin_flush(%__MODULE__{} = a, extra_ops, opts) do
    t0 = System.monotonic_time(:microsecond)

    # When `defer_prune: true` (snapshot-managed mode), raise `wpruned` inside
    # the SAME synced commit batch so the snapshot records it atomically, and
    # physically delete the segment files only after snapshot rotation via
    # `finalize_pruned_witness/2`.
    {a, deferred_segs} =
      if a.defer_prune, do: advance_wpruned(a), else: {a, []}

    frozen_batch = a.batch
    ends = Map.new(a.segs, fn {k, s} -> {k, Segments.position(s)} end)
    seg_targets = for {k, s} <- a.segs, do: {s.dir, k, s.seg, s.guard}

    meta_fields = %{
      format_version: @format_version,
      next: a.next,
      ends: ends,
      tip: a.tip.id,
      wpruned: a.wpruned,
      wseg_max: a.wseg_max,
      overwritten: MapSet.to_list(a.overwritten)
    }

    job = %{
      kv: a.kv,
      seg_targets: seg_targets,
      batch_ops: frozen_batch.ops,
      extra_ops: extra_ops,
      meta_fields: meta_fields,
      snapshot_dir: Keyword.get(opts, :snapshot_dir),
      t0: t0
    }

    pending_swap = %{
      tip: a.tip,
      next: a.next,
      wpruned: a.wpruned,
      deferred_segs: deferred_segs,
      batch: frozen_batch,
      retain_last?: Keyword.get(opts, :retain_last_commit, true),
      t0: t0
    }

    {%{a | batch: empty_batch(), flushing: frozen_batch}, job, pending_swap}
  end

  @doc """
  Stage 2 of a pipelined depth-1 commit: executes segment fsyncs, KV write-batch
  materialization, synced RocksDB `KV.write/3`, and optional canonical snapshot.
  Safe to run in a dedicated monitored worker process while `Chain.State` fills
  batch N+1.
  """
  def run_flush_io(job, opts \\ []) do
    t0 = System.monotonic_time(:microsecond)

    case Keyword.get(opts, :segs) do
      nil ->
        Enum.each(job.seg_targets, fn {dir, kind, seg, guard} ->
          :ok = Segments.sync_at(dir, kind, seg, guard)
        end)

      segs ->
        Enum.each(segs, fn {_, s} -> :ok = Segments.sync(s) end)
    end

    t1 = System.monotonic_time(:microsecond)
    ops = job.batch_ops |> Enum.reverse() |> Enum.concat()

    ops =
      ops ++ job.extra_ops ++ [{:put, :meta, "archive", :erlang.term_to_binary(job.meta_fields)}]

    tm = System.monotonic_time(:microsecond)
    # Key-ordered `spends` and `txindex` runs: an IBD commit's millions of
    # rows insert into the memtable several times faster (Store.PackedSort).
    :ok = KV.write(job.kv, ops, sync: true, stats: true, sort_packed: true)
    t2 = System.monotonic_time(:microsecond)

    {safe_wpruned, snap_us} =
      case job.snapshot_dir do
        nil ->
          {nil, 0}

        dir ->
          ts = System.monotonic_time(:microsecond)
          {:ok, safe} = Snapshot.take_canonical_from_kv!(job.kv, dir)
          {safe, System.monotonic_time(:microsecond) - ts}
      end

    {:ok,
     %{
       sync_us: t1 - t0,
       materialize_us: tm - t1,
       kv_us: t2 - t1,
       io_us: t2 - t0,
       snap_us: snap_us,
       safe_wpruned: safe_wpruned
     }}
  end

  @doc """
  Stage 3 of a pipelined depth-1 commit: runs on the owning writer process after
  `run_flush_io/2` completes, atomically advancing `committed_live`, `wpruned_live`,
  `Overlay`, `spent_bitset`, `epoch`, and `last_commit`.
  """
  def finish_flush(%__MODULE__{} = a, pending_swap, io_res, opts \\ []) do
    t2 = System.monotonic_time(:microsecond)
    frozen = pending_swap.batch

    count(:commit_blocks, frozen.n)
    count(:commit_materialize_us, io_res.materialize_us)
    count(commit_bucket(io_res.io_us), 1)

    t_lc = System.monotonic_time(:microsecond)
    need_last? = not frozen.reconnected and pending_swap.retain_last?

    batch_spent =
      if a.spent_bitset != nil or need_last?,
        do: for({_, rec} <- frozen.blocks, id <- rec.undo, do: id),
        else: []

    last_commit =
      if need_last?,
        do: %{
          from: a.epoch,
          txids: frozen.txindex,
          spent: MapSet.new(batch_spent)
        },
        else: nil

    count(:commit_last_us, System.monotonic_time(:microsecond) - t_lc)

    # Disk fsyncs are done; committed_live, overlay, and Chain.View still show
    # the consistent pre-swap state until this fast in-memory swap runs.
    on_swap = Keyword.get(opts, :on_swap, fn f -> f.() end)

    a =
      on_swap.(fn ->
        spent_bitset =
          case a.spent_bitset do
            nil ->
              nil

            bs ->
              if batch_spent == [] or SpentBitset.set_many(bs, batch_spent) == :ok,
                do: bs,
                else: nil
          end

        :atomics.put(a.committed_live, 1, pending_swap.tip.height)

        if pending_swap.deferred_segs != [],
          do: :atomics.put(a.wpruned_live, 1, pending_swap.wpruned)

        ov =
          if a.batch.n == 0 do
            Overlay.committed(a.overlay, pending_swap.next.block - 1)
          else
            Overlay.committed_upto(a.overlay, pending_swap.next.block - 1)
          end

        %{
          a
          | flushing: nil,
            overlay: ov,
            spent_bitset: spent_bitset,
            committed: pending_swap.tip,
            committed_next: pending_swap.next,
            epoch: a.epoch + 1,
            last_commit: last_commit
        }
      end)

    t3 = System.monotonic_time(:microsecond)

    a =
      cond do
        io_res.safe_wpruned != nil -> finalize_pruned_witness(a, io_res.safe_wpruned)
        a.defer_prune -> a
        true -> prune_witness(a)
      end

    count(:commit_overlay_us, t3 - t2)
    count(:commit_prune_us, System.monotonic_time(:microsecond) - t3)
    count(:commits, 1)
    count(:commit_sync_us, io_res.sync_us)
    count(:commit_kv_us, io_res.kv_us)
    count(:commit_us, io_res.io_us + (System.monotonic_time(:microsecond) - t2))
    a
  end

  @doc "The durable tip `%{id, height, hash}` (equals `tip/1` when the batch is empty)."
  def committed_tip(%__MODULE__{committed: c, tip: t}), do: c || t

  defp write_with_meta(a, ops), do: :ok = KV.write(a.kv, with_meta(a, ops), sync: true)

  # `ops` then the archive meta (segment ends, next ids, tip), last.
  defp with_meta(a, ops) do
    ends = Map.new(a.segs, fn {k, s} -> {k, Segments.position(s)} end)

    meta =
      :erlang.term_to_binary(%{
        format_version: @format_version,
        next: a.next,
        ends: ends,
        tip: a.tip.id,
        wpruned: a.wpruned,
        wseg_max: a.wseg_max,
        overwritten: MapSet.to_list(a.overwritten)
      })

    ops ++ [{:put, :meta, "archive", meta}]
  end

  defp commit_bucket(us) do
    ms = div(us, 1000)
    Enum.find_value(@commit_buckets, :commit_gt_1s, fn {lim, k} -> if ms <= lim, do: k end)
  end

  @doc "Disconnects the tip block (commits the batch first). Returns `{archive, block_id}`."
  def disconnect_tip(a, extra_ops \\ [])

  def disconnect_tip(%__MODULE__{flushing: f}, _extra_ops) when f != nil,
    do: raise(ArgumentError, "disconnect_tip/2 while an async flush is in flight")

  def disconnect_tip(%__MODULE__{tip: %{height: h}} = a, extra_ops) when h > 0 do
    a = flush(a)
    %{id: id} = a.tip
    rec = block_record!(a, id)
    ops = for out_id <- Enum.uniq(rec.undo), do: {:delete, :spends, <<out_id::64>>}
    # Core AddCoin overwrites without undoing the old coin; DisconnectBlock
    # removes the new occurrence but NEVER restores the overwritten one.
    lost = Map.get_lazy(rec, :overwritten, fn -> legacy_overwritten(a, rec) end)
    a = %{a | overwritten: MapSet.union(a.overwritten, MapSet.new(lost))}
    prev = block_record!(a, rec.prev_id)

    if a.spent_bitset != nil and rec.undo != [],
      do: :ok = SpentBitset.clear_many(a.spent_bitset, rec.undo)

    :atomics.put(a.committed_live, 1, prev.height)

    a =
      update_chain(%{a | overlay: Overlay.clear(a.overlay)}, %{
        id: rec.prev_id,
        height: prev.height,
        hash: prev.hash
      })

    write_with_meta(a, ops ++ extra_ops)
    {%{a | committed: a.tip, epoch: a.epoch + 1, last_commit: nil}, id}
  end

  # Only actual live coins are destroyed. A BIP30-allowed duplicate whose
  # earlier occurrence is already spent must not poison future input undo.
  defp overwritten_outputs(_a, []), do: []

  defp overwritten_outputs(%__MODULE__{} = a, ops) do
    if has_uncommitted_id_only?(a) do
      {ids, spent_ops, unknown} = Overlay.lookup_ids_many(a.overlay, ops)
      spent_set = MapSet.new(spent_ops)

      rest =
        Enum.reject(unknown, fn {txid, _} = op ->
          MapSet.member?(spent_set, op) or batch_has_txid?(a, txid)
        end)

      committed_ids =
        for {_op, {:ok, coin}} <- resolve_committed(a, rest), do: coin.output_id

      Map.values(ids) ++ committed_ids
    else
      for {_op, {:ok, coin}} <- resolve_many(a, ops), do: coin.output_id
    end
  end

  # Archives made before recording per-block overwrites still contain the
  # two historical exceptions. Recover their lost coins lazily if a reorg
  # ever disconnects them (Core IsBIP30Repeat / DisconnectBlock).
  defp legacy_overwritten(a, rec) do
    if Exnode.Consensus.bip30_repeat?(rec.height, rec.hash) do
      {:ok, block} = Query.read_block_txs(a, a.tip.id)
      cb = hd(block.txs)
      {:ok, bin} = KV.get(a.kv, :txindex, cb.txid)
      previous = decode_txindex!(a.kv.guard, bin) |> Enum.reject(&(elem(&1, 0) == a.tip.id))

      case newest_on_chain(a, {:ok, Codec.encode_txindex(previous)}) do
        nil ->
          []

        {_, _, base, n, _} ->
          for v <- 0..(min(n, length(cb.outputs)) - 1)//1,
              not spent_on_chain?(a, base + v),
              {_value, spk} = read_output(a, base + v),
              not Script.unspendable?(spk),
              do: base + v
      end
    else
      []
    end
  end

  defp add_to_batch(a, id, rec, ops, txindex, hash) do
    b = a.batch

    b = %{
      b
      | ops: [ops | b.ops],
        blocks: Map.put(b.blocks, id, rec),
        txindex: Map.merge(b.txindex, txindex)
    }

    b = if hash, do: %{b | blockhash: Map.put(b.blockhash, hash, id)}, else: b
    %{a | batch: b}
  end

  @doc """
  Pre-encodes a decoded `%Block{}` into contiguous refc binaries (segment record
  payloads + 4-byte offset tables, `tx_meta`, `tx_shapes`, and `compact_txs` for
  milestone reconstruction). Pure, so P2P decode workers or prefetch workers run
  it once and downstream stages (`Prefetch`, `Connect.reconstruct_block`,
  `Archive.prepare_append`) never re-decode the raw block or copy `%Tx{}` structs
  onto `Chain.State`.
  """
  def pre_encode_block(%Block{header: header, txs: txs}, opts \\ []) do
    witness_omitted = Keyword.get(opts, :witness_omitted, false) == true

    {out_iod, out_offs, nouts, in_iod, in_offs, nins, wit_iod, wit_offs, tx_meta_rev, shapes_iod,
     compact_iod, n_tx} =
      pre_encode_txs(
        txs,
        witness_omitted,
        [],
        [],
        0,
        0,
        [],
        [],
        0,
        0,
        [],
        [],
        0,
        [],
        [],
        [],
        0
      )

    %{
      hash: header.hash,
      header: header,
      witness_omitted: witness_omitted,
      n_tx: n_tx,
      nouts: nouts,
      nins: nins,
      outputs_bin: IO.iodata_to_binary(Enum.reverse(out_iod)),
      outputs_offs: IO.iodata_to_binary(Enum.reverse(out_offs)),
      inputs_bin: IO.iodata_to_binary(Enum.reverse(in_iod)),
      inputs_offs: IO.iodata_to_binary(Enum.reverse(in_offs)),
      witness_bin: if(witness_omitted, do: nil, else: IO.iodata_to_binary(Enum.reverse(wit_iod))),
      witness_offs:
        if(witness_omitted, do: nil, else: IO.iodata_to_binary(Enum.reverse(wit_offs))),
      tx_meta_bin: :erlang.term_to_binary(Enum.reverse(tx_meta_rev)),
      tx_shapes_bin: IO.iodata_to_binary(Enum.reverse(shapes_iod)),
      compact_txs: IO.iodata_to_binary(Enum.reverse(compact_iod))
    }
  end

  @doc false
  def pre_encode_bytes(nil), do: 0

  def pre_encode_bytes(pre) do
    byte_size(pre.outputs_bin) + byte_size(pre.outputs_offs) +
      byte_size(pre.inputs_bin) + byte_size(pre.inputs_offs) +
      if(is_binary(pre.witness_bin), do: byte_size(pre.witness_bin), else: 0) +
      if(is_binary(pre.witness_offs), do: byte_size(pre.witness_offs), else: 0) +
      byte_size(pre.tx_meta_bin) + byte_size(pre.tx_shapes_bin) + byte_size(pre.compact_txs)
  end

  @doc false
  def pre_compatible?(nil, _witness_omitted), do: false
  def pre_compatible?(%{witness_omitted: false}, _witness_omitted), do: true
  def pre_compatible?(%{witness_omitted: true}, true), do: true
  def pre_compatible?(%{witness_omitted: true}, false), do: false

  defp pre_encode_txs(
         [],
         _wo,
         out_iod,
         out_offs,
         _out_byte,
         nouts,
         in_iod,
         in_offs,
         _in_byte,
         nins,
         wit_iod,
         wit_offs,
         _wit_byte,
         tx_meta,
         shapes,
         compact,
         n_tx
       ) do
    {out_iod, out_offs, nouts, in_iod, in_offs, nins, wit_iod, wit_offs, tx_meta, shapes, compact,
     n_tx}
  end

  defp pre_encode_txs(
         [tx | rest],
         wo,
         out_iod,
         out_offs,
         out_byte,
         nouts,
         in_iod,
         in_offs,
         in_byte,
         nins,
         wit_iod,
         wit_offs,
         wit_byte,
         tx_meta,
         shapes,
         compact,
         n_tx
       ) do
    {out_iod, out_offs, out_byte, tx_nout, unsp_rev, n_unsp} =
      pre_encode_outputs(tx.outputs, 0, out_iod, out_offs, out_byte, [], 0)

    {in_iod, in_offs, in_byte, wit_iod, wit_offs, wit_byte, tx_nin, c_ins_rev} =
      pre_encode_inputs(
        tx.inputs,
        wo,
        in_iod,
        in_offs,
        in_byte,
        wit_iod,
        wit_offs,
        wit_byte,
        0,
        []
      )

    has_wit = if wo, do: false, else: tx.has_witness
    meta = {tx.version, tx.locktime, tx_nin, tx_nout, has_wit}
    shape = <<tx.txid::binary-size(32), tx_nin::32, tx_nout::32>>

    c_tx = [
      <<tx.txid::binary-size(32), tx_nin::32, tx_nout::32, n_unsp::32>>,
      Enum.reverse(c_ins_rev),
      Enum.reverse(unsp_rev)
    ]

    pre_encode_txs(
      rest,
      wo,
      out_iod,
      out_offs,
      out_byte,
      nouts + tx_nout,
      in_iod,
      in_offs,
      in_byte,
      nins + tx_nin,
      wit_iod,
      wit_offs,
      wit_byte,
      [meta | tx_meta],
      [shape | shapes],
      [c_tx | compact],
      n_tx + 1
    )
  end

  defp pre_encode_outputs([], vout, out_iod, out_offs, out_byte, unsp, n_unsp),
    do: {out_iod, out_offs, out_byte, vout, unsp, n_unsp}

  defp pre_encode_outputs([o | rest], vout, out_iod, out_offs, out_byte, unsp, n_unsp) do
    enc = Codec.encode_output(o)
    len = IO.iodata_length(enc)

    {unsp, n_unsp} =
      if Script.unspendable?(o.script_pubkey),
        do: {[<<vout::32>> | unsp], n_unsp + 1},
        else: {unsp, n_unsp}

    pre_encode_outputs(
      rest,
      vout + 1,
      [enc | out_iod],
      [<<out_byte::32>> | out_offs],
      out_byte + len,
      unsp,
      n_unsp
    )
  end

  defp pre_encode_inputs(
         [],
         _wo,
         in_iod,
         in_offs,
         in_byte,
         wit_iod,
         wit_offs,
         wit_byte,
         nin,
         c_ins
       ),
       do: {in_iod, in_offs, in_byte, wit_iod, wit_offs, wit_byte, nin, c_ins}

  defp pre_encode_inputs(
         [i | rest],
         wo,
         in_iod,
         in_offs,
         in_byte,
         wit_iod,
         wit_offs,
         wit_byte,
         nin,
         c_ins
       ) do
    enc_in = Codec.encode_input(i)
    in_len = IO.iodata_length(enc_in)
    c_in = <<i.prev_hash::binary-size(32), i.prev_index::32>>

    {wit_iod, wit_offs, wit_byte} =
      if wo do
        {wit_iod, wit_offs, wit_byte}
      else
        enc_w = Codec.encode_witness(i.witness)
        w_len = IO.iodata_length(enc_w)
        {[enc_w | wit_iod], [<<wit_byte::32>> | wit_offs], wit_byte + w_len}
      end

    pre_encode_inputs(
      rest,
      wo,
      [enc_in | in_iod],
      [<<in_byte::32>> | in_offs],
      in_byte + in_len,
      wit_iod,
      wit_offs,
      wit_byte,
      nin + 1,
      [c_in | c_ins]
    )
  end

  @doc """
  The part of archiving a new block that depends only on the block, its
  `spent` output ids, its ids (`%{block: id, out: base_out, inp: base_in}`,
  as `next_ids/1` will return just before it is connected) and, optionally,
  its connect `delta`: segment records and their layout, tx metadata, the
  block's own txindex occurrences, its spend records and its overlay rows.
  """
  def prepare_append(
        %Block{} = block,
        height,
        spent,
        ids,
        delta \\ nil,
        reader \\ nil,
        history \\ nil,
        opts \\ []
      ) do
    t0 = System.monotonic_time(:microsecond)
    witness_omitted = Keyword.get(opts, :witness_omitted, false) == true
    pre = Keyword.get(opts, :pre)

    p =
      if pre_compatible?(pre, witness_omitted) do
        encode_append_pre(pre, height, spent, ids, witness_omitted)
      else
        block = if block.txs == nil, do: elem(Block.decode_exact(block.raw), 1), else: block
        encode_append(block, height, spent, ids, opts)
      end

    p =
      case delta do
        %{id_only: true, created: created, spent: sp} ->
          Map.put(p, :overlay, Overlay.prepare_block_ids(ids.block, created, sp))

        %{created: created, spent: sp} ->
          Map.put(p, :overlay, Overlay.prepare_block(ids.block, created, sp))

        nil ->
          p
      end

    p =
      case {reader, history} do
        {_, :unique} ->
          Map.put(p, :history, :unique)

        {nil, _} ->
          Map.put(p, :history, history)

        {%__MODULE__{epoch: e}, %{epoch: e}} ->
          Map.put(p, :history, history)

        {r, _} ->
          txids = Map.keys(p.own)
          rows = Map.new(Enum.zip(txids, KV.multi_get(r.kv, :txindex, txids)))
          Map.put(p, :history, %{epoch: r.epoch, rows: rows})
      end

    p =
      if history == :unique or
           (is_map(p) and Map.get(p, :history) == :unique) do
        own_tx_ops =
          case for {txid, es} <- p.own,
                   into: <<>>,
                   do:
                     (
                       v = Codec.encode_txindex(Enum.reverse(es))
                       <<txid::binary-size(32), byte_size(v)::32, v::binary>>
                     ) do
            <<>> -> []
            bin -> [{:put_packed, :txindex, 32, :var, bin}]
          end

        has_dup_own = Enum.any?(p.own, fn {_t, es} -> match?([_, _ | _], es) end)
        Map.merge(p, %{own_tx_ops: own_tx_ops, has_dup_own: has_dup_own})
      else
        p
      end

    p =
      if witness_omitted and ids.block == height do
        prev_id = if height == 0, do: nil, else: ids.block - 1

        rec = %{
          hash: block.header.hash,
          header: Header.encode(block.header),
          height: height,
          prev_id: prev_id,
          base_out: ids.out,
          base_in: ids.inp,
          txs: p.tx_meta,
          n_tx: length(p.tx_meta),
          undo: spent || [],
          overwritten: [],
          witness_omitted: true
        }

        Map.merge(p, %{rec: rec, rec_bin: :erlang.term_to_binary(rec)})
      else
        Map.put(p, :header_bin, Header.encode(block.header))
      end

    # Records as one binary each: sent between processes by reference.
    segs =
      Map.new(p.segs, fn
        {k, {bin, rel, total}} when is_binary(bin) ->
          {k, {bin, rel, total}}

        {k, {recs, rel, total}} ->
          {k, {IO.iodata_to_binary(recs), rel, total}}
      end)

    Map.merge(p, %{segs: segs, prepare_us: System.monotonic_time(:microsecond) - t0})
  end

  defp encode_append_pre(
         pre,
         height,
         spent,
         %{block: id, out: base_out, inp: base_in} = ids,
         witness_omitted
       ) do
    segs =
      if witness_omitted do
        %{
          outputs:
            Segments.layout_preencoded(
              pre.outputs_bin,
              pre.outputs_offs,
              pre.nouts,
              base_out,
              @sparse
            ),
          inputs:
            Segments.layout_preencoded(
              pre.inputs_bin,
              pre.inputs_offs,
              pre.nins,
              base_in,
              @sparse
            )
        }
      else
        %{
          outputs:
            Segments.layout_preencoded(
              pre.outputs_bin,
              pre.outputs_offs,
              pre.nouts,
              base_out,
              @sparse
            ),
          inputs:
            Segments.layout_preencoded(
              pre.inputs_bin,
              pre.inputs_offs,
              pre.nins,
              base_in,
              @sparse
            ),
          witness:
            Segments.layout_preencoded(
              pre.witness_bin,
              pre.witness_offs,
              pre.nins,
              base_in,
              @sparse
            )
        }
      end

    tx_meta =
      case :erlang.binary_to_term(pre.tx_meta_bin) do
        list when witness_omitted and not pre.witness_omitted ->
          for {v, l, ni, no, _hw} <- list, do: {v, l, ni, no, false}

        list ->
          list
      end

    %{
      ids: ids,
      hash: pre.hash,
      height: height,
      witness_omitted: witness_omitted,
      segs: segs,
      nouts: pre.nouts,
      nins: pre.nins,
      tx_meta: tx_meta,
      own: own_txindex_shapes(id, pre.tx_shapes_bin, 0, base_out, base_in, %{}),
      spend: if(spent, do: spend_ops_shapes(id, base_in, pre.tx_shapes_bin, spent), else: [])
    }
  end

  defp own_txindex_shapes(_id, <<>>, _pos, _o, _i, m), do: m

  defp own_txindex_shapes(
         id,
         <<t::binary-size(32), ni::32, no::32, rest::binary>>,
         pos,
         o,
         i,
         m
       ) do
    e = {id, pos, o, no, i}

    m =
      case m do
        %{^t => es} -> %{m | t => [e | es]}
        _ -> Map.put(m, t, [e])
      end

    own_txindex_shapes(id, rest, pos + 1, o + no, i + ni, m)
  end

  defp spend_ops_shapes(
         block_id,
         base_in,
         <<_cb_txid::binary-size(32), cb_nin::32, _cb_no::32, rest::binary>>,
         spent
       ) do
    case spend_shapes_loop(rest, base_in + cb_nin, spent, block_id, <<>>) do
      {<<>>, []} -> []
      {bin, []} -> [{:put_packed, :spends, 8, 12, bin}]
      {_, _} -> raise ArgumentError, "more spent output ids than non-coinbase inputs"
    end
  end

  defp spend_shapes_loop(<<>>, _i, rest, _b, acc), do: {acc, rest}

  defp spend_shapes_loop(
         <<_txid::binary-size(32), nin::32, _no::32, rest::binary>>,
         i,
         spent,
         b,
         acc
       ) do
    {acc, i, spent} = spend_n_inputs(nin, i, spent, b, acc)
    spend_shapes_loop(rest, i, spent, b, acc)
  end

  defp spend_n_inputs(0, i, spent, _b, acc), do: {acc, i, spent}

  defp spend_n_inputs(n, i, [out | spent], b, acc),
    do: spend_n_inputs(n - 1, i + 1, spent, b, <<acc::binary, out::64, b::32, i::64>>)

  defp spend_n_inputs(_n, _i, [], _b, _acc),
    do: raise(ArgumentError, "fewer spent output ids than non-coinbase inputs")

  # Encoding shared by both paths of append/5.
  defp encode_append(
         %Block{} = block,
         height,
         spent,
         %{block: id, out: base_out, inp: base_in} = ids,
         opts
       ) do
    witness_omitted = Keyword.get(opts, :witness_omitted, false) == true
    out_recs = for tx <- block.txs, o <- tx.outputs, do: Codec.encode_output(o)
    in_recs = for tx <- block.txs, i <- tx.inputs, do: Codec.encode_input(i)

    segs =
      if witness_omitted do
        %{
          outputs: Segments.layout(out_recs, base_out, @sparse),
          inputs: Segments.layout(in_recs, base_in, @sparse)
        }
      else
        wit_recs = for tx <- block.txs, i <- tx.inputs, do: Codec.encode_witness(i.witness)

        %{
          outputs: Segments.layout(out_recs, base_out, @sparse),
          inputs: Segments.layout(in_recs, base_in, @sparse),
          witness: Segments.layout(wit_recs, base_in, @sparse)
        }
      end

    {tx_meta, {_, _}} =
      Enum.map_reduce(block.txs, {base_out, base_in}, fn tx, {o, i} ->
        has_wit = if witness_omitted, do: false, else: tx.has_witness

        {{tx.version, tx.locktime, length(tx.inputs), length(tx.outputs), has_wit},
         {o + length(tx.outputs), i + length(tx.inputs)}}
      end)

    %{
      ids: ids,
      hash: block.header.hash,
      height: height,
      witness_omitted: witness_omitted,
      segs: segs,
      nouts: length(out_recs),
      nins: length(in_recs),
      tx_meta: tx_meta,
      own: own_txindex(id, block, base_out, base_in),
      spend: if(spent, do: spend_ops(id, base_in, block, spent), else: [])
    }
  end

  # A `prepare_append/8` result for this exact block, height, ids, and witness mode.
  defp usable_prepared(
         a,
         block,
         height,
         %{ids: ids, hash: hash, height: height, witness_omitted: wo} = p,
         witness_omitted
       ) do
    if ids == a.next and hash == block.header.hash and wo == witness_omitted, do: p
  end

  defp usable_prepared(_a, _block, _height, _p, _witness_omitted), do: nil

  defp append(a, %Block{} = block, height, spent, opts) do
    t0 = System.monotonic_time(:microsecond)
    witness_omitted = Keyword.get(opts, :witness_omitted, false) == true

    # connect/5 passes :prepared only when it matches this block and a.next.
    p =
      cond do
        opts[:prepared] != nil ->
          opts[:prepared]

        pre_compatible?(opts[:pre], witness_omitted) ->
          encode_append_pre(opts[:pre], height, spent, a.next, witness_omitted)

        true ->
          block = if block.txs == nil, do: elem(Block.decode_exact(block.raw), 1), else: block
          encode_append(block, height, spent, a.next, witness_omitted: witness_omitted)
      end

    %{block: id, out: base_out, inp: base_in} = p.ids
    t1 = System.monotonic_time(:microsecond)

    kinds = if p.witness_omitted, do: [:outputs, :inputs], else: [:outputs, :inputs, :witness]

    {segs, locs, firsts} =
      Enum.reduce(kinds, {a.segs, [], %{}}, fn kind, {segs, ops, firsts} ->
        {s, first, sparse} = Segments.append_layout(segs[kind], p.segs[kind])
        {Map.put(segs, kind, s), ops ++ sparse_ops(kind, sparse), Map.put(firsts, kind, first)}
      end)

    # Every full-witness block has a coinbase input, so it has witness records,
    # all in one segment. Witness-omitted milestone blocks write zero witness
    # records and mark `witness_omitted: true` so readers report :witness_pruned.
    {a, wit_fields} =
      if p.witness_omitted do
        {a, %{witness_omitted: true}}
      else
        {wseg, _} = wloc = firsts.witness
        a = %{a | wseg_max: Map.update(a.wseg_max, wseg, height, &max(&1, height))}
        {a, %{wseg: wseg, wloc: wloc}}
      end

    tx_meta = p.tx_meta
    prev_id = if height == 0, do: nil, else: a.tip.id
    t2 = System.monotonic_time(:microsecond)
    history = if Map.has_key?(p, :history), do: p.history, else: opts[:history]
    unique_fast? = opts[:unique_txids] == true and a.next.block == height

    {txindex, pre_tx_ops} =
      cond do
        not opts[:index_txs] ->
          {%{}, nil}

        unique_fast? and Map.get(p, :own_tx_ops) != nil and not Map.get(p, :has_dup_own, true) and
            not batch_overlap?(a, p.own) ->
          count(:txindex_skipped, map_size(p.own))
          {p.own, p.own_tx_ops}

        true ->
          {txindex_lists(a, p.own, history, unique_fast?), nil}
      end

    repeated =
      if pre_tx_ops != nil do
        []
      else
        for {txid, [_, _ | _] = entries} <- txindex,
            {_b, _pos, _base, n, _} = List.last(entries),
            v <- 0..(n - 1)//1,
            do: {txid, v}
      end

    t3 = System.monotonic_time(:microsecond)
    overwritten = overwritten_outputs(a, repeated)
    t4 = System.monotonic_time(:microsecond)

    {rec, rec_bin} =
      case p do
        %{rec: %{prev_id: ^prev_id} = pre_rec, rec_bin: pre_bin}
        when overwritten == [] and p.witness_omitted ->
          {pre_rec, pre_bin}

        _ ->
          header_bin = Map.get_lazy(p, :header_bin, fn -> Header.encode(block.header) end)

          r =
            Map.merge(
              %{
                hash: block.header.hash,
                header: header_bin,
                height: height,
                prev_id: prev_id,
                base_out: base_out,
                base_in: base_in,
                txs: tx_meta,
                n_tx: length(tx_meta),
                undo: spent || [],
                overwritten: overwritten
              },
              wit_fields
            )

          {r, :erlang.term_to_binary(r)}
      end

    # One packed put (KV.write/3) for the block's txindex rows: 32-byte
    # txid keys, length-prefixed values.
    tx_ops =
      if pre_tx_ops != nil do
        pre_tx_ops
      else
        case for {txid, list} <- txindex,
                 into: <<>>,
                 do:
                   (
                     v = Codec.encode_txindex(list)
                     <<txid::binary-size(32), byte_size(v)::32, v::binary>>
                   ) do
          <<>> -> []
          bin -> [{:put_packed, :txindex, 32, :var, bin}]
        end
      end

    t4a = System.monotonic_time(:microsecond)
    spend = p.spend
    t4b = System.monotonic_time(:microsecond)
    a = %{a | segs: segs, next: %{block: id + 1, out: base_out + p.nouts, inp: base_in + p.nins}}

    n_tx = length(tx_meta)

    ops =
      [
        {:put, :blocks, <<id::32>>, rec_bin},
        {:put, :blockhash, block.header.hash, <<id::32>>},
        {:put, :meta, "ntx" <> block.header.hash, <<n_tx::32>>},
        {:put, :meta, "ci" <> <<id::32>>, <<height::32, prev_id || @no_prev_id::32, n_tx::32>>}
      ] ++
        locs ++ tx_ops ++ spend

    t4c = System.monotonic_time(:microsecond)
    a = add_to_batch(a, id, rec, ops, txindex, block.header.hash)
    t5 = System.monotonic_time(:microsecond)
    count(:append_encode_us, t1 - t0)
    count(:append_segments_us, t2 - t1)
    count(:append_txindex_us, t3 - t2)
    count(:append_overwritten_us, t4 - t3)
    count(:append_record_us, t5 - t4)
    count(:append_tx_ops_us, t4a - t4)
    count(:append_spend_ops_us, t4b - t4a)
    count(:append_ops_list_us, t4c - t4b)
    count(:append_batch_us, t5 - t4c)

    count(
      :append_ops,
      length(ops) - length(tx_ops) - length(spend) + map_size(txindex) + spend_count(spend)
    )

    count(:append_repeated, length(repeated))
    {a, id}
  end

  # One location every @sparse ids (ids that are multiples of @sparse).
  defp sparse_ops(kind, sparse) do
    for {id, loc} <- sparse,
        do: {:put, :locs, Codec.loc_key(kind, div(id, @sparse)), Codec.pack_loc(loc)}
  end

  # The block's own occurrences, `txid => [entry]` newest first (a txid
  # twice in the block keeps both).
  defp own_txindex(id, block, base_out, base_in) do
    {own, _, _, _} =
      Enum.reduce(block.txs, {%{}, 0, base_out, base_in}, fn tx, {m, pos, o, i} ->
        no = length(tx.outputs)
        e = {id, pos, o, no, i}
        t = tx.txid

        m =
          case m do
            %{^t => es} -> %{m | t => [e | es]}
            _ -> Map.put(m, t, [e])
          end

        {m, pos + 1, o + no, i + length(tx.inputs)}
      end)

    own
  end

  defp batch_overlap?(%__MODULE__{batch: b, flushing: nil}, own),
    do: map_overlap?(b.txindex, own)

  defp batch_overlap?(%__MODULE__{batch: b, flushing: f}, own),
    do: map_overlap?(b.txindex, own) or map_overlap?(f.txindex, own)

  defp map_overlap?(batch, _own) when map_size(batch) == 0, do: false

  defp map_overlap?(batch, own) do
    Enum.any?(Map.keys(own), &is_map_key(batch, &1))
  end

  defp batch_prior_txindex(%__MODULE__{batch: b, flushing: nil}, t),
    do: Map.fetch(b.txindex, t)

  defp batch_prior_txindex(%__MODULE__{batch: b, flushing: f}, t) do
    case Map.fetch(b.txindex, t) do
      {:ok, _} = hit -> hit
      :error -> Map.fetch(f.txindex, t)
    end
  end

  defp txindex_lists(a, own, _history, true) do
    count(:txindex_skipped, map_size(own))

    Map.new(own, fn {t, es} ->
      prior =
        case batch_prior_txindex(a, t) do
          {:ok, list} -> list
          :error -> []
        end

      {t, prior ++ Enum.reverse(es)}
    end)
  end

  defp txindex_lists(a, own, history, false) do
    missing = for {t, _} <- own, not batch_has_txid?(a, t), do: t

    {known, read} =
      case history do
        %{epoch: e, rows: rows} when e == a.epoch ->
          {hinted, read} = Enum.split_with(missing, &is_map_key(rows, &1))
          {Enum.map(hinted, &{&1, Map.fetch!(rows, &1)}), read}

        %{} ->
          count(:txindex_hint_stale, 1)
          {[], missing}

        _ ->
          {[], missing}
      end

    count(:txindex_reads, length(read))
    count(:txindex_reused, length(known))
    t0 = System.monotonic_time(:microsecond)
    rows = Map.new(known ++ Enum.zip(read, KV.multi_get(a.kv, :txindex, read)))
    count(:txindex_read_us, System.monotonic_time(:microsecond) - t0)
    count(:txindex_found, Enum.count(rows, &match?({_, {:ok, _}}, &1)))

    Map.new(own, fn {t, es} ->
      prior =
        case batch_prior_txindex(a, t) do
          {:ok, list} ->
            list

          :error ->
            case Map.fetch!(rows, t) do
              {:ok, bin} -> decode_txindex!(a.kv.guard, bin)
              :not_found -> []
            end
        end

      {t, prior ++ Enum.reverse(es)}
    end)
  end

  # spent: output ids for each non-coinbase input, in block order. Input ids
  # count every input (the coinbase's too). One walk over the inputs; a
  # `spent` list longer or shorter than the non-coinbase inputs raises.
  defp spend_count([]), do: 0
  defp spend_count([{:put_packed, :spends, 8, 12, bin}]), do: div(byte_size(bin), 20)

  # The block's spend records as one packed put (KV.write/3): in input order,
  # key <<out::64>>, value <<block::32, input::64>>.
  defp spend_ops(block_id, base_in, %Block{txs: [cb | txs]}, spent) do
    case spend_txs(txs, base_in + length(cb.inputs), spent, block_id, <<>>) do
      {<<>>, []} -> []
      {bin, []} -> [{:put_packed, :spends, 8, 12, bin}]
      {_, _} -> raise ArgumentError, "more spent output ids than non-coinbase inputs"
    end
  end

  defp spend_txs([], _i, rest, _b, acc), do: {acc, rest}

  defp spend_txs([tx | txs], i, spent, b, acc) do
    {acc, i, spent} = spend_inputs(tx.inputs, i, spent, b, acc)
    spend_txs(txs, i, spent, b, acc)
  end

  defp spend_inputs([], i, spent, _b, acc), do: {acc, i, spent}

  defp spend_inputs([_ | ins], i, [out | spent], b, acc),
    do: spend_inputs(ins, i + 1, spent, b, <<acc::binary, out::64, b::32, i::64>>)

  defp spend_inputs([_ | _], _i, [], _b, _acc),
    do: raise(ArgumentError, "fewer spent output ids than non-coinbase inputs")

  # `n_txs`: the new tip block's tx count when connecting it; nil when
  # disconnecting back to `tip`, whose row is already there.
  defp update_chain(a, tip, n_txs \\ nil) do
    # nil if unknown (Core: an unset m_chain_tx_count); never a reason to fail a connect.
    total =
      cond do
        n_txs == nil -> chain_tx_count(a, tip.height)
        tip.height == 0 -> n_txs
        prev = chain_tx_count(a, tip.height - 1) -> prev + n_txs
        true -> nil
      end

    # Remove heights strictly above the new tip (disconnect). Never delete
    # `tip.height` when it already holds `tip.id`, so concurrent lock-free
    # readers never see an intact ancestor transiently vanish during a disconnect.
    old = a.tip

    if old && old.height > tip.height do
      for h <- (tip.height + 1)..old.height//1, id = id_at(a, h), id != nil do
        :ets.delete(a.onchain, id)
        :ets.delete(a.chain, h)
      end
    end

    case id_at(a, tip.height) do
      prev_id when prev_id != nil and prev_id != tip.id ->
        :ets.delete(a.onchain, prev_id)

      _ ->
        :ok
    end

    :ets.insert(a.chain, {tip.height, tip.id, total})
    :ets.insert(a.onchain, {tip.id, tip.height})
    %{a | tip: tip}
  end

  # --- witness pruning ---------------------------------------------------------

  defp advance_wpruned(%{prune_keep: nil} = a), do: {a, []}

  defp advance_wpruned(a) do
    {current, _} = Segments.position(a.segs.witness)
    limit = a.tip.height - a.prune_keep

    segs =
      Stream.iterate(a.wpruned + 1, &(&1 + 1))
      |> Enum.take_while(fn s ->
        s < current and match?({:ok, h} when h < limit, Map.fetch(a.wseg_max, s))
      end)

    case segs do
      [] ->
        {a, []}

      _ ->
        {%{a | wpruned: List.last(segs), wseg_max: Map.drop(a.wseg_max, segs)}, segs}
    end
  end

  @doc """
  Physically deletes pruned witness segments up to `safe_wpruned` (inclusive),
  called ONLY after every retained snapshot records `wpruned >= safe_wpruned`.
  """
  def finalize_pruned_witness(%__MODULE__{wpruned_deleted: del} = a, safe_wpruned)
      when is_integer(safe_wpruned) and safe_wpruned > del do
    target = min(safe_wpruned, a.wpruned)

    if target > del do
      for seg <- (del + 1)..target//1, do: Segments.remove(a.segs.witness, seg)
      %{a | wpruned_deleted: target}
    else
      a
    end
  end

  def finalize_pruned_witness(%__MODULE__{} = a, _safe_wpruned), do: a

  defp prune_witness(%{prune_keep: nil} = a), do: a

  defp prune_witness(a) do
    case advance_wpruned(a) do
      {a, []} ->
        a

      {a, segs} ->
        write_with_meta(a, [])
        # Readers see the prune before the files go.
        :atomics.put(a.wpruned_live, 1, a.wpruned)
        Enum.each(segs, &Segments.remove(a.segs.witness, &1))
        %{a | wpruned_deleted: a.wpruned}
    end
  end

  @doc "Highest pruned witness segment (-1: none), as of now (also for a reader)."
  def witness_pruned(%__MODULE__{wpruned: w, wpruned_live: nil}), do: w
  def witness_pruned(%__MODULE__{wpruned: w, wpruned_live: ref}), do: max(w, :atomics.get(ref, 1))

  @doc """
  Whether block `hash` is archived with what connecting it needs (Core
  BLOCK_HAVE_DATA): on the active chain (already connected), or off it with
  its witness data kept.
  """
  def have_block_data?(%__MODULE__{} = a, hash) do
    case block_id(a, hash) do
      nil -> false
      id -> on_chain?(a, id) or not witness_pruned?(a, id)
    end
  end

  @doc "Subset of `hashes` whose block data is present in the archive (batched `:blockhash` lookup)."
  def have_block_data_many(%__MODULE__{}, []), do: MapSet.new()

  def have_block_data_many(%__MODULE__{kv: kv, batch: batch, flushing: flushing} = a, hashes) do
    flushing_bh = if flushing != nil, do: flushing.blockhash, else: %{}

    {in_batch, lookup} =
      Enum.reduce(hashes, {[], []}, fn h, {ib, lk} ->
        case batch.blockhash do
          %{^h => id} ->
            {[{h, id} | ib], lk}

          _ ->
            case flushing_bh do
              %{^h => id} -> {[{h, id} | ib], lk}
              _ -> {ib, [h | lk]}
            end
        end
      end)

    found =
      if lookup == [] do
        in_batch
      else
        uniq = lookup |> Enum.sort() |> Enum.dedup()

        uniq
        |> Enum.zip(KV.multi_get(kv, :blockhash, uniq))
        |> Enum.reduce(in_batch, fn
          {h, {:ok, <<id::32>>}}, acc ->
            [{h, id} | acc]

          {_h, {:ok, bad}}, _acc ->
            StorageError.raise_and_latch!(
              kv.guard,
              :archive,
              {:corrupt_blockhash, byte_size(bad)},
              "corrupt blockhash row (#{byte_size(bad)} bytes)"
            )

          {_h, :not_found}, acc ->
            acc
        end)
      end

    pruned = witness_pruned(a)

    Enum.reduce(found, MapSet.new(), fn {h, id}, acc ->
      if on_chain?(a, id) or pruned < 0 or not witness_pruned?(a, id),
        do: MapSet.put(acc, h),
        else: acc
    end)
  end

  @doc "Whether block `id`'s witness data is pruned (now)."
  def witness_pruned?(%__MODULE__{} = a, id), do: rec_pruned?(a, block_record!(a, id))

  # A block record without `:wseg` has no witness segment to lose, unless its
  # witnesses were intentionally omitted during milestone MSG_BLOCK sync.
  @doc false
  def rec_pruned?(a, rec) do
    case rec do
      %{witness_omitted: true} -> true
      %{wseg: s} -> s <= witness_pruned(a)
      _ -> false
    end
  end

  @doc false
  def sparse, do: @sparse
end
