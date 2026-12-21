defmodule Exnode.Validation.Connect do
  @moduledoc """
  Non-script parts of Core v32.1 `Chainstate::ConnectBlock` (validation.cpp),
  in Core's order:

  1. BIP30 (with `IsBIP30Repeat`, the BIP34 skip and BIP34_IMPLIES_BIP30_LIMIT)
  2. per tx: `CheckTxInputs`, accumulated fees, BIP68 `SequenceLocks`, sigop
     cost, then `UpdateCoins` (later txs may spend earlier txs' outputs)
  3. coinbase value ≤ subsidy + fees

  4. scripts (`CheckInputScripts`), unless `scripts: false` (assumevalid).
     Core runs them on its parallel check queue and reports a failure only if
     everything above passed (`parallel_result.has_value() && state.IsValid()`),
     so exnode verifies all txs after step 3, in parallel. With
     `scripts: :defer` they are not run: the result carries `checks` and
     `flags` for the caller to verify (the IBD pipeline runs them while later
     blocks get their non-script checks).

  Options for the pipeline: `view: [delta]` are the coin-view effects of
  blocks connected speculatively on top of the archive (newest first), and
  `base_out` is the block's first output id when the archive has not yet
  assigned it.

  The coin view is the archive (selected chain up to the parent, through its
  overlay) plus an in-block overlay. Returns
  `{:ok, %{spent: [output_id], fees, sigops, scripts_checked, delta}}` or
  `{:error, {:consensus, reason}}`. `delta` is the block's effect on the coin
  view (`created`: unspent outputs it adds; `spent`: outpoints it spends),
  for `Archive.connect/5`.
  """
  import Bitwise

  alias Exnode.Archive
  alias Exnode.ChainParams
  alias Exnode.Chain.HeaderIndex, as: Index
  alias Exnode.Codec.Block
  alias Exnode.Consensus
  alias Exnode.Script
  alias Exnode.Validation.ScriptFlags

  @bip34_implies_bip30_limit 1_983_702

  # primitives/transaction.h CTxIn
  @seq_disable 1 <<< 31
  @seq_type 1 <<< 22
  @seq_mask 0x0000FFFF
  @seq_granularity 9

  @doc """
  `entry` is the header-index entry of the block being connected. Its
  parent must be the archive tip.
  """
  # Core: Chainstate::ConnectBlock (validation.cpp), non-script parts
  def connect_block(
        %Archive{} = a,
        %Block{} = block,
        %Index.Entry{} = entry,
        %ChainParams{} = p,
        %Index{} = idx,
        opts \\ []
      ) do
    height = entry.height
    prev = Index.prev(idx, entry)
    flags = ScriptFlags.block_flags(p, height, block.header.hash)

    base_out =
      Keyword.get_lazy(opts, :base_out, fn -> elem(Archive.base_ids(a, block.header.hash), 0) end)

    scripts? = Keyword.get(opts, :scripts, true)
    script_engine = Keyword.get(opts, :script_engine) || Exnode.ScriptEngine.default()
    view = Keyword.get(opts, :view, [])
    # Prefetched committed-state answers (Chain.Prefetch), already checked for the epoch.
    committed = Keyword.get(opts, :committed)

    # Resolve every input of the block against the archive in one batch.
    # Outputs created inside the block are found in the overlay first.
    prefetch =
      timed(:perf_resolve_us, fn ->
        ops = for tx <- tl(block.txs), i <- tx.inputs, do: {i.prev_hash, i.prev_index}
        Archive.labeled(:inputs, fn -> resolve_view(a, ops, view, committed) end)
      end)

    timed(:perf_v_ages_us, fn -> count_ages(prefetch, height) end)

    with :ok <- bip30(a, view, block, entry, prev, p, idx, committed) do
      lock_flags_csv = height >= p.csv_height
      # The block's MTP is the same for every tx (Core reads pprev->GetMedianTimePast()
      # inside EvaluateSequenceLocks per tx); computed once here.
      prev_mtp = if prev, do: Index.median_time_past(idx, prev)

      # Script jobs ({raw_tx, spent outputs} per tx) are built only when scripts
      # will run (true or :defer); with scripts: false (assumevalid) they would
      # be discarded, so they are not allocated. Every other check still runs.
      st = %{
        overlay: %{},
        spent_in_block: MapSet.new(),
        next_out: base_out,
        fees: 0,
        sigops: 0,
        spent: [],
        checks: [],
        prefetch: prefetch,
        prepare_checks: scripts? != false
      }

      # Precompute sigop flag booleans once per block instead of calling
      # Kernel.flags/0 on every transaction.
      kf = Exnode.Kernel.flags()
      sigop_flags = {(flags &&& kf.p2sh) != 0, (flags &&& kf.witness) != 0}

      result =
        timed(:perf_v_txloop_us, fn ->
          connect_txs(
            block.txs,
            0,
            a,
            st,
            entry,
            {prev, prev_mtp},
            idx,
            sigop_flags,
            lock_flags_csv
          )
        end)

      timed(:perf_v_finish_us, fn ->
        finish(result, block, height, p, scripts?, script_engine, flags, base_out)
      end)
    end
  end

  @doc """
  Milestone state-reconstruction path for an already-authenticated historical
  block. Produces the exact same `spent` (`[output_id]`), `n_outputs`, and
  `delta` (`%{created, spent, txids}`) as `connect_block/6` so the resulting
  canonical archive and overlay are byte-identical, while bypassing:

  * BIP30 pre-connect scan (actual duplicate txids are still handled in `Archive.append/5`)
  * `:spends` double-spend lookups, `:locs` lookups, and `:outputs` segment `pread`s
  * coinbase maturity, value/fee/subsidy checks, BIP68 sequence locks, sigops, and scripts

  Fails closed (`{:error, {:consensus, "bad-txns-inputs-missingorspent"}}`) if
  any input cannot be resolved to a valid existing `output_id` or attempts an
  intra-block double-spend.
  """
  def reconstruct_block(
        %Archive{} = a,
        %Block{} = block,
        %Index.Entry{} = _entry,
        %ChainParams{} = _p,
        %Index{} = _idx,
        opts \\ []
      ) do
    base_out =
      Keyword.get_lazy(opts, :base_out, fn -> elem(Archive.base_ids(a, block.header.hash), 0) end)

    view = Keyword.get(opts, :view, [])
    committed_ids = Keyword.get(opts, :committed_ids)
    compact_txs = Keyword.get(opts, :compact_txs)

    prefetch_ids =
      timed(:perf_resolve_us, fn ->
        ops =
          if is_binary(compact_txs),
            do: input_ops_from_compact(compact_txs),
            else: for(tx <- tl(block.txs), i <- tx.inputs, do: {i.prev_hash, i.prev_index})

        Archive.labeled(:milestone_ids, fn -> resolve_view_ids(a, ops, view, committed_ids) end)
      end)

    result =
      timed(:perf_v_txloop_us, fn ->
        if is_binary(compact_txs) do
          reconstruct_compact_txs(compact_txs, base_out, prefetch_ids)
        else
          reconstruct_block_txs(block.txs, base_out, prefetch_ids)
        end
      end)

    with {:ok, local, ext_spent, spent, next_out, txids} <- result do
      {:ok,
       %{
         spent: Enum.reverse(spent),
         fees: nil,
         sigops: nil,
         scripts_checked: false,
         checks: nil,
         flags: nil,
         n_outputs: next_out - base_out,
         validation_mode: :milestone,
         delta: %{
           id_only: true,
           created: local,
           spent: ext_spent,
           txids: txids
         }
       }}
    end
  end

  defp reconstruct_block_txs([cb | rest], base_out, prefetch_ids) do
    {local, ext_spent} = mark_coinbase_inputs_local(cb.inputs, %{}, [])
    {local, next_out} = add_output_ids(cb.outputs, 0, cb.txid, local, base_out)
    txids = %{cb.txid => true}
    reconstruct_txs(rest, local, ext_spent, [], next_out, txids, prefetch_ids)
  end

  defp mark_coinbase_inputs_local([], local, ext_spent), do: {local, ext_spent}

  defp mark_coinbase_inputs_local([i | rest], local, ext_spent) do
    key = {i.prev_hash, i.prev_index}
    mark_coinbase_inputs_local(rest, Map.put(local, key, :spent), [key | ext_spent])
  end

  defp reconstruct_txs([], local, ext_spent, spent, next_out, txids, _prefetch_ids),
    do: {:ok, local, ext_spent, spent, next_out, txids}

  defp reconstruct_txs([tx | rest], local, ext_spent, spent, next_out, txids, prefetch_ids) do
    case consume_tx_inputs_local(tx.inputs, local, ext_spent, spent, prefetch_ids) do
      {:ok, local, ext_spent, spent} ->
        {local, next_out} = add_output_ids(tx.outputs, 0, tx.txid, local, next_out)

        reconstruct_txs(
          rest,
          local,
          ext_spent,
          spent,
          next_out,
          Map.put(txids, tx.txid, true),
          prefetch_ids
        )

      {:error, _} = err ->
        err
    end
  end

  defp consume_tx_inputs_local([], local, ext_spent, spent, _prefetch_ids),
    do: {:ok, local, ext_spent, spent}

  defp consume_tx_inputs_local([i | rest], local, ext_spent, spent, prefetch_ids) do
    key = {i.prev_hash, i.prev_index}

    case local do
      %{^key => :spent} ->
        {:error, {:consensus, "bad-txns-inputs-missingorspent"}}

      %{^key => id} ->
        # Intra-block spend: mark spent locally; only mask in overlay if an
        # earlier block also held this outpoint (synthetic BIP30 repeat).
        ext_spent =
          if is_integer(Map.get(prefetch_ids, key)), do: [key | ext_spent], else: ext_spent

        consume_tx_inputs_local(
          rest,
          %{local | key => :spent},
          ext_spent,
          [id | spent],
          prefetch_ids
        )

      _ ->
        case Map.get(prefetch_ids, key) do
          id when is_integer(id) ->
            consume_tx_inputs_local(
              rest,
              Map.put(local, key, :spent),
              [key | ext_spent],
              [id | spent],
              prefetch_ids
            )

          _ ->
            {:error, {:consensus, "bad-txns-inputs-missingorspent"}}
        end
    end
  end

  defp add_output_ids([], _vout, _txid, local, id), do: {local, id}

  defp add_output_ids([o | rest], vout, txid, local, id) do
    local =
      if Script.unspendable?(o.script_pubkey) do
        local
      else
        Map.put(local, {txid, vout}, id)
      end

    add_output_ids(rest, vout + 1, txid, local, id + 1)
  end

  defp reconstruct_compact_txs(
         <<cb_txid::binary-size(32), cb_nin::32, cb_nout::32, cb_nunsp::32, rest::binary>>,
         base_out,
         prefetch_ids
       ) do
    in_bytes = cb_nin * 36
    unsp_bytes = cb_nunsp * 4

    <<cb_ins::binary-size(in_bytes), cb_unsp::binary-size(unsp_bytes), txs_rest::binary>> = rest

    {local, ext_spent} = mark_compact_cb_inputs(cb_ins, %{}, [])
    {local, next_out} = add_compact_outputs(cb_txid, 0, cb_nout, cb_unsp, local, base_out)
    txids = %{cb_txid => true}
    reconstruct_compact_loop(txs_rest, local, ext_spent, [], next_out, txids, prefetch_ids)
  end

  defp mark_compact_cb_inputs(<<>>, local, ext_spent), do: {local, ext_spent}

  defp mark_compact_cb_inputs(
         <<prev_hash::binary-size(32), prev_index::32, rest::binary>>,
         local,
         ext_spent
       ) do
    key = {prev_hash, prev_index}
    mark_compact_cb_inputs(rest, Map.put(local, key, :spent), [key | ext_spent])
  end

  defp reconstruct_compact_loop(<<>>, local, ext_spent, spent, next_out, txids, _prefetch_ids),
    do: {:ok, local, ext_spent, spent, next_out, txids}

  defp reconstruct_compact_loop(
         <<txid::binary-size(32), nin::32, nout::32, nunsp::32, rest::binary>>,
         local,
         ext_spent,
         spent,
         next_out,
         txids,
         prefetch_ids
       ) do
    in_bytes = nin * 36
    unsp_bytes = nunsp * 4
    <<ins_bin::binary-size(in_bytes), unsp_bin::binary-size(unsp_bytes), txs_rest::binary>> = rest

    case consume_compact_inputs(ins_bin, local, ext_spent, spent, prefetch_ids) do
      {:ok, local, ext_spent, spent} ->
        {local, next_out} = add_compact_outputs(txid, 0, nout, unsp_bin, local, next_out)

        reconstruct_compact_loop(
          txs_rest,
          local,
          ext_spent,
          spent,
          next_out,
          Map.put(txids, txid, true),
          prefetch_ids
        )

      {:error, _} = err ->
        err
    end
  end

  defp consume_compact_inputs(<<>>, local, ext_spent, spent, _prefetch_ids),
    do: {:ok, local, ext_spent, spent}

  defp consume_compact_inputs(
         <<prev_hash::binary-size(32), prev_index::32, rest::binary>>,
         local,
         ext_spent,
         spent,
         prefetch_ids
       ) do
    key = {prev_hash, prev_index}

    case local do
      %{^key => :spent} ->
        {:error, {:consensus, "bad-txns-inputs-missingorspent"}}

      %{^key => id} ->
        ext_spent =
          if is_integer(Map.get(prefetch_ids, key)), do: [key | ext_spent], else: ext_spent

        consume_compact_inputs(
          rest,
          %{local | key => :spent},
          ext_spent,
          [id | spent],
          prefetch_ids
        )

      _ ->
        case Map.get(prefetch_ids, key) do
          id when is_integer(id) ->
            consume_compact_inputs(
              rest,
              Map.put(local, key, :spent),
              [key | ext_spent],
              [id | spent],
              prefetch_ids
            )

          _ ->
            {:error, {:consensus, "bad-txns-inputs-missingorspent"}}
        end
    end
  end

  # Fast path when a tx has zero unspendable outputs (95%+ of all Bitcoin txs).
  defp add_compact_outputs(_txid, vout, nout, <<>>, local, id) when vout == nout,
    do: {local, id}

  defp add_compact_outputs(txid, vout, nout, <<>>, local, id) do
    add_compact_outputs(txid, vout + 1, nout, <<>>, Map.put(local, {txid, vout}, id), id + 1)
  end

  defp add_compact_outputs(
         txid,
         vout,
         nout,
         <<skip_vout::32, rest_unsp::binary>> = unsp,
         local,
         id
       ) do
    if vout == skip_vout do
      add_compact_outputs(txid, vout + 1, nout, rest_unsp, local, id + 1)
    else
      add_compact_outputs(txid, vout + 1, nout, unsp, Map.put(local, {txid, vout}, id), id + 1)
    end
  end

  # The block-level checks after the per-tx loop, and the result.
  defp finish(result, block, height, p, scripts?, script_engine, flags, base_out) do
    with {:ok, st} <- result do
      reward = st.fees + subsidy(height, p)
      value_out = Enum.reduce(hd(block.txs).outputs, 0, &(&2 + &1.value))

      cond do
        value_out > reward ->
          {:error, {:consensus, "bad-cb-amount"}}

        scripts? == true and
            timed(:perf_scripts_us, fn ->
              Exnode.Validation.Scripts.verify_all(st.checks, flags, script_engine)
            end) != :ok ->
          {:error, {:consensus, "block-script-verify-flag-failed"}}

        true ->
          {:ok,
           %{
             spent: Enum.reverse(st.spent),
             fees: st.fees,
             sigops: st.sigops,
             scripts_checked: scripts? != false,
             checks: if(scripts? == :defer, do: st.checks, else: nil),
             flags: flags,
             n_outputs: st.next_out - base_out,
             validation_mode: :full,
             delta: %{
               created: st.overlay,
               spent: st.spent_in_block,
               txids: MapSet.new(block.txs, & &1.txid)
             }
           }}
      end
    end
  end

  defp connect_txs([], _pos, _a, st, _entry, _prev, _idx, _sigop_flags, _csv), do: {:ok, st}

  defp connect_txs([tx | rest], pos, a, st, entry, prev_info, idx, sigop_flags, csv) do
    case connect_tx(a, tx, pos, st, entry, prev_info, idx, sigop_flags, csv) do
      {:ok, st} -> connect_txs(rest, pos + 1, a, st, entry, prev_info, idx, sigop_flags, csv)
      {:error, _} = e -> e
    end
  end

  defp connect_tx(a, tx, pos, st, entry, {prev, prev_mtp}, idx, {p2sh?, witness?}, csv) do
    coinbase = pos == 0

    with {:ok, coins} <- if(coinbase, do: {:ok, []}, else: have_inputs(a, tx, st)),
         {:ok, fee} <- if(coinbase, do: {:ok, 0}, else: check_tx_inputs(tx, coins, entry.height)),
         fees = st.fees + fee,
         :ok <-
           if(Consensus.money_range?(fees),
             do: :ok,
             else: {:error, {:consensus, "bad-txns-accumulated-fee-outofrange"}}
           ),
         :ok <-
           if(coinbase or sequence_locks?(tx, coins, csv, entry, prev, idx, prev_mtp),
             do: :ok,
             else: {:error, {:consensus, "bad-txns-nonfinal"}}
           ),
         sigops = st.sigops + sigop_cost_flags(tx, coins, p2sh?, witness?, coinbase),
         :ok <-
           if(sigops > Consensus.max_block_sigops_cost(),
             do: {:error, {:consensus, "bad-blk-sigops"}},
             else: :ok
           ) do
      checks =
        if coinbase or not st.prepare_checks,
          do: st.checks,
          else: [{tx.raw, Enum.map(coins, &{&1.script_pubkey, &1.value})} | st.checks]

      {:ok,
       update_coins(tx, coins, coinbase, entry.height, %{
         st
         | fees: fees,
           sigops: sigops,
           checks: checks
       })}
    end
  end

  @doc """
  Time spent in `connect_block/6` in this process since the last call, in
  µs (the perf log's validation split): `txloop` (the per-tx loop), `ages`
  (the prevout age histogram) and `finish` (the coinbase amount check and
  the result).
  """
  def take_split do
    for {k, key} <- [
          txloop: :perf_v_txloop_us,
          ages: :perf_v_ages_us,
          finish: :perf_v_finish_us
        ],
        into: %{},
        do: {k, Process.delete(key) || 0}
  end

  # --- view ------------------------------------------------------------------

  # Core: CCoinsViewCache::HaveInputs + AccessCoin.
  @doc false
  def have_inputs(a, tx, st) do
    tx.inputs
    |> Enum.reduce_while([], fn i, acc ->
      key = {i.prev_hash, i.prev_index}

      coin =
        cond do
          MapSet.member?(st.spent_in_block, key) -> nil
          Map.has_key?(st.overlay, key) -> st.overlay[key]
          true -> archive_coin(a, i, st.prefetch)
        end

      if coin, do: {:cont, [coin | acc]}, else: {:halt, :missing}
    end)
    |> case do
      :missing -> {:error, {:consensus, "bad-txns-inputs-missingorspent"}}
      coins -> {:ok, Enum.reverse(coins)}
    end
  end

  defp timed(key, f) do
    t = System.monotonic_time(:microsecond)
    r = f.()
    Process.put(key, (Process.get(key) || 0) + System.monotonic_time(:microsecond) - t)
    r
  end

  defp archive_coin(_a, i, prefetch) do
    case Map.fetch!(prefetch, {i.prev_hash, i.prev_index}) do
      {:ok, c} -> c
      :missing -> nil
    end
  end

  # Core: UpdateCoins / AddCoins. Unspendable outputs are never added.
  @doc false
  def update_coins(tx, coins, coinbase, height, st) do
    {ov, spent_in_block, spent} =
      if coinbase do
        # Coinbase has one dummy input; preserve exact spent_in_block behavior.
        {ov, sib} = mark_coinbase_inputs(tx.inputs, st.overlay, st.spent_in_block)
        {ov, sib, st.spent}
      else
        consume_inputs(tx.inputs, coins, st.overlay, st.spent_in_block, st.spent)
      end

    {overlay, next} =
      add_outputs(tx.outputs, 0, tx.txid, height, coinbase, ov, st.next_out)

    %{
      st
      | overlay: overlay,
        next_out: next,
        spent_in_block: spent_in_block,
        spent: spent
    }
  end

  defp mark_coinbase_inputs([], ov, sib), do: {ov, sib}

  defp mark_coinbase_inputs([i | rest], ov, sib) do
    key = {i.prev_hash, i.prev_index}
    mark_coinbase_inputs(rest, Map.delete(ov, key), MapSet.put(sib, key))
  end

  defp consume_inputs([], [], ov, sib, spent), do: {ov, sib, spent}

  defp consume_inputs([i | irest], [c | crest], ov, sib, spent) do
    key = {i.prev_hash, i.prev_index}
    consume_inputs(irest, crest, Map.delete(ov, key), MapSet.put(sib, key), [c.output_id | spent])
  end

  defp add_outputs([], _vout, _txid, _height, _coinbase, ov, id), do: {ov, id}

  defp add_outputs([o | rest], vout, txid, height, coinbase, ov, id) do
    ov =
      if Script.unspendable?(o.script_pubkey) do
        ov
      else
        Map.put(ov, {txid, vout}, %{
          output_id: id,
          value: o.value,
          script_pubkey: o.script_pubkey,
          height: height,
          coinbase: coinbase
        })
      end

    add_outputs(rest, vout + 1, txid, height, coinbase, ov, id + 1)
  end

  # --- rules -----------------------------------------------------------------

  # Core: Consensus::CheckTxInputs (consensus/tx_verify.cpp), after HaveInputs.
  @doc false
  def check_tx_inputs(tx, coins, spend_height) do
    Enum.reduce_while(coins, {:ok, 0}, fn c, {:ok, in_sum} ->
      in_sum = in_sum + c.value

      cond do
        c.coinbase and spend_height - c.height < Consensus.coinbase_maturity() ->
          {:halt, {:error, {:consensus, "bad-txns-premature-spend-of-coinbase"}}}

        not Consensus.money_range?(c.value) or not Consensus.money_range?(in_sum) ->
          {:halt, {:error, {:consensus, "bad-txns-inputvalues-outofrange"}}}

        true ->
          {:cont, {:ok, in_sum}}
      end
    end)
    |> case do
      {:ok, value_in} ->
        value_out = Enum.reduce(tx.outputs, 0, &(&2 + &1.value))
        fee = value_in - value_out

        cond do
          value_in < value_out -> {:error, {:consensus, "bad-txns-in-belowout"}}
          not Consensus.money_range?(fee) -> {:error, {:consensus, "bad-txns-fee-outofrange"}}
          true -> {:ok, fee}
        end

      err ->
        err
    end
  end

  # Core: SequenceLocks = EvaluateSequenceLocks(block, CalculateSequenceLocks(...))
  @doc false
  # `block_mtp`, if given, is `median_time_past(prev)`, precomputed by the caller.
  def sequence_locks?(tx, coins, csv, entry, prev, idx, block_mtp \\ nil) do
    {min_height, min_time} =
      if tx.version >= 2 and csv do
        calc_sequence_locks(tx.inputs, coins, entry, idx, -1, -1)
      else
        {-1, -1}
      end

    # Core EvaluateSequenceLocks: `lockPair.first >= block.nHeight ||
    # lockPair.second >= nBlockTime`. With no relative lock (both -1) that is
    # false for any height >= 0 and MTP >= 0, so the MTP need not be read.
    if min_height == -1 and min_time == -1 do
      true
    else
      block_time = block_mtp || Index.median_time_past(idx, prev)
      not (min_height >= entry.height or min_time >= block_time)
    end
  end

  defp calc_sequence_locks([], [], _entry, _idx, mh, mt), do: {mh, mt}

  defp calc_sequence_locks([i | irest], [c | crest], entry, idx, mh, mt) do
    seq = i.sequence

    cond do
      (seq &&& @seq_disable) != 0 ->
        calc_sequence_locks(irest, crest, entry, idx, mh, mt)

      (seq &&& @seq_type) != 0 ->
        anc = Index.ancestor(idx, entry, max(c.height - 1, 0))
        coin_time = Index.median_time_past(idx, anc)
        mt = max(mt, coin_time + ((seq &&& @seq_mask) <<< @seq_granularity) - 1)
        calc_sequence_locks(irest, crest, entry, idx, mh, mt)

      true ->
        mh = max(mh, c.height + (seq &&& @seq_mask) - 1)
        calc_sequence_locks(irest, crest, entry, idx, mh, mt)
    end
  end

  # Core: GetTransactionSigOpCost (consensus/tx_verify.cpp)
  @doc false
  def sigop_cost(tx, coins, flags, coinbase) do
    if coinbase do
      Exnode.Validation.Block.legacy_sigop_count(tx) * 4
    else
      kf = Exnode.Kernel.flags()
      sigop_cost_flags(tx, coins, (flags &&& kf.p2sh) != 0, (flags &&& kf.witness) != 0, false)
    end
  end

  defp sigop_cost_flags(tx, _coins, _p2sh?, _witness?, true),
    do: Exnode.Validation.Block.legacy_sigop_count(tx) * 4

  defp sigop_cost_flags(tx, coins, p2sh?, witness?, false) do
    legacy = Exnode.Validation.Block.legacy_sigop_count(tx) * 4
    extra = input_sigop_cost(tx.inputs, coins, p2sh?, witness?, 0)
    legacy + extra
  end

  defp input_sigop_cost([], [], _p2sh?, _witness?, acc), do: acc

  defp input_sigop_cost([i | irest], [c | crest], p2sh?, witness?, acc) do
    spk = c.script_pubkey

    acc =
      if p2sh? and Script.p2sh?(spk),
        do: acc + Script.p2sh_sigop_count(spk, i.script_sig) * 4,
        else: acc

    acc =
      if witness?,
        do: acc + Script.witness_sigops(i.script_sig, spk, i.witness, true),
        else: acc

    input_sigop_cost(irest, crest, p2sh?, witness?, acc)
  end

  @doc """
  `Archive.resolve_many/2` seen through speculative deltas (newest first):
  an outpoint created by a delta is that coin; one spent by it, or of a txid
  it contains, is missing; otherwise the archive answers. `committed`:
  prefetched committed-state answers (see `Archive.resolve_many/3`).
  """
  def resolve_view(a, ops, deltas, committed \\ nil)
  def resolve_view(a, ops, [], committed), do: Archive.resolve_many(a, ops, committed)

  def resolve_view(a, ops, deltas, committed) do
    {known, rest} =
      ops
      |> Enum.uniq()
      |> Enum.reduce({%{}, []}, fn op, {k, r} ->
        case view_lookup(deltas, op) do
          :unknown -> {k, [op | r]}
          v -> {Map.put(k, op, v), r}
        end
      end)

    Archive.count_labeled(:view, map_size(known))
    Map.merge(known, Archive.resolve_many(a, rest, committed))
  end

  @doc false
  def resolve_view_ids(a, ops, deltas, committed_ids \\ nil)

  def resolve_view_ids(a, ops, [], committed_ids),
    do: Archive.resolve_output_ids(a, ops, committed_ids)

  def resolve_view_ids(a, ops, deltas, committed_ids) do
    {known, rest} =
      Enum.reduce(ops, {%{}, []}, fn op, {k, r} ->
        if is_map_key(k, op) do
          {k, r}
        else
          case view_lookup_id(deltas, op) do
            :unknown -> {k, [op | r]}
            v -> {Map.put(k, op, v), r}
          end
        end
      end)

    Archive.count_labeled(:view, map_size(known))

    case rest do
      [] -> known
      _ -> Map.merge(known, Archive.resolve_output_ids(a, rest, committed_ids))
    end
  end

  defp view_lookup_id([], _op), do: :unknown

  defp view_lookup_id([%{id_only: true, created: local, txids: txids} | ds], {txid, _} = op) do
    case local do
      %{^op => :spent} -> :missing
      %{^op => id} -> id
      _ -> if is_map_key(txids, txid), do: :missing, else: view_lookup_id(ds, op)
    end
  end

  defp view_lookup_id([d | ds], {txid, _} = op) do
    case d.created do
      %{^op => %{output_id: id}} ->
        id

      _ ->
        cond do
          MapSet.member?(d.spent, op) -> :missing
          MapSet.member?(d.txids, txid) -> :missing
          true -> view_lookup_id(ds, op)
        end
    end
  end

  defp view_lookup([], _op), do: :unknown

  defp view_lookup([%{id_only: true} | _], _op),
    do: raise(ArgumentError, "id_only delta cannot be queried in full validation mode")

  defp view_lookup([d | ds], {txid, _} = op) do
    case d.created do
      %{^op => coin} ->
        {:ok, coin}

      _ ->
        cond do
          MapSet.member?(d.spent, op) -> :missing
          MapSet.member?(d.txids, txid) -> :missing
          true -> view_lookup(ds, op)
        end
    end
  end

  # Core: BIP30 block in ConnectBlock.
  @doc false
  def bip30(a, view, block, entry, prev, p, idx, committed) do
    stat_timed(:perf_bip30_us, fn ->
      case bip30_ops(block, entry, prev, p, idx) do
        [] ->
          :ok

        ops ->
          stat(:bip30_blocks, 1)
          stat(:bip30_ops, length(ops))

          overwrite =
            Archive.labeled(:bip30, fn -> resolve_view(a, ops, view, committed) end)
            |> Enum.any?(fn {_, r} -> r != :missing end)

          if overwrite, do: {:error, {:consensus, "bad-txns-BIP30"}}, else: :ok
      end
    end)
  end

  # --- attribution (per block, never per input) --------------------------------

  @age_buckets [
    {1, :age_le_1},
    {10, :age_le_10},
    {100, :age_le_100},
    {1_000, :age_le_1k},
    {10_000, :age_le_10k}
  ]
  @stat_keys [:perf_bip30_us, :bip30_blocks, :bip30_ops, :inputs_missing, :age_gt_10k] ++
               Enum.map(@age_buckets, &elem(&1, 1))

  @doc false
  # Input answers of one block by prevout age (spending height - coin
  # height): `:missing` answers are counted apart (spends of the block's
  # own outputs, which have no external answer, or missing inputs).
  def count_ages(answers, height) do
    counts =
      Enum.reduce(answers, %{}, fn
        {_, {:ok, c}}, acc ->
          k = age_bucket(height - c.height)
          Map.update(acc, k, 1, &(&1 + 1))

        {_, :missing}, acc ->
          Map.update(acc, :inputs_missing, 1, &(&1 + 1))
      end)

    Enum.each(counts, fn {k, n} -> stat(k, n) end)
  end

  defp age_bucket(age) when age <= 1, do: :age_le_1
  defp age_bucket(age) when age <= 10, do: :age_le_10
  defp age_bucket(age) when age <= 100, do: :age_le_100
  defp age_bucket(age) when age <= 1_000, do: :age_le_1k
  defp age_bucket(age) when age <= 10_000, do: :age_le_10k
  defp age_bucket(_age), do: :age_gt_10k

  @doc """
  Takes (and resets) this process's population counters: `perf_bip30_us`
  (BIP30 decision: ancestor, lookups), `bip30_blocks`, `bip30_ops`
  (outpoints looked up), `inputs_missing` and the input-answer prevout age
  histogram `age_le_1` .. `age_gt_10k`.
  """
  def take_stats, do: Map.new(@stat_keys, &{&1, Process.delete({__MODULE__, &1}) || 0})

  defp stat(k, n), do: Process.put({__MODULE__, k}, (Process.get({__MODULE__, k}) || 0) + n)

  defp stat_timed(k, f) do
    t = System.monotonic_time(:microsecond)
    r = f.()
    stat(k, System.monotonic_time(:microsecond) - t)
    r
  end

  @doc """
  The outpoints Core's BIP30 check looks up for `block` (every output of
  every tx), or `[]` where Core does not enforce it (`fEnforceBIP30` false
  and below `BIP34_IMPLIES_BIP30_LIMIT`). A block without outputs also
  gives `[]`, which passes as in Core.
  """
  # Core: ConnectBlock, fEnforceBIP30 / BIP34_IMPLIES_BIP30_LIMIT (validation.cpp)
  def bip30_ops(block, entry, prev, p, idx) do
    # Core: IsBIP30Repeat (height and hash; only matches on mainnet)
    repeat = Consensus.bip30_repeat?(entry.height, block.header.hash)

    bip34_anc = if prev, do: Index.ancestor(idx, prev, p.bip34_height), else: nil
    enforce = not repeat and not (bip34_anc != nil and bip34_anc.hash == p.bip34_hash)

    if enforce or entry.height >= @bip34_implies_bip30_limit,
      do: for(tx <- block.txs, o <- 0..(length(tx.outputs) - 1)//1, do: {tx.txid, o}),
      else: []
  end

  @doc """
  True when BIP34 is active on the pinned chain below `@bip34_implies_bip30_limit`
  and `entry` is not one of the two historical BIP30 repeats: a consensus-valid
  block at this height cannot duplicate any earlier on-chain txid.
  """
  def bip34_unique_txids?(entry, prev, p, idx) do
    repeat = Consensus.bip30_repeat?(entry.height, entry.hash)
    bip34_anc = if prev, do: Index.ancestor(idx, prev, p.bip34_height), else: nil

    not repeat and
      bip34_anc != nil and bip34_anc.hash == p.bip34_hash and
      entry.height < @bip34_implies_bip30_limit
  end

  @doc "Input-only outpoints for milestone state reconstruction (no BIP30 scan)."
  def input_ops(%Block{txs: [_cb | rest]}),
    do: for(tx <- rest, i <- tx.inputs, do: {i.prev_hash, i.prev_index})

  def input_ops(_), do: []

  @doc false
  def input_ops_from_compact(
        <<_cb_txid::binary-size(32), cb_nin::32, _cb_nout::32, cb_nunsp::32, rest::binary>>
      ) do
    skip = cb_nin * 36 + cb_nunsp * 4
    <<_::binary-size(skip), txs_rest::binary>> = rest
    extract_compact_ops(txs_rest, [])
  end

  def input_ops_from_compact(_), do: []

  defp extract_compact_ops(<<>>, acc), do: Enum.reverse(acc)

  defp extract_compact_ops(
         <<_txid::binary-size(32), nin::32, _nout::32, nunsp::32, rest::binary>>,
         acc
       ) do
    in_bytes = nin * 36
    unsp_bytes = nunsp * 4
    <<ins_bin::binary-size(in_bytes), _::binary-size(unsp_bytes), txs_rest::binary>> = rest
    extract_compact_ops(txs_rest, extract_tx_ops(ins_bin, acc))
  end

  defp extract_tx_ops(<<>>, acc), do: acc

  defp extract_tx_ops(<<h::binary-size(32), v::32, rest::binary>>, acc),
    do: extract_tx_ops(rest, [{h, v} | acc])

  @doc false
  def txids_from_shapes(bin), do: extract_shape_txids(bin, [])

  defp extract_shape_txids(<<>>, acc), do: Enum.reverse(acc)

  defp extract_shape_txids(<<txid::binary-size(32), _::64, rest::binary>>, acc),
    do: extract_shape_txids(rest, [txid | acc])

  @doc "Every outpoint `connect_block/6` looks up for `block`: its inputs, then the BIP30 outputs."
  def lookup_ops(block, entry, prev, p, idx) do
    for(tx <- tl(block.txs), i <- tx.inputs, do: {i.prev_hash, i.prev_index}) ++
      bip30_ops(block, entry, prev, p, idx)
  end

  @doc "Core `GetBlockSubsidy(nHeight, params)`."
  # Core: GetBlockSubsidy (validation.cpp)
  def subsidy(height, %ChainParams{subsidy_halving_interval: interval}) do
    halvings = div(height, interval)
    if halvings >= 64, do: 0, else: (50 * Consensus.coin()) >>> halvings
  end
end
