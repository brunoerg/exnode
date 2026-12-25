defmodule Exnode.Properties.ReorgCoinModelTest do
  @moduledoc """
  Adversarial branch switching against an independent spendability model.

  Two branches from a common fork spend the SAME mature coins differently
  (double-spend pairs). The chain is switched back and forth repeatedly
  (each time the other branch is made longer), with a small commit batch so
  reorgs span committed and uncommitted blocks, with a mid-sequence kill -9
  (restart replay), and with prefetch on and off. The fork depth, the branch
  lengths, the coins each block spends, the commit batch and the moment of
  the crash are random.

  After every transition, every outpoint ever created is resolved through
  the archive and compared with a simple independent model of the selected
  branch's spendable set (outpoint => {value, script, height, coinbase}).
  This catches: inactive-branch outputs becoming spendable, spent outputs
  resurrecting, wrong occurrence resolution, disconnect not undoing spends,
  and prefetch/batch/overlay divergence.
  """
  use ExUnit.Case, async: false
  use ExUnitProperties

  alias Exnode.Archive
  alias Exnode.Chain.{Headers, State}
  alias Exnode.ChainParams
  alias Exnode.Store.KV
  alias Exnode.Test.BlockBuilder, as: BB

  @moduletag :tmp_dir
  @moduletag timeout: 600_000
  @p ChainParams.get(:regtest)
  @coin 100_000_000
  @op_true <<0x51>>
  @op_true2 <<0x51, 0x51>>

  # --- independent model -----------------------------------------------------
  # model: %{active: MapSet of {txid,vout}, info: %{op => {value, spk, height, coinbase}}}
  # Only spendable outputs are tracked (Archive.resolve never returns those).

  defp spendable?(spk), do: not (match?(<<0x6A, _::binary>>, spk) or byte_size(spk) > 10_000)

  # Per-tx, in order: a tx's inputs are spent before its outputs are created
  # (in-block chains).
  defp model_connect(model, block, height) do
    block.txs
    |> Enum.with_index()
    |> Enum.reduce(model, fn {tx, pos}, m ->
      m =
        if pos == 0 do
          m
        else
          Enum.reduce(tx.inputs, m, fn i, m ->
            %{m | active: MapSet.delete(m.active, {i.prev_hash, i.prev_index})}
          end)
        end

      tx.outputs
      |> Enum.with_index()
      |> Enum.reduce(m, fn {o, v}, m ->
        if spendable?(o.script_pubkey) do
          op = {tx.txid, v}

          %{
            m
            | active: MapSet.put(m.active, op),
              info: Map.put(m.info, op, {o.value, o.script_pubkey, height, pos == 0})
          }
        else
          m
        end
      end)
    end)
  end

  # Reverse of connect: txs in reverse order; per tx, remove its outputs,
  # then restore the outputs its inputs spent (in-block chains included).
  defp model_disconnect(model, block) do
    [coinbase | txs] = block.txs

    model =
      txs
      |> Enum.reverse()
      |> Enum.reduce(model, fn tx, m ->
        restored = for i <- tx.inputs, do: {i.prev_hash, i.prev_index}
        m = model_remove_outputs(m, tx)
        %{m | active: MapSet.union(m.active, MapSet.new(restored))}
      end)

    model_remove_outputs(model, coinbase)
  end

  defp model_remove_outputs(model, tx) do
    ops = for {_, v} <- Enum.with_index(tx.outputs), do: {tx.txid, v}
    %{model | active: MapSet.difference(model.active, MapSet.new(ops))}
  end

  defp assert_model(cs, model, all_ops, label) do
    got = State.peek_archive(cs, &Archive.resolve_many(&1, all_ops))

    for op <- all_ops do
      want =
        if MapSet.member?(model.active, op) do
          {v, spk, h, cb} = model.info[op]
          {:ok, {v, spk, h, cb}}
        else
          :missing
        end

      g = got[op]

      assert compare(want, g),
             "#{label}: #{inspect(op)} model=#{inspect(want)} archive=#{inspect(g)}"
    end
  end

  defp compare(:missing, :missing), do: true

  defp compare({:ok, {v, spk, h, cb}}, {:ok, g}),
    do: {v, spk, h, cb} == {g.value, g.script_pubkey, g.height, g.coinbase}

  defp compare(_, _), do: false

  # --- chain building --------------------------------------------------------

  # Regtest halves every 150 blocks; long branches cross the first halving.
  defp subsidy(height), do: div(50 * @coin, 2 ** div(height, 150))

  # A block spending `spends` = [{txid, vout, value}] into fresh OP_TRUE
  # outputs (splitting value), plus the coinbase. `tag` makes branches differ.
  # With >= 2 spends, the first spend's output is spent again in-block.
  defp spend_block(prev, height, spends, tag) do
    txs =
      for {{t, v, value}, k} <- Enum.with_index(spends) do
        half = div(value, 2)

        BB.tx([{t, v}], [
          {half, @op_true},
          {value - half - 1_000, @op_true2},
          {0, <<0x6A, tag, k>>}
        ])
      end

    txs =
      case txs do
        [t1 | _] when length(txs) >= 2 ->
          v0 = hd(t1.outputs).value
          [chained] = [BB.tx([{t1.txid, 0}], [{v0 - 1_000, @op_true}])]
          txs ++ [chained]

        _ ->
          txs
      end

    subsidy = subsidy(height)
    cb = BB.coinbase_with(height, subsidy, outputs: [{subsidy, @op_true}, {0, <<0x6A, tag>>}])

    BB.build(prev, [cb | txs])
  end

  # Builds `n` blocks on `prev` from `height + 1`, each spending up to 8 random
  # coins (block weight) of `pool`: a list of {txid, vout, value}, mature coins
  # plus coins created earlier in this same branch. The first block always
  # spends the head of `pool`, so two branches built from one pool conflict.
  # Returns {blocks, pool'}.
  defp branch(prev, height, n, pool, tag) do
    {blocks, {_, pool}} =
      Enum.map_reduce(1..n, {prev, pool}, fn i, {prev, pool} ->
        {spend, pool} =
          if i == 1,
            do: Enum.split(pool, Enum.random(1..8)),
            else: pool |> Enum.shuffle() |> Enum.split(Enum.random(0..8))

        b = spend_block(prev, height + i, spend, tag)

        spent_here =
          MapSet.new(for tx <- tl(b.txs), i <- tx.inputs, do: {i.prev_hash, i.prev_index})

        # Non-coinbase outputs not already spent in this block (coinbases are
        # immature within the branch), large enough to be split again.
        created =
          for tx <- tl(b.txs),
              {o, v} <- Enum.with_index(tx.outputs),
              o.value > 10_000,
              not MapSet.member?(spent_here, {tx.txid, v}) do
            {tx.txid, v, o.value}
          end

        {b, {b.header, pool ++ created}}
      end)

    {blocks, pool}
  end

  # --- the node --------------------------------------------------------------

  defp start(dir, name, opts) do
    {:ok, kv} = KV.open(Path.join(dir, "#{name}-kv"))
    {:ok, hs} = Headers.start_link(params: @p, kv: kv)

    {:ok, cs} =
      State.start_link(
        [params: @p, headers: hs, kv: kv, hot: Path.join(dir, "#{name}-hot")] ++ opts
      )

    %{kv: kv, hs: hs, cs: cs}
  end

  defp stop(node) do
    GenServer.stop(node.cs)
    GenServer.stop(node.hs)
    KV.close(node.kv)
  end

  # Submits a whole branch's headers then bodies; asserts it becomes the tip.
  defp activate(node, blocks) do
    {:ok, _} = Headers.process_headers(node.hs, Enum.map(blocks, & &1.header))
    for b <- blocks, do: {:ok, _} = State.submit_block(node.cs, b, requested: true)
    tip = State.tip(node.cs)
    assert tip.hash == List.last(blocks).header.hash, "branch did not become active"
  end

  property "repeated branch switching with double spends matches the model", %{tmp_dir: dir} do
    # Base chain: 130 empty-ish blocks (coinbases mature after 100).
    {base, _} =
      Enum.map_reduce(1..130, @p.genesis.header, fn h, prev ->
        b = BB.build(prev, [BB.coinbase(h, 50 * @coin)], time: prev.time + 1)
        {b, b.header}
      end)

    check all(
            seed <- integer(1..1_000_000),
            fork_height <- integer(110..129),
            # Small batch: reorgs span commit boundaries.
            batch <- integer(1..12),
            prefetch <- member_of([0, 4]),
            crash_after <- integer(1..5),
            max_runs: 12
          ) do
      # Drives the branch lengths and the coins spent.
      :rand.seed(:exsss, seed)
      # A fresh directory every time: a repeated draw (or a shrink step) must
      # not open the database of an earlier run.
      run = Path.join(dir, "run-#{System.unique_integer([:positive])}")
      opts = [batch_blocks: batch, prefetch_depth: prefetch, cache_bytes: 2_000]
      node = start(run, "n", opts)
      for b <- base, do: {:ok, _} = State.submit_block(node.cs, b)

      # The model tracks the selected branch's spendable set. The base chain's
      # blocks above the fork are disconnected as soon as a branch activates,
      # so the model starts at the fork.
      below_fork = Enum.take(base, fork_height)
      {model, _} = apply_branch(%{active: MapSet.new(), info: %{}}, below_fork, 1)

      # Mature coins at the first block above the fork; both branches spend
      # from this same pool.
      pool = for b <- Enum.take(base, fork_height - 99), do: {hd(b.txs).txid, 0, 50 * @coin}
      new_branch = %{blocks: [], pool: pool}

      # A, B, A, B, A: each round extends one branch past the other (at first,
      # past the base chain) and switches to it, reconnecting its archived
      # blocks. `old` is the branch being left.
      {node, _model, _ops, abandoned, active} =
        Enum.reduce(1..5, {node, model, ops_of(base), new_branch, new_branch}, fn
          round, {node, model, ops, next, old} ->
            tag = rem(round, 2)
            label = "round #{round}"
            tip = List.last(next.blocks) || List.last(below_fork)
            height = fork_height + length(next.blocks)
            to_beat = if round == 1, do: 130, else: fork_height + length(old.blocks)
            n = to_beat - height + Enum.random(1..6)

            {ext, pool} = branch(tip.header, height, n, next.pool, tag)
            next = %{blocks: next.blocks ++ ext, pool: pool}
            ops = ops ++ ops_of(ext)

            activate(node, next.blocks)
            model = switch_model(model, old.blocks, next.blocks, fork_height + 1)
            assert_model(node.cs, model, ops, label)

            node =
              if round == crash_after do
                # kill -9, restart, replay from pending.
                node = crash_and_restart(node, run, opts)
                assert State.tip(node.cs).hash == List.last(next.blocks).header.hash
                assert_model(node.cs, model, ops, label <> ", after restart")
                node
              else
                node
              end

            {node, model, ops, old, next}
        end)

      # The branches really double-spend each other.
      assert not MapSet.disjoint?(spent(abandoned.blocks), spent(active.blocks))

      # Every active block reconstructs byte-exactly, and the abandoned
      # branch's blocks are not on the chain.
      State.with_archive(node.cs, fn a ->
        for {b, h} <- Enum.with_index(below_fork ++ active.blocks, 1) do
          assert Archive.read_block(a, Archive.id_at(a, h)) == b.raw, "block #{h} bytes"
        end

        for b <- abandoned.blocks do
          id = Archive.block_id(a, b.header.hash)
          assert id == nil or not Archive.on_chain?(a, id), "abandoned branch block on chain"
        end
      end)

      stop(node)
    end
  end

  defp crash_and_restart(node, run, opts) do
    ref = Process.monitor(node.cs)
    Process.unlink(node.cs)
    Process.exit(node.cs, :kill)
    assert_receive {:DOWN, ^ref, _, _, _}, 5_000
    GenServer.stop(node.hs)
    KV.close(node.kv)
    start(run, "n", opts)
  end

  defp spent(blocks),
    do:
      MapSet.new(
        for b <- blocks, tx <- tl(b.txs), i <- tx.inputs, do: {i.prev_hash, i.prev_index}
      )

  defp ops_of(blocks),
    do: for(b <- blocks, tx <- b.txs, v <- 0..(length(tx.outputs) - 1), do: {tx.txid, v})

  # Connects a fresh branch onto the model at the fork (blocks start at `from_h`).
  defp apply_branch(model, blocks, from_h) do
    Enum.reduce(Enum.with_index(blocks, from_h), {model, from_h + length(blocks) - 1}, fn {b, h},
                                                                                          {m, _} ->
      {model_connect(m, b, h), h}
    end)
  end

  # Disconnects `old` (from its tip down to the fork), connects `new`.
  # `old` and `new` share a prefix below the fork already in the model.
  defp switch_model(model, old, new, fork_h) do
    model = Enum.reduce(Enum.reverse(old), model, fn b, m -> model_disconnect(m, b) end)
    {m, _} = apply_branch(model, new, fork_h)
    m
  end
end
