defmodule Exnode.Lab.Random do
  @moduledoc """
  Random scenarios: a program is a list of steps, plain data that StreamData
  generates and shrinks (`program/1`), run on a net of any kinds of nodes
  (`run/3`). Every program makes sense: a step picks nodes, coins and txs by
  number, modulo what there is.

      {:mine, node, count, txs}    blocks on the node's tip; `txs` (a bit mask)
                                   says which of the known txs go into the first
      {:fork, node, depth, more, txs}  a branch from `depth` blocks below, `more`
                                   blocks longer than the node's (or shorter)
      {:tx, node, coin, fee}       a tx spending a coin, spent already or not;
                                   counted from the newest if negative
      {:connect, node, node}       {:disconnect, node, node}
      {:advance, seconds}          virtual time only
      {:restart, node}             in order; an OS process of exnode is killed

  Blocks come from a scripted peer of the node. What has to hold:
    * after each step every node is on a chain that was given to one of them, of
      at least the height it had (blocks all have the same work)
    * then, too, its mempool holds only txs the next block could, and no tx it
      had is gone that could still be mined (on virtual time only)
    * in the end, with all nodes connected, they reach the greatest height; one
      more block, with all of the first node's mempool, is valid for each; then
      each has the unspent outputs of an independent model of that chain, and a
      mempool of txs that could be mined next

  A failure shows the shrunk program. It can be given to `run/3` as it is.
  """
  use ExUnitProperties
  import ExUnit.Assertions
  import Exnode.Lab

  alias Exnode.Crypto.Hash
  alias Exnode.Lab.Chain
  alias Exnode.Test.Coins

  # Of the coinbases, those of the first blocks can be spent at once and by any
  # fork, those of the last ones only some blocks later.
  @base 112
  @max_depth 6
  @coinbases 16
  @maturity 100

  # --- Programs ----------------------------------------------------------------

  @doc "A generator of programs. `max_length:` steps at most."
  def program(opts \\ []) do
    # Of any length from the first run on: by itself StreamData starts with
    # lists of one, and a property of a few runs never gets to long ones.
    step() |> list_of(min_length: 1, max_length: opts[:max_length] || 30) |> resize(40)
  end

  defp step do
    node = integer(0..2)
    # Mostly all of them: then a reorg moves txs.
    txs = frequency([{3, constant(255)}, {1, integer(0..255)}])
    # Of the newest txs, for chains of them, or any.
    coin = one_of([integer(-6..-1), integer(0..40)])

    frequency([
      {4, tuple({constant(:mine), node, integer(1..3), txs})},
      {4, tuple({constant(:fork), node, integer(1..@max_depth), integer(-1..3), txs})},
      {8, tuple({constant(:tx), node, coin, integer(0..5)})},
      {4, tuple({constant(:connect), node, node})},
      {2, tuple({constant(:disconnect), node, node})},
      {3, tuple({constant(:advance), integer(1..20)})},
      {1, tuple({constant(:restart), node})}
    ])
  end

  # --- Running one -------------------------------------------------------------

  @doc """
  Runs `program` on nodes of `kinds` (e.g. `[:exnode, :exnode, :core]`). `ctx`
  is the test's context. The timeline of a failure is `timeline.log` in its
  `tmp_dir`; of the runs of a property, that of the last failing one is kept,
  which is the shrunk one.
  """
  def run(ctx, kinds, program) do
    dir = Path.join(ctx.tmp_dir, "run#{System.unique_integer([:positive])}")
    File.mkdir_p!(dir)
    labels = Enum.take([:a, :b, :c, :d], length(kinds))
    opts = [nodes: Enum.zip(labels, kinds), quiet: true]

    try do
      Exnode.Lab.run(%{ctx | tmp_dir: dir}, opts, &play(&1, labels, program))
    rescue
      error ->
        kept = Path.join(ctx.tmp_dir, "timeline.log")
        File.cp(Path.join(dir, "timeline.log"), kept)

        message =
          Exception.message(error) <>
            "\nprogram: #{inspect(program, limit: :infinity)}\ntimeline: #{kept}"

        reraise ExUnit.AssertionError, [message: message], __STACKTRACE__
    after
      File.rm_rf!(dir)
    end

    :ok
  end

  defp play(net, labels, program) do
    base = Chain.mine(Chain.recent(), @base)

    st = %{
      net: net,
      labels: labels,
      base: base,
      chains: %{tip_hash(base) => base},
      # The highest chain each node was given.
      best: Map.new(labels, &{&1, base}),
      heights: Map.new(labels, &{&1, 0}),
      miners: %{},
      # In the order they were made: parents first.
      txs: [],
      # The txs each node had after the last step, in its chain or its mempool.
      had: Map.new(labels, &{&1, []}),
      links: MapSet.new(),
      seq: 0
    }

    st = Enum.reduce(labels, st, &new_miner(&2, &1))
    await_tip(net, Enum.map(labels, &net[&1]), base)

    program
    |> Enum.reduce(st, fn step, st ->
      step |> step(%{st | seq: st.seq + 1}) |> check_tips() |> check_mempools()
    end)
    |> converge()
  end

  defp step({:mine, n, count, txs}, st), do: mine(st, label(st, n), 0, count, txs)

  defp step({:fork, n, depth, more, txs}, st),
    do: mine(st, label(st, n), depth, max(depth + more, 1), txs)

  defp step({:tx, n, coin, fee}, st) do
    coins =
      for(height <- 1..@coinbases, do: Chain.coin(st.base, height)) ++
        for tx <- st.txs, vout <- 0..1, do: Coins.coin(tx, vout)

    {_, _, value} = coin = Enum.at(coins, rem(coin, length(coins)))
    half = div(value, 2)
    fee = 1_000 + fee * 1_000
    tx = Coins.tx([coin], [{half, Coins.p2wsh()}, {value - half - fee, Coins.p2wsh()}])

    # Whether it is accepted depends on the node's chain and mempool.
    case rpc(st.net[label(st, n)], "sendrawtransaction", [raw_hex(tx)]) do
      {:ok, _} -> :ok
      {:error, code, _} when code in [-25, -26, -27] -> :ok
      other -> flunk("sendrawtransaction: #{inspect(other)}")
    end

    if Enum.any?(st.txs, &(&1.txid == tx.txid)), do: st, else: %{st | txs: st.txs ++ [tx]}
  end

  defp step({:connect, n, m}, st), do: link(st, label(st, n), label(st, m))

  defp step({:disconnect, n, m}, st) do
    {a, b} = {label(st, n), label(st, m)}

    case Enum.find([{a, b}, {b, a}], &(&1 in st.links)) do
      nil ->
        st

      {from, to} = link ->
        disconnect(st.net[from], st.net[to])
        %{st | links: MapSet.delete(st.links, link)}
    end
  end

  defp step({:advance, seconds}, st) do
    if not st.net.real_time, do: advance(st.net, seconds: seconds)
    st
  end

  defp step({:restart, n}, st) do
    label = label(st, n)

    {net, had} =
      case st.net[label] do
        %{kind: :exnode_os} = node ->
          kill(node)
          restore(node)
          start(node)
          {st.net, []}

        _ ->
          {restart(st.net, label), st.had[label]}
      end

    links = MapSet.reject(st.links, fn {from, to} -> label in [from, to] end)
    # Killed, it may have lost its last blocks, which the new peer has, and it
    # lost its mempool.
    st = %{st | net: net, links: links, had: Map.put(st.had, label, had)}
    new_miner(%{st | heights: Map.put(st.heights, label, 0)}, label)
  end

  defp label(st, n), do: Enum.at(st.labels, rem(n, length(st.labels)))

  defp new_miner(st, label) do
    miner = peer(st.net[label], name: "miner-#{label}-#{st.seq}", chain: st.best[label])
    %{st | miners: Map.put(st.miners, label, miner)}
  end

  defp link(st, a, a), do: st

  defp link(st, a, b) do
    if {a, b} in st.links or {b, a} in st.links do
      st
    else
      connect(st.net[a], st.net[b])
      %{st | links: MapSet.put(st.links, {a, b})}
    end
  end

  defp mine(st, label, depth, count, mask) do
    node = st.net[label]
    tip = chain_of(st, node)
    from = if depth == 0, do: tip, else: Chain.fork(tip, tip.height - depth, "x")
    # No two blocks of a program are the same.
    from = Chain.fork(from, from.height, "s#{st.seq}")

    chosen =
      for {tx, i} <- Enum.with_index(st.txs),
          Bitwise.band(mask, Bitwise.bsl(1, rem(i, 8))) != 0,
          do: tx

    chain = from |> Chain.mine_txs(minable(from, chosen)) |> Chain.mine(count - 1)
    st = given(st, label, chain)
    announce(st.miners[label], chain)

    if chain.height > tip.height do
      await(st.net, "#{label} at height #{chain.height} or more", fn ->
        rpc!(node, "getblockcount") >= chain.height
      end)
    end

    st
  end

  defp given(st, label, chain) do
    best = Enum.max_by([st.best[label], chain], & &1.height)

    %{
      st
      | chains: Map.put(st.chains, tip_hash(chain), chain),
        best: Map.put(st.best, label, best)
    }
  end

  # The chain a node is on: one that was given, or the start of one (blocks are
  # connected one by one).
  defp chain_of(st, node) do
    hash = rpc!(node, "getbestblockhash")

    with nil <- st.chains[hash] do
      raw = hash |> Base.decode16!(case: :lower) |> Hash.reverse()

      Enum.find_value(st.chains, fn {_, chain} ->
        case chain.heights[raw] do
          nil -> nil
          height -> Chain.fork(chain, height, "x")
        end
      end) || flunk("#{node.label} is at #{hash}, a block it was not given")
    end
  end

  defp check_tips(st) do
    heights =
      Map.new(st.labels, fn label ->
        {label, height_from(st, label, st.heights[label])}
      end)

    %{st | heights: heights}
  end

  # An OS process may be looked at in the middle of a reorg, which exnode shows
  # block by block.
  defp height_from(%{net: %{real_time: true}} = st, label, least) do
    await(st.net, "#{label} at height #{least} or more again", fn ->
      height = chain_of(st, st.net[label]).height
      height >= least && height
    end)
  end

  defp height_from(st, label, least) do
    height = chain_of(st, st.net[label]).height
    assert height >= least, "#{label} went back from height #{least} to #{height}"
    height
  end

  # Needs a finished state, of the mempool and the chain together.
  defp check_mempools(%{net: %{real_time: true}} = st), do: st

  defp check_mempools(st) do
    had =
      Map.new(st.labels, fn label ->
        {chain, pool} = tip_and_mempool(st, label)
        mined = for {_, block} <- chain.blocks, tx <- block.txs, into: MapSet.new(), do: tx.txid
        has = Enum.filter(st.txs, &(&1.txid in mined or &1 in pool))

        for tx <- st.had[label] -- has do
          assert tx not in minable(chain, pool ++ [tx]),
                 "#{label} lost the tx #{Hash.to_hex(tx.txid)}, which could still be mined"
        end

        {label, has}
      end)

    %{st | had: had}
  end

  # --- The end -----------------------------------------------------------------

  defp converge(st) do
    pairs = for a <- st.labels, b <- st.labels, a < b, do: {a, b}
    st = Enum.reduce(pairs, st, fn {a, b}, st -> link(st, a, b) end)
    nodes = Enum.map(st.labels, &st.net[&1])
    top = st.best |> Map.values() |> Enum.map(& &1.height) |> Enum.max()

    await(st.net, "every node at height #{top}", fn ->
      Enum.all?(nodes, &(rpc!(&1, "getblockcount") == top))
    end)

    # Branches of the same height may be left: one more block decides.
    [first | _] = st.labels
    {chain, txs} = tip_and_mempool(st, first)
    last = chain |> Chain.fork(chain.height, "last") |> Chain.mine_txs(txs)
    announce(st.miners[first], last)
    await_tip(st.net, nodes, last)

    unspent = unspent(last)

    for node <- nodes do
      await(st.net, "#{node.label}'s mempool to fit the last block", fn ->
        txs = mempool(st, node)
        minable(last, txs) == txs
      end)

      for {txid, vout} = out <- outputs(st, last) do
        want = with {value, _, _} <- unspent[out], do: value
        got = rpc!(node, "gettxout", [Hash.to_hex(txid), vout, false])
        got = got && round(got["value"] * 100_000_000)

        assert got == want,
               "#{node.label}: output #{Hash.to_hex(txid)}:#{vout} is #{inspect(got)}, not #{inspect(want)}"
      end
    end
  end

  # The mempool has to fit the chain. An OS process may be between the two.
  defp tip_and_mempool(st, label) do
    look = fn ->
      chain = chain_of(st, st.net[label])
      txs = mempool(st, st.net[label])
      if minable(chain, txs) == txs, do: {chain, txs}
    end

    if st.net.real_time,
      do: await(st.net, "the mempool of #{label} to fit its chain", look),
      else: look.() || flunk("the mempool of #{label} holds txs that cannot be mined")
  end

  # In the order they were made.
  defp mempool(st, node) do
    ids = rpc!(node, "getrawmempool")
    txs = Enum.filter(st.txs, &(Hash.to_hex(&1.txid) in ids))
    assert length(txs) == length(ids), "#{node.label} has a tx nobody made"
    txs
  end

  # Of every tx made, mined or not, and of the coinbases that matter.
  defp outputs(st, chain) do
    for(tx <- st.txs, vout <- 0..1, do: {tx.txid, vout}) ++
      for height <- Enum.concat(1..@coinbases, @base..chain.height) do
        {txid, 0, _} = Chain.coin(chain, height)
        {txid, 0}
      end
  end

  # --- The model: a map of the unspent outputs, {value, height, coinbase?} ------

  defp unspent(chain) do
    for height <- 1..chain.height, reduce: %{} do
      acc ->
        [coinbase | txs] = Chain.at(chain, height).txs

        Enum.reduce(
          txs,
          add(acc, coinbase, height, true),
          &(&2 |> spend(&1) |> add(&1, height, false))
        )
    end
  end

  defp spend(unspent, tx), do: Map.drop(unspent, inputs(tx))
  defp inputs(tx), do: for(i <- tx.inputs, do: {i.prev_hash, i.prev_index})

  defp add(unspent, tx, height, coinbase?) do
    for {out, vout} <- Enum.with_index(tx.outputs), into: unspent do
      {{tx.txid, vout}, {out.value, height, coinbase?}}
    end
  end

  # Those of `txs`, in their order, that the next block of `chain` can hold.
  defp minable(chain, txs) do
    next = chain.height + 1
    done = for {_, block} <- chain.blocks, tx <- block.txs, into: MapSet.new(), do: tx.txid

    {_, taken} =
      Enum.reduce(txs, {unspent(chain), []}, fn tx, {unspent, taken} ->
        ok? =
          tx.txid not in done and
            Enum.all?(inputs(tx), fn input ->
              case unspent[input] do
                nil -> false
                {_, height, coinbase?} -> not coinbase? or next - height >= @maturity
              end
            end)

        if ok?,
          do: {unspent |> spend(tx) |> add(tx, next, false), [tx | taken]},
          else: {unspent, taken}
      end)

    Enum.reverse(taken)
  end

  defp tip_hash(chain), do: Hash.to_hex(Chain.tip(chain).hash)
end
