defmodule Exnode.Functional.ReorgTest do
  @moduledoc "Networks that split and meet again, and what a reorg does to the mempool."
  use Exnode.Lab

  # Coinbases up to `height - 99` can be spent.
  defp chain(height), do: Chain.mine(Chain.recent(), height)

  matrix "two nodes that mined apart agree on the longer branch once they meet", [:a, :b] do
    nodes = [net.a, net.b]
    base = chain(110)
    connect(net.b, net.a)
    peer(net.a, chain: base)
    await_tip(net, nodes, base)

    disconnect(net.b, net.a)
    tx = Coins.spend([Chain.coin(base, 1)], 1_000)
    short = Chain.mine_txs(base, [tx])
    long = base |> Chain.fork(110, "b") |> Chain.mine(3)
    peer(net.a, chain: short)
    peer(net.b, chain: long)
    await_tip(net, [net.a], short)
    await_tip(net, [net.b], long)

    connect(net.b, net.a)
    await_tip(net, nodes, long)
    # Confirmed on the branch that lost.
    await_mempool(net, [net.a], [tx])
  end

  matrix "between branches of equal work each node stays on its own, until one grows", [:a, :b] do
    base = chain(10)
    a = Chain.mine(base, 1)
    b = base |> Chain.fork(10, "b") |> Chain.mine(1)
    peer(net.a, chain: a)
    peer(net.b, chain: b)
    await_tip(net, [net.a], a)
    await_tip(net, [net.b], b)

    connect(net.b, net.a)
    # Each has the other's block, as a branch, and has not moved.
    for {node, mine, other} <- [{net.a, a, b}, {net.b, b, a}] do
      hash = Exnode.Crypto.Hash.to_hex(Chain.tip(other).hash)

      await(net, "the other's block", fn ->
        match?({:ok, _}, rpc(node, "getblockheader", [hash]))
      end)

      assert_tip(node, mine)
    end

    a = Chain.mine(a, 1)
    peer(net.a, chain: a)
    await_tip(net, [net.a, net.b], a)
  end

  matrix "txs of a block that is reorganized away return to the mempool, and leave again", [:a] do
    base = chain(110)
    parent = Coins.spend([Chain.coin(base, 1)], 1_000)
    child = Coins.spend([Coins.coin(parent)], 1_000)
    grandchild = Coins.spend([Coins.coin(child)], 1_000)
    mined = Chain.mine_txs(base, [parent, child])
    peer(net.a, chain: mined)
    await_tip(net, [net.a], mined)
    send_tx(net.a, grandchild)

    branch = base |> Chain.fork(110, "b") |> Chain.mine(2)
    peer(net.a, chain: branch)
    await_tip(net, [net.a], branch)
    await_mempool(net, [net.a], [parent, child, grandchild])
    entry = rpc!(net.a, "getmempoolentry", [Exnode.Crypto.Hash.to_hex(grandchild.txid)])
    assert entry["ancestorcount"] == 3

    branch = Chain.mine_txs(branch, [parent, child])
    peer(net.a, chain: branch)
    await_mempool(net, [net.a], [grandchild])
  end

  matrix "a tx the new branch double-spends does not return, nor what spends it", [:a] do
    base = chain(110)
    coin = Chain.coin(base, 1)
    [tx, other] = for fee <- [1_000, 2_000], do: Coins.spend([coin], fee)
    child = Coins.spend([Coins.coin(tx)], 1_000)
    unrelated = Coins.spend([Chain.coin(base, 2)], 1_000)

    mined = Chain.mine_txs(base, [tx, unrelated])
    peer(net.a, chain: mined)
    await_tip(net, [net.a], mined)
    send_tx(net.a, child)

    branch = base |> Chain.fork(110, "b") |> Chain.mine_txs([other]) |> Chain.mine(1)
    peer(net.a, chain: branch)
    await_tip(net, [net.a], branch)
    await_mempool(net, [net.a], [unrelated])
  end

  matrix "a tx spending a coinbase that is reorganized away leaves the mempool", [:a] do
    base = chain(116)
    spender = Coins.spend([Chain.coin(base, 15)], 1_000)
    child = Coins.spend([Coins.coin(spender)], 1_000)
    unrelated = Coins.spend([Chain.coin(base, 1)], 1_000)
    peer(net.a, chain: base)
    await_tip(net, [net.a], base)
    for tx <- [spender, child, unrelated], do: send_tx(net.a, tx)

    branch = base |> Chain.fork(14, "b") |> Chain.mine(103)
    peer(net.a, chain: branch)
    await_tip(net, [net.a], branch)
    await_mempool(net, [net.a], [unrelated])
  end
end
