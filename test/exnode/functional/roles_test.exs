defmodule Exnode.Functional.RolesTest do
  @moduledoc """
  What two nodes do together, with exnode and bitcoind in either role
  (`Exnode.Lab.matrix/4`).
  """
  use Exnode.Lab

  # Coinbases of the first blocks can be spent: `Chain.coin(chain, 1..10)`.
  defp mature_chain, do: Chain.mine(Chain.recent(), 110)

  defp await_tip(net, nodes, chain) do
    await(net, "every node at height #{chain.height}", fn ->
      Enum.all?(nodes, &tip?(&1, chain))
    end)
  end

  defp await_mempool(net, nodes, txs, what) do
    await(net, what, fn -> Enum.all?(nodes, &mempool?(&1, txs)) end)
  end

  matrix "blocks and reorgs reach the other node", [:a, :b] do
    connect(net.b, net.a)
    chain = Chain.mine(Chain.recent(), 20)
    peer(net.a, chain: chain)
    await_tip(net, [net.a, net.b], chain)

    longer = Chain.mine(chain, 1)
    peer(net.a, chain: longer)
    await_tip(net, [net.a, net.b], longer)

    # From the node that was dialed to the other so far; now the other way.
    branch = longer |> Chain.fork(15, "b") |> Chain.mine(10)
    peer(net.b, chain: branch)
    await_tip(net, [net.a, net.b], branch)
  end

  matrix "a node that was away catches up from the other", [:a, :b] do
    chain = Chain.mine(Chain.recent(), 30)
    peer(net.a, chain: chain)
    await_tip(net, [net.a], chain)

    stale = chain |> Chain.fork(10, "b") |> Chain.mine(5)
    peer(net.b, chain: stale)
    await_tip(net, [net.b], stale)

    connect(net.b, net.a)
    await_tip(net, [net.a, net.b], chain)
  end

  matrix "txs are relayed both ways, parents first, and leave with their block", [:a, :b] do
    connect(net.b, net.a)
    chain = mature_chain()
    peer(net.a, chain: chain)
    nodes = [net.a, net.b]
    await_tip(net, nodes, chain)

    t1 = Coins.spend([Chain.coin(chain, 1)], 1_000)
    send_tx(net.a, t1)
    await_mempool(net, nodes, [t1], "a's tx at b")

    t2 = Coins.spend([Chain.coin(chain, 2)], 2_000)
    t3 = Coins.spend([Coins.coin(t2)], 1_500)
    send_tx(net.b, t2)
    send_tx(net.b, t3)
    await_mempool(net, nodes, [t1, t2, t3], "b's txs at a")

    chain = Chain.mine_txs(chain, [t1, t2, t3])
    peer(net.a, chain: chain)
    await_tip(net, nodes, chain)
    await_mempool(net, nodes, [], "empty mempools")
  end

  matrix "a parent without a fee is relayed with the child that pays for it", [:a, :b] do
    connect(net.b, net.a)
    chain = mature_chain()
    peer(net.a, chain: chain)
    nodes = [net.a, net.b]
    await_tip(net, nodes, chain)

    parent = Coins.spend([Chain.coin(chain, 1)], 0)
    child = Coins.spend([Coins.coin(parent)], 20_000)
    assert {:error, _, _} = rpc(net.a, "sendrawtransaction", [raw_hex(parent)])

    result = rpc!(net.a, "submitpackage", [[raw_hex(parent), raw_hex(child)]])
    assert result["package_msg"] == "success"
    await_mempool(net, nodes, [parent, child], "the package at b")
  end

  matrix "an orphan is held until its parent, asked of the same peer, is in", [:a] do
    chain = mature_chain()
    peer(net.a, chain: chain)
    await_tip(net, [net.a], chain)

    parent = Coins.spend([Chain.coin(chain, 1)], 1_000)
    child = Coins.spend([Coins.coin(parent)], 1_000)
    alice = peer(net.a, name: "alice", txs: [parent, child], version: %{relay: true})

    deliver(alice, {:inv, [%{type: :tx, witness: false, hash: child.txid}]})
    await_mempool(net, [net.a], [parent, child], "the orphan and its parent")
  end

  matrix "a peer that breaks the protocol is dropped", [:a] do
    peer = peer(net.a)
    # An empty getblocktxn.
    deliver(peer, {:getblocktxn, <<0::256, 0>>})
    assert_disconnected(peer)
  end
end
