defmodule Exnode.Functional.TxSourceTest do
  @moduledoc "A tx is announced to every peer but those it came from."
  use Exnode.Lab

  scenario "an orphan and its parent are not announced to the peer that sent them",
    nodes: [a: :exnode] do
    chain = Chain.mine(Chain.recent(), 110)
    peer(net.a, chain: chain)
    tick(net)
    assert_tip(net.a, chain)

    parent = Coins.spend([Chain.coin(chain, 1)], 1_000)
    child = Coins.spend([Coins.coin(parent)], 1_000)
    alice = peer(net.a, name: "alice", txs: [parent, child], version: %{relay: true})
    bob = peer(net.a, name: "bob", version: %{relay: true})

    deliver(alice, {:inv, [%{type: :tx, witness: false, hash: child.txid}]})
    await(net, "both accepted", fn -> mempool?(net.a, [parent, child]) end)

    # Many times the mean interval between announcements.
    advance(net, seconds: 60)
    {:inv, _} = assert_sent(bob, {:inv, _})
    refute_sent(alice, {:inv, _})
  end
end
