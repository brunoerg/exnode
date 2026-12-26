defmodule Exnode.Functional.RestartTest do
  @moduledoc "What a node still knows after it was stopped in order and started again."
  use Exnode.Lab

  matrix "a node keeps its chain and its bans, and catches up", [:a],
    kinds: [:exnode_os, :core] do
    chain = Chain.mine(Chain.recent(), 20)
    peer(net.a, chain: chain)
    assert_tip(net.a, chain)
    rpc!(net.a, "setban", ["10.1.0.0/16", "add", 86_400])
    bans = rpc!(net.a, "listbanned")

    assert stop(net.a) == 0
    start(net.a)
    assert_tip(net.a, chain)
    keep = ~w(address ban_created banned_until)
    after_restart = rpc!(net.a, "listbanned")
    assert [%{"address" => "10.1.0.0/16"}] = after_restart
    assert Enum.map(after_restart, &Map.take(&1, keep)) == Enum.map(bans, &Map.take(&1, keep))

    # The chain moved on, on another branch, while it was away.
    longer = chain |> Chain.fork(18, "b") |> Chain.mine(10)
    peer(net.a, chain: longer)
    assert_tip(net.a, longer)
    assert stop(net.a) == 0
    start(net.a)
    assert_tip(net.a, longer)
  end

  matrix "txs in the mempool survive a restart", [:a],
    kinds: [:exnode_os, :core],
    # The mempool is not written to disk (Core's mempool.dat).
    differs: "a with 1 given txs in the mempool" do
    chain = Chain.mine(Chain.recent(), 110)
    peer(net.a, chain: chain)
    assert_tip(net.a, chain)
    tx = Coins.spend([Chain.coin(chain, 1)], 1_000)
    send_tx(net.a, tx)

    assert stop(net.a) == 0
    start(net.a)
    await_mempool(net, [net.a], [tx])
  end
end
