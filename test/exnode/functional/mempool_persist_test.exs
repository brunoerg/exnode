defmodule Exnode.Functional.MempoolPersistTest do
  @moduledoc "The mempool of a node that is stopped in order and started again (mempool.dat)."
  use Exnode.Lab

  alias Exnode.Clock

  @expiry 336 * 3600

  defp id(tx), do: Exnode.Crypto.Hash.to_hex(tx.txid)
  defp file(node), do: Path.join([node.dir, "regtest", "mempool.dat"])

  # A node with a chain of 110 blocks, and a parent, its child and another tx.
  defp fill(net, node) do
    chain = Chain.mine(Chain.recent(), 110)
    peer(node, chain: chain)
    await_tip(net, [node], chain)
    parent = Coins.spend([Chain.coin(chain, 1)], 1_000)
    child = Coins.spend([Coins.coin(parent)], 2_000)
    other = Coins.spend([Chain.coin(chain, 2)], 3_000)
    txs = [parent, child, other]
    Enum.each(txs, &send_tx(node, &1))
    {chain, txs}
  end

  defp loaded(net, node),
    do: await(net, "the mempool loaded", fn -> rpc!(node, "getmempoolinfo")["loaded"] end)

  matrix "txs come back as they were", [:a], kinds: [:exnode_os, :core] do
    {_, txs} = fill(net, net.a)
    keys = ~w(time fees vsize ancestorcount descendantcount depends spentby unbroadcast)

    entries = fn ->
      for tx <- txs, do: Map.take(rpc!(net.a, "getmempoolentry", [id(tx)]), keys)
    end

    before = entries.()
    # For a time of now to be another one.
    Process.sleep(1_100)

    for _ <- 1..2 do
      assert stop(net.a) == 0
      start(net.a)
      loaded(net, net.a)
      await_mempool(net, [net.a], txs)
      assert entries.() == before
      assert rpc!(net.a, "getmempoolinfo")["unbroadcastcount"] == 3
    end
  end

  matrix "what the chain confirmed or spent meanwhile leaves", [:a, :b],
    kinds: [:exnode_os, :core] do
    {chain, [parent, child, _]} = fill(net, net.a)
    assert stop(net.a) == 0

    # The mempool is loaded on the old chain, and the blocks come after.
    conflict = Coins.spend([Chain.coin(chain, 2)], 5_000)
    longer = Chain.mine_txs(chain, [parent, conflict])
    start(net.a)
    peer(net.a, chain: longer)
    assert_tip(net.a, longer)
    loaded(net, net.a)
    await_mempool(net, [net.a], [child])
  end

  scenario "exnode and Core read each other's file", nodes: [a: :exnode_os, b: :core] do
    {chain, txs} = fill(net, net.a)
    peer(net.b, chain: chain)
    assert_tip(net.b, chain)
    assert stop(net.a) == 0
    assert stop(net.b) == 0

    File.cp!(file(net.a), file(net.b))
    start(net.b)
    loaded(net, net.b)
    await_mempool(net, [net.b], txs)
    assert rpc!(net.b, "getmempoolinfo")["unbroadcastcount"] == 3
    # Which Core writes too.
    delta = [id(hd(txs)), 0, 1_000]
    assert rpc!(net.b, "prioritisetransaction", delta)
    assert rpc!(net.b, "prioritisetransaction", [String.duplicate("ab", 32), 0, 7])
    times = for tx <- txs, do: rpc!(net.b, "getmempoolentry", [id(tx)])["time"]
    assert stop(net.b) == 0

    File.cp!(file(net.b), file(net.a))
    start(net.a)
    loaded(net, net.a)
    await_mempool(net, [net.a], txs)
    assert rpc!(net.a, "getmempoolinfo")["unbroadcastcount"] == 3
    assert times == for(tx <- txs, do: rpc!(net.a, "getmempoolentry", [id(tx)])["time"])
  end

  for {kind, off} <- [exnode_os: "--no-persistmempool", core: "-persistmempool=0"] do
    @off off
    scenario "turned off, the file is neither read nor written (#{kind})", nodes: [a: kind] do
      {_, txs} = fill(net, net.a)
      assert stop(net.a) == 0
      old = File.read!(file(net.a))

      start(net.a, args: [@off])
      loaded(net, net.a)
      assert mempool?(net.a, [])
      assert stop(net.a) == 0
      assert File.read!(file(net.a)) == old

      start(net.a)
      await_mempool(net, [net.a], txs)
    end
  end

  matrix "a damaged file does not keep a node from starting", [:a], kinds: [:exnode_os, :core] do
    {_, [parent | _]} = fill(net, net.a)
    assert stop(net.a) == 0
    # The first tx is whole.
    whole = File.read!(file(net.a))
    File.write!(file(net.a), binary_part(whole, 0, 25 + byte_size(parent.raw) + 16 + 20))
    start(net.a)
    loaded(net, net.a)
    assert rpc!(net.a, "getmempoolinfo")["size"] == 1
    assert stop(net.a) == 0

    File.write!(file(net.a), "nonsense, nonsense")
    start(net.a)
    loaded(net, net.a)
    assert mempool?(net.a, [])
  end

  scenario "a restart does not make a tx younger", nodes: [a: :exnode] do
    {_, txs} = fill(net, net.a)
    Clock.advance(net.clock, div(@expiry, 2))
    net = restart(net, :a)
    assert mempool?(net.a, txs)
    Clock.advance(net.clock, div(@expiry, 2) + 1)
    net = restart(net, :a)
    assert mempool?(net.a, [])
  end

  scenario "only txs not broadcast yet are announced again", nodes: [a: :exnode] do
    wants_txs = [version: %{relay: true}]
    peer = peer(net.a, wants_txs)
    {_, [parent, child, other]} = fill(net, net.a)
    advance(net, seconds: 60)
    assert_sent(peer, {:inv, _})
    # The peer asks for the first two, which are broadcast then.
    deliver(peer, {:getdata, for(tx <- [parent, child], do: %{type: :tx, hash: tx.txid})})
    assert rpc!(net.a, "getmempoolinfo")["unbroadcastcount"] == 1

    net = restart(net, :a)
    assert rpc!(net.a, "getmempoolinfo")["size"] == 3
    peer = peer(net.a, wants_txs)
    advance(net, seconds: 60)
    refute_sent(peer, {:inv, _})
    # 10 to 15 minutes later.
    advance(net, seconds: 16 * 60)
    assert {:inv, [%{hash: hash}]} = assert_sent(peer, {:inv, _})
    assert hash == other.txid
    refute_sent(peer, {:inv, _})
  end
end
