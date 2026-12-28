defmodule Exnode.Functional.P2PTest do
  @moduledoc "What a node answers to the messages of a peer, and what it tells it unasked."
  use Exnode.Lab

  alias Exnode.Crypto.Hash
  alias Exnode.P2P.CompactBlock

  @none <<0::256>>

  defp synced(net, height) do
    chain = Chain.mine(Chain.recent(), height)
    peer(net.a, name: "miner", chain: chain)
    await_tip(net, [net.a], chain)
    chain
  end

  defp getheaders(locator, stop \\ @none),
    do: {:getheaders, %{version: 70016, locator: locator, hash_stop: stop}}

  defp hashes(headers), do: Enum.map(headers, & &1.hash)
  defp hashes(chain, heights), do: chain |> Chain.slice(heights) |> Enum.map(& &1.header.hash)

  matrix "getheaders: what follows the locator on the active chain, up to the stop", [:a] do
    chain = synced(net, 6)
    peer = peer(net.a)
    [_, h2, _, h4, _, _] = hashes(chain, 1..6)

    for {locator, stop, heights} <- [
          {[h2], @none, 3..6},
          {[h2], h4, 3..4},
          {[<<1::256>>, h4, h2], @none, 5..6},
          {[<<1::256>>], @none, 1..6}
        ] do
      deliver(peer, getheaders(locator, stop))
      {:headers, headers} = assert_sent(peer, {:headers, _})
      assert hashes(headers) == hashes(chain, heights)
    end

    deliver(peer, getheaders([Chain.tip(chain).hash]))
    assert_sent(peer, {:headers, []})
  end

  matrix "getheaders without a locator: the header of the stop block", [:a] do
    chain = synced(net, 4)
    peer = peer(net.a)
    hash = Chain.at(chain, 3).header.hash
    deliver(peer, getheaders([], hash))
    assert_sent(peer, {:headers, [%{hash: ^hash}]})
  end

  matrix "getdata: blocks, and notfound for what it does not have", [:a] do
    chain = synced(net, 3)
    peer = peer(net.a, version: %{relay: true})
    block = Chain.at(chain, 2)
    deliver(peer, {:getdata, [%{type: :block, witness: true, hash: block.header.hash}]})
    {:block, raw} = assert_sent(peer, {:block, _})
    assert raw == block.raw

    deliver(peer, {:getdata, [%{type: :tx, witness: true, hash: <<1::256>>}]})
    assert_sent(peer, {:notfound, [%{type: :tx, hash: <<1::256>>}]})
  end

  matrix "a tx is announced, by wtxid if agreed on, and served", [:a] do
    chain = synced(net, 110)
    old = peer(net.a, name: "old", version: %{relay: true})
    new = peer(net.a, name: "new", version: %{relay: true}, features: [:wtxidrelay, :sendaddrv2])
    tx = Coins.spend([Chain.coin(chain, 1)], 1_000)
    send_tx(net.a, tx)

    for {peer, type, hash} <- [{old, :tx, tx.txid}, {new, :wtx, tx.wtxid}] do
      await_sent(net, peer, {:inv, [%{type: ^type, hash: ^hash}]})
      deliver(peer, {:getdata, [%{type: type, witness: type == :tx, hash: hash}]})
      {:tx, raw} = assert_sent(peer, {:tx, _})
      assert raw == Coins.raw(tx)
    end
  end

  matrix "a tx announced by wtxid is asked for by it", [:a] do
    chain = synced(net, 110)
    tx = Coins.spend([Chain.coin(chain, 1)], 1_000)
    peer = peer(net.a, txs: [tx], version: %{relay: true}, features: [:wtxidrelay])
    deliver(peer, {:inv, [%{type: :wtx, hash: tx.wtxid}]})
    await_mempool(net, [net.a], [tx])
    assert_sent(peer, {:getdata, [%{type: :wtx, hash: hash}]} when hash == tx.wtxid)
  end

  matrix "a new block is announced the way the peer asked for", [:a] do
    chain = synced(net, 5)
    # Which has our chain, or it would get an inv in any case.
    [inv, headers, compact] =
      for name <- ["inv", "headers", "compact"], do: peer(net.a, name: name, chain: chain)

    deliver(headers, :sendheaders)
    deliver(compact, {:sendcmpct, %{announce: true, version: 2}})
    # Answered after what was sent before it.
    for {peer, nonce} <- [{inv, 1}, {headers, 2}, {compact, 3}] do
      deliver(peer, {:ping, nonce})
      assert_sent(peer, {:pong, ^nonce})
    end

    longer = Chain.mine(chain, 1)
    hash = Chain.tip(longer).hash
    peer(net.a, name: "miner2", chain: longer)
    await_tip(net, [net.a], longer)
    await_sent(net, inv, {:inv, [%{type: :block, hash: ^hash}]})
    await_sent(net, headers, {:headers, [%{hash: ^hash}]})

    {:cmpctblock, <<header::binary-size(80), _::binary>>} =
      await_sent(net, compact, {:cmpctblock, _})

    assert Hash.hash256(header) == hash

    deliver(compact, {:getblocktxn, CompactBlock.encode_getblocktxn(hash, [0])})
    {:blocktxn, payload} = assert_sent(compact, {:blocktxn, _})
    assert payload == CompactBlock.encode_blocktxn(hash, Chain.at(longer, 6).txs)
  end

  matrix "a compact block is completed from the mempool and the peer", [:a] do
    chain = synced(net, 110)
    [known, unknown] = for height <- 1..2, do: Coins.spend([Chain.coin(chain, height)], 1_000)
    send_tx(net.a, known)

    # A node takes unasked compact blocks from the peers it chose for that:
    # the last ones to bring it a new block.
    peer = peer(net.a, chain: chain)
    deliver(peer, {:sendcmpct, %{announce: false, version: 2}})
    chain = Chain.mine(chain, 1)
    announce(peer, chain)
    await_tip(net, [net.a], chain)
    await_sent(net, peer, {:sendcmpct, %{announce: true}})

    longer = Chain.mine_txs(chain, [known, unknown])
    block = Chain.at(longer, 112)
    hash = block.header.hash
    deliver(peer, {:cmpctblock, CompactBlock.encode(CompactBlock.from_block(block, 7))})
    {:getblocktxn, payload} = assert_sent(peer, {:getblocktxn, _})
    assert payload == CompactBlock.encode_getblocktxn(hash, [2])

    deliver(peer, {:blocktxn, CompactBlock.encode_blocktxn(hash, [unknown])})
    await_tip(net, [net.a], longer)
    await_mempool(net, [net.a], [])
  end

  matrix "block filters: the ones the RPC gives, their headers and checkpoints",
    a: [filters: true] do
    chain = synced(net, 3)
    tip = Chain.tip(chain).hash

    rpc =
      await(net, "the filter index", fn ->
        case rpc(net.a, "getblockfilter", [Hash.to_hex(tip)]) do
          {:ok, filter} -> filter
          _ -> nil
        end
      end)

    peer = peer(net.a)
    request = %{filter_type: 0, start_height: 2, stop_hash: tip}
    deliver(peer, {:getcfilters, request})
    [h2, _] = hashes(chain, 2..3)
    assert_sent(peer, {:cfilter, %{block_hash: ^h2}})
    {:cfilter, %{filter: filter}} = assert_sent(peer, {:cfilter, %{block_hash: ^tip}})
    assert Coins.hex(filter) == rpc["filter"]

    deliver(peer, {:getcfheaders, request})
    {:cfheaders, answer} = assert_sent(peer, {:cfheaders, %{stop_hash: ^tip}})
    header = Enum.reduce(answer.filter_hashes, answer.prev_header, &Hash.hash256([&1, &2]))
    assert Hash.to_hex(header) == rpc["header"]

    deliver(peer, {:getcfcheckpt, %{filter_type: 0, stop_hash: tip}})
    assert_sent(peer, {:cfcheckpt, %{stop_hash: ^tip, headers: []}})
  end

  matrix "a peer asking for filters that are not offered is dropped", [:a] do
    chain = synced(net, 1)
    peer = peer(net.a)
    deliver(peer, {:getcfcheckpt, %{filter_type: 0, stop_hash: Chain.tip(chain).hash}})
    assert_disconnected(peer)
  end

  matrix "a peer asking for the mempool or setting a bloom filter is dropped: not offered", [:a] do
    for msg <- [:mempool, :filterload] do
      peer = peer(net.a)
      deliver(peer, msg)
      assert_disconnected(peer)
    end
  end

  scenario "a tx paying less than a peer's feefilter is not announced to it",
    nodes: [a: :exnode] do
    chain = synced(net, 110)

    [all, some] =
      for name <- ["all", "some"], do: peer(net.a, name: name, version: %{relay: true})

    # In satoshis per 1,000 vbytes.
    deliver(some, {:feefilter, 50_000})

    [cheap, dear] =
      for {h, fee} <- [{1, 1_000}, {2, 50_000}], do: Coins.spend([Chain.coin(chain, h)], fee)

    send_tx(net.a, cheap)
    advance(net, seconds: 60)
    refute_sent(some, {:inv, _})
    assert_sent(all, {:inv, [_]})

    send_tx(net.a, dear)
    advance(net, seconds: 60)
    for peer <- [all, some], do: assert_sent(peer, {:inv, [%{hash: hash}]} when hash == dear.txid)
  end

  scenario "getaddr is answered once, in the format the peer knows", nodes: [a: :exnode] do
    new = peer(net.a, features: [:sendaddrv2])
    old = peer(net.a)
    time = Exnode.Clock.now(net.clock)

    Exnode.P2P.AddrMan.add(
      net.a.n.addrman,
      for(i <- 1..60, do: %{time: time, services: 9, net: :ipv4, addr: <<1, i, 0, 1>>, port: 1}),
      :seed
    )

    deliver(new, :getaddr)
    deliver(old, :getaddr)
    assert_sent(new, {:addrv2, _})
    assert_sent(old, {:addr, _})
    deliver(new, :getaddr)
    advance(net, seconds: 300)
    refute_sent(new, {:addrv2, _})
  end
end
