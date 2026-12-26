defmodule Exnode.Functional.RPCTest do
  @moduledoc """
  The RPC methods, against values known from the chain and txs of the scenario
  and with bitcoind as a second opinion. That whole answers equal bitcoind's,
  field by field, is in `Exnode.Interop.RPCShapesTest`.
  """
  use Exnode.Lab

  alias Exnode.Codec.Header
  alias Exnode.Crypto.Hash

  defp id(tx), do: Hash.to_hex(tx.txid)
  defp block_hash(chain, height), do: Hash.to_hex(Chain.at(chain, height).header.hash)

  matrix "the chain", a: [filters: true] do
    a = net.a
    chain = Chain.mine(Chain.recent(), 5)
    peer(a, chain: chain)
    await_tip(net, [a], chain)
    hash = block_hash(chain, 3)
    block = Chain.at(chain, 3)

    assert %{"chain" => "regtest", "blocks" => 5, "headers" => 5} =
             info = rpc!(a, "getblockchaininfo")

    assert info["bestblockhash"] == block_hash(chain, 5)
    assert rpc!(a, "getblockhash", [3]) == hash
    assert {:error, -8, _} = rpc(a, "getblockhash", [6])
    assert_in_delta rpc!(a, "getdifficulty"), 4.6565e-10, 1.0e-13

    header = rpc!(a, "getblockheader", [hash])
    assert %{"height" => 3, "confirmations" => 3, "nTx" => 1} = header
    assert header["previousblockhash"] == block_hash(chain, 2)
    assert header["nextblockhash"] == block_hash(chain, 4)

    assert rpc!(a, "getblockheader", [hash, false]) ==
             block.header |> Header.encode() |> IO.iodata_to_binary() |> Coins.hex()

    assert {:error, -5, _} = rpc(a, "getblockheader", [String.duplicate("0", 64)])

    assert rpc!(a, "getblock", [hash, 0]) == Coins.hex(block.raw)
    [coinbase] = block.txs
    assert rpc!(a, "getblock", [hash])["tx"] == [id(coinbase)]
    assert [%{"txid" => _, "vout" => [_ | _]}] = rpc!(a, "getblock", [hash, 2])["tx"]

    assert %{"coinbase" => true, "confirmations" => 3} = rpc!(a, "gettxout", [id(coinbase), 0])
    assert rpc!(a, "gettxout", [id(coinbase), 1]) == nil

    await(net, "the filter index", fn -> match?({:ok, _}, rpc(a, "getblockfilter", [hash])) end)

    assert %{"filter" => _, "header" => <<_::binary-size(64)>>} =
             rpc!(a, "getblockfilter", [hash])
  end

  matrix "txs and the mempool", [:a] do
    a = net.a
    chain = Chain.mine(Chain.recent(), 110)
    peer(a, chain: chain)
    await_tip(net, [a], chain)
    coin = {_, _, value} = Chain.coin(chain, 1)
    parent = Coins.spend([coin], 1_000)
    child = Coins.spend([Coins.coin(parent)], 2_000)
    hex = raw_hex(parent)

    assert %{"txid" => txid, "locktime" => 0} = rpc!(a, "decoderawtransaction", [hex])
    assert txid == id(parent)
    assert {:error, -22, _} = rpc(a, "decoderawtransaction", ["00"])
    script = Coins.hex(Coins.p2wsh())
    assert %{"type" => "witness_v0_scripthash"} = rpc!(a, "decodescript", [script])

    assert [%{"allowed" => true}] = rpc!(a, "testmempoolaccept", [[hex]])
    assert rpc!(a, "getmempoolinfo")["size"] == 0
    assert send_tx(a, parent) == id(parent)
    assert send_tx(a, child) == id(child)

    assert [%{"allowed" => false, "reject-reason" => "txn-already-in-mempool"}] =
             rpc!(a, "testmempoolaccept", [[hex]])

    assert %{"size" => 2, "loaded" => true} = info = rpc!(a, "getmempoolinfo")
    assert_in_delta info["total_fee"], 0.00003, 1.0e-12
    entry = rpc!(a, "getmempoolentry", [id(child)])
    assert %{"depends" => [parent_id], "ancestorcount" => 2} = entry
    assert parent_id == id(parent)
    assert_in_delta entry["fees"]["base"], 0.00002, 1.0e-12
    assert {:error, -5, _} = rpc(a, "getmempoolentry", [String.duplicate("0", 64)])

    assert rpc!(a, "getrawtransaction", [id(parent)]) == hex
    assert rpc!(a, "getrawtransaction", [id(parent), 1])["txid"] == id(parent)
    assert {:error, -5, _} = rpc(a, "getrawtransaction", [String.duplicate("0", 64)])

    # Spent in the mempool only.
    out = [id(hd(Chain.at(chain, 1).txs)), 0]
    assert rpc!(a, "gettxout", out) == nil
    assert_in_delta rpc!(a, "gettxout", out ++ [false])["value"], value / 100_000_000, 1.0e-9

    # Conflicts and pays no more than what it would replace.
    assert {:error, -26, _} = rpc(a, "sendrawtransaction", [raw_hex(Coins.spend([coin], 1_001))])
    missing = Coins.spend([{<<1::256>>, 0, 10_000}], 1_000)
    assert {:error, -25, _} = rpc(a, "sendrawtransaction", [raw_hex(missing)])
  end

  matrix "connections and bans", [:a] do
    a = net.a
    [one, two] = for name <- ["one", "two"], do: peer(a, name: name)
    assert rpc!(a, "getconnectioncount") == 2
    network = rpc!(a, "getnetworkinfo")
    assert %{"connections" => 2, "connections_in" => 2, "connections_out" => 0} = network
    assert "WITNESS" in network["localservicesnames"]
    assert rpc!(a, "uptime") >= 0

    assert [%{"id" => id, "inbound" => true}, _] = rpc!(a, "getpeerinfo")
    rpc!(a, "disconnectnode", ["", id])
    assert_disconnected(one)
    await(net, "one connection", fn -> rpc!(a, "getconnectioncount") == 1 end)
    assert {:error, -29, _} = rpc(a, "disconnectnode", ["", id])
    assert {:error, -32_602, _} = rpc(a, "disconnectnode", ["127.0.0.1:1", id])

    rpc!(a, "setban", ["127.0.0.1", "add", 1_000])
    assert_disconnected(two)
    peer(a, refused: true)
    assert [%{"address" => "127.0.0.1/32", "ban_duration" => 1_000}] = rpc!(a, "listbanned")
    assert {:error, -23, _} = rpc(a, "setban", ["127.0.0.1", "add"])
    assert {:error, -30, _} = rpc(a, "setban", ["nonsense", "add"])

    rpc!(a, "setban", ["127.0.0.1", "remove"])
    assert {:error, -30, _} = rpc(a, "setban", ["127.0.0.1", "remove"])
    peer(a)

    rpc!(a, "setban", ["10.0.0.0/8", "add"])
    rpc!(a, "clearbanned")
    assert rpc!(a, "listbanned") == []
  end

  scenario "a ban ends with its time", nodes: [a: :exnode] do
    rpc!(net.a, "setban", ["127.0.0.1", "add", 100])
    advance(net, seconds: 99)
    peer(net.a, refused: true)
    advance(net, seconds: 2)
    peer(net.a)
  end

  matrix "setmocktime takes a time in range", [:a] do
    assert {:error, -8, _} = rpc(net.a, "setmocktime", [-1])
    assert {:error, -3, _} = rpc(net.a, "setmocktime", ["now"])
    assert rpc!(net.a, "setmocktime", [System.os_time(:second)]) == nil
  end
end
