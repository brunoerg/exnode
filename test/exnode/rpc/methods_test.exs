defmodule Exnode.RPC.MethodsTest do
  @moduledoc """
  Coverage for RPC methods and Esplora REST service resilience:
  * `getrawtransaction`: witness-pruned blocks return a clean `-1` error
    instead of crashing; 3rd `blockhash` parameter validates block membership;
    single-tx read never reconstructs the full block (`Archive.read_block`
    not called);
  * `getblock`: verbosity `0` and `1` skip `Archive.spent_outputs`;
  * `sendrawtransaction`: enforces `maxfeerate` and `maxburnamount`;
  * `submitpackage`: accepts a 1p1c CPFP package and reports `package_msg`
    and `tx-results`;
  * `getrawmempool`: `mempool_sequence` option (`{txids, mempool_sequence}`
    when `verbose == false`, `-8` when `verbose == true`);
  * `getblockfilter`: rejects unknown `filtertype` with `-8`;
  * `REST.Esplora`: returns `503` instead of crashing when a node service
    is restarting/unavailable.
  """
  use ExUnit.Case, async: true

  alias Exnode.{Archive, ChainParams, Mempool}
  alias Exnode.Chain.{Headers, State}
  alias Exnode.Codec.{Block, Tx}
  alias Exnode.Crypto.Hash
  alias Exnode.Index.BlockFilter
  alias Exnode.Node.Runtime
  alias Exnode.P2P.{ASMap, Connman}
  alias Exnode.REST.Esplora
  alias Exnode.RPC.Methods
  alias Exnode.Store.KV
  alias Exnode.Test.{BlockBuilder, CallTrace, SpendChain}

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @chain Path.expand("../../fixtures/regtest/chain150.bin", __DIR__)
  @asmap_raw_path Path.expand("../../../vendor/bitcoin/src/test/data/asmap.raw", __DIR__)
  @coin 100_000_000

  defp start_env(dir, cs_opts \\ []) do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    u = System.unique_integer([:positive])
    {cs, mp, bf} = {:"rpc_cs_#{u}", :"rpc_mp_#{u}", :"rpc_bf_#{u}"}

    start_supervised!({Runtime, kv: kv, cleanup_keys: [{State, cs}, {BlockFilter, bf}]},
      id: :"rt_#{u}"
    )

    hs = start_supervised!({Headers, params: @p, kv: kv}, id: :"hs_#{u}")

    start_supervised!(
      {State,
       [name: cs, params: @p, headers: hs, kv: kv, hot: Path.join(dir, "hot"), mempool: mp] ++
         cs_opts},
      id: cs
    )

    {bs, _} = SpendChain.build(@p.genesis.header, 120)
    Exnode.Test.Node.load_chain(hs, cs, bs)
    State.commit_now(cs)

    start_supervised!({Mempool, name: mp, chain_state: cs, headers: hs, params: @p}, id: mp)
    start_supervised!({BlockFilter, name: bf, kv: kv, chain_state: cs}, id: bf)
    :ok = BlockFilter.sync_to(bf, List.last(bs).header.hash)

    ctx = %{
      chain_state: cs,
      headers: hs,
      mempool: mp,
      params: @p,
      filter_index: bf
    }

    %{ctx: ctx, bs: bs, cs: cs, mp: mp}
  end

  defp decode_rpc({:ok, val}), do: {:ok, Jason.decode!(Jason.encode!(val))}
  defp decode_rpc(err), do: err

  defp raw_hex(%Tx{} = tx),
    do: tx |> Tx.encode() |> IO.iodata_to_binary() |> Base.encode16(case: :lower)

  test "getblock v=0 and v=1 skip spent_outputs; getrawtransaction skips read_block and validates blockhash",
       %{tmp_dir: dir} do
    %{ctx: ctx, bs: bs} = start_env(dir)
    b115 = Enum.at(bs, 114)
    bh_hex = Hash.to_hex(b115.header.hash)
    other_bh_hex = Hash.to_hex(Enum.at(bs, 113).header.hash)
    tx = Enum.at(b115.txs, 1)
    txid_hex = Hash.to_hex(tx.txid)

    for v <- [0, 1] do
      {{:ok, _}, traced} =
        CallTrace.calls([{Archive, :spent_outputs, 2}], fn ->
          Methods.call("getblock", [bh_hex, v], ctx)
        end)

      assert traced == []
    end

    # v=2 resolves undo outputs so fee is reported.
    assert {:ok, b_json} = decode_rpc(Methods.call("getblock", [bh_hex, 2], ctx))
    assert is_number(Enum.at(b_json["tx"], 1)["fee"])

    # getrawtransaction reads a single tx without reconstructing the whole block.
    {{:ok, hex_str}, rb_calls} =
      CallTrace.calls([{Archive, :read_block, 2}], fn ->
        Methods.call("getrawtransaction", [txid_hex, 0], ctx)
      end)

    assert rb_calls == []
    assert hex_str == raw_hex(tx)

    # Matching blockhash succeeds; wrong blockhash and unknown blockhash fail with -5.
    assert {:ok, ^hex_str} = Methods.call("getrawtransaction", [txid_hex, 0, bh_hex], ctx)

    assert {:error, -5, msg1} =
             Methods.call("getrawtransaction", [txid_hex, 0, other_bh_hex], ctx)

    assert msg1 =~ "No such transaction found in the provided block"

    assert {:error, -5, "Block hash not found"} =
             Methods.call("getrawtransaction", [txid_hex, 0, String.duplicate("aa", 32)], ctx)
  end

  test "getrawtransaction on a witness-pruned block returns -1 instead of crashing", %{
    tmp_dir: dir
  } do
    {:ok, kv} = KV.open(Path.join(dir, "kv"))
    u = System.unique_integer([:positive])
    {cs, mp} = {:"rpcp_cs_#{u}", :"rpcp_mp_#{u}"}
    start_supervised!({Runtime, kv: kv, cleanup_keys: [{State, cs}]}, id: :"rt_p_#{u}")
    hs = start_supervised!({Headers, params: @p, kv: kv}, id: :"hs_p_#{u}")

    start_supervised!(
      {State,
       name: cs,
       params: @p,
       headers: hs,
       kv: kv,
       hot: Path.join(dir, "hot"),
       mempool: mp,
       segment_max: 200,
       prune_witness: true,
       prune_keep: 20},
      id: cs
    )

    bs = for raw <- BlockBuilder.read_chain(@chain), do: elem(Block.decode_exact(raw), 1)
    Exnode.Test.Node.load_chain(hs, cs, bs)
    State.commit_now(cs)
    start_supervised!({Mempool, name: mp, chain_state: cs, headers: hs, params: @p}, id: mp)
    ctx = %{chain_state: cs, headers: hs, mempool: mp, params: @p}

    assert State.with_archive(cs, &Archive.witness_pruned/1) >= 0

    pruned_block = Enum.at(bs, 9)
    txid_hex = Hash.to_hex(hd(pruned_block.txs).txid)

    assert {:error, -1, msg} = Methods.call("getrawtransaction", [txid_hex, 0], ctx)
    assert msg =~ "pruned"
    assert {:error, -1, _} = Methods.call("getrawtransaction", [txid_hex, 2], ctx)
  end

  test "sendrawtransaction maxfeerate/maxburnamount, submitpackage CPFP, getrawmempool sequence, and getblockfilter filtertype",
       %{tmp_dir: dir} do
    %{ctx: ctx, bs: bs} = start_env(dir)

    # Free non-coinbase outputs from blocks 112..115.
    coins =
      for b <- Enum.slice(bs, 112..115), {tx, k} <- Enum.with_index(tl(b.txs)), k > 0 do
        {tx.txid, 0, 25 * @coin - 1_000, SpendChain.spk()}
      end

    [c1, c2, c3 | _] = coins

    # 1. maxfeerate: huge fee (1 BTC) rejected at default maxfeerate, accepted with maxfeerate = 0.
    {_, _, v1, _} = c1
    high_fee_tx = SpendChain.spend([c1], [{v1 - 1 * @coin, SpendChain.spk()}])

    assert {:error, -26, "max-fee-exceeded"} =
             Methods.call("sendrawtransaction", [raw_hex(high_fee_tx)], ctx)

    assert {:ok, _} = Methods.call("sendrawtransaction", [raw_hex(high_fee_tx), 0], ctx)

    # 2. maxburnamount: OP_RETURN burning 1000 sats rejected at default 0, accepted when allowed.
    {_, _, v2, _} = c2
    op_ret = <<0x6A, 4, "burn">>

    burn_tx =
      SpendChain.spend([c2], [
        {1_000, op_ret},
        {v2 - 2_000, SpendChain.spk()}
      ])

    assert {:error, -26, burn_msg} = Methods.call("sendrawtransaction", [raw_hex(burn_tx)], ctx)
    assert burn_msg =~ "maxburnamount"

    assert {:ok, _} =
             Methods.call("sendrawtransaction", [raw_hex(burn_tx), 0.10, 0.0001], ctx)

    # 3. submitpackage: 0-fee parent + high-fee child (1p1c CPFP).
    {_, _, v3, _} = c3
    parent = SpendChain.spend([c3], [{v3, SpendChain.spk()}])

    child =
      SpendChain.spend([{parent.txid, 0, v3, SpendChain.spk()}], [{v3 - 5_000, SpendChain.spk()}])

    assert {:ok, pkg_res} =
             decode_rpc(Methods.call("submitpackage", [[raw_hex(parent), raw_hex(child)]], ctx))

    assert pkg_res["package_msg"] == "success"
    assert Map.has_key?(pkg_res["tx-results"], Hash.to_hex(parent.wtxid))
    assert Map.has_key?(pkg_res["tx-results"], Hash.to_hex(child.wtxid))

    # 4. getrawmempool with mempool_sequence.
    assert {:ok, %{"txids" => txids, "mempool_sequence" => seq}} =
             decode_rpc(Methods.call("getrawmempool", [false, true], ctx))

    assert is_list(txids) and length(txids) >= 4
    assert is_integer(seq) and seq > 0
    assert {:error, -8, _} = Methods.call("getrawmempool", [true, true], ctx)

    # 5. getblockfilter filtertype check.
    bh_hex = Hash.to_hex(List.last(bs).header.hash)

    assert {:ok, %{"filter" => _}} =
             decode_rpc(Methods.call("getblockfilter", [bh_hex, "basic"], ctx))

    assert {:error, -8, _} = Methods.call("getblockfilter", [bh_hex, "extended"], ctx)
  end

  test "Esplora REST answers 503 instead of crashing when a node service is unavailable" do
    ctx = %{
      chain_state: :no_such_cs_for_rest,
      headers: :no_such_hs_for_rest,
      mempool: :no_such_mp_for_rest,
      params: @p,
      scripthash_index: nil
    }

    for path <- ["/blocks/tip/height", "/mempool"] do
      conn = Plug.Test.conn(:get, path) |> Esplora.call(Esplora.init(%{ctx: ctx}))
      assert conn.status == 503
    end
  end

  test "getnetworkinfo reports asmap_version and getpeerinfo reports mapped_as when ASMap is enabled",
       %{tmp_dir: dir} do
    {:ok, asmap} = ASMap.load(@asmap_raw_path)
    # Core feature_asmap.py VERSION for vendor/bitcoin/src/test/data/asmap.raw
    expected_version = "55dcec00c72b8a33a271dad20271e14cfbe5526aa1dc12e2559f30c376d85a35"

    sup = start_supervised!({DynamicSupervisor, strategy: :one_for_one})
    am = start_supervised!({Exnode.P2P.AddrMan, path: Path.join(dir, "peers.dat"), asmap: asmap})

    node = %{
      params: @p,
      addrman: am,
      asmap: asmap,
      services: 9,
      user_agent: "/exnode:0.1.0/",
      headers: nil,
      sync: nil
    }

    cm =
      start_supervised!(
        {Connman,
         node: node,
         peer_sup: sup,
         max_outbound_full_relay: 0,
         max_block_relay: 0,
         max_connections: 10}
      )

    p_as1000 = spawn_info_stub()
    p_as2 = spawn_info_stub()
    p_local = spawn_info_stub()
    on_exit(fn -> for p <- [p_as1000, p_as2, p_local], do: Process.exit(p, :kill) end)

    Connman.register_inbound(cm, p_as1000, {"250.1.0.1", 50_001})
    Connman.register_inbound(cm, p_as2, {"101.2.0.1", 50_002})
    Connman.register_inbound(cm, p_local, {"127.0.0.1", 50_003})

    base_ctx = %{
      connman: cm,
      params: @p,
      services: 9,
      user_agent: "/exnode:0.1.0/"
    }

    # Without asmap: asmap_version and mapped_as are omitted.
    assert {:ok, net_no_asmap} = decode_rpc(Methods.call("getnetworkinfo", [], base_ctx))
    refute Map.has_key?(net_no_asmap, "asmap_version")

    assert {:ok, peers_no_asmap} = decode_rpc(Methods.call("getpeerinfo", [], base_ctx))
    assert length(peers_no_asmap) == 3
    refute Enum.any?(peers_no_asmap, &Map.has_key?(&1, "mapped_as"))

    # With asmap: getnetworkinfo includes asmap_version and getpeerinfo includes mapped_as
    # only for peers that map to a non-zero ASN.
    asmap_ctx = Map.put(base_ctx, :asmap, asmap)
    assert {:ok, net_asmap} = decode_rpc(Methods.call("getnetworkinfo", [], asmap_ctx))
    assert net_asmap["asmap_version"] == expected_version

    assert {:ok, peers_asmap} = decode_rpc(Methods.call("getpeerinfo", [], asmap_ctx))
    by_addr = Map.new(peers_asmap, &{&1["addr"], &1})
    assert by_addr["250.1.0.1:50001"]["mapped_as"] == 1000
    assert by_addr["101.2.0.1:50002"]["mapped_as"] == 2
    refute Map.has_key?(by_addr["127.0.0.1:50003"], "mapped_as")
  end

  test "Exnode.Node boots with asmap: path and exposes asmap_version via RPC", %{tmp_dir: dir} do
    u = System.unique_integer([:positive])
    node_name = :"AsmapNode#{u}"
    rpc_port = Exnode.Test.Node.free_port()

    # Copy asmap.raw into <datadir>/regtest/custom.asmap to exercise relative path resolution.
    chain_dir = Path.join(dir, "regtest")
    File.mkdir_p!(chain_dir)
    File.cp!(@asmap_raw_path, Path.join(chain_dir, "custom.asmap"))

    {:ok, _pid} =
      start_supervised!(
        {Exnode.Node,
         name: node_name,
         chain: :regtest,
         datadir: dir,
         asmap: "custom.asmap",
         connect: [],
         max_outbound_full_relay: 0,
         max_block_relay: 0,
         snapshots: false,
         gc_probe: false,
         rpc_port: rpc_port,
         rpc_user: "u",
         rpc_password: "p"}
      )
      |> then(&{:ok, &1})

    n = Exnode.Node.names(node_name)
    {:ok, asmap} = ASMap.load(@asmap_raw_path)

    # Verify via direct HTTP JSON-RPC against the running node's RPC server.
    %{"result" => result} = rpc_call(rpc_port, "getnetworkinfo", [])
    assert result["asmap_version"] == ASMap.version_hex(asmap)

    # Also confirm Connman received the ASMap by registering an inbound peer and checking its group.
    p = spawn_info_stub()
    on_exit(fn -> Process.exit(p, :kill) end)
    Connman.register_inbound(n.connman, p, {"250.1.0.1", 50_010})
    assert Connman.peers(n.connman)[p].group == <<2, 1000::little-32>>

    # Confirm getpeerinfo via live RPC also reports mapped_as == 1000.
    %{"result" => peers} = rpc_call(rpc_port, "getpeerinfo", [])
    assert [%{"addr" => "250.1.0.1:50010", "mapped_as" => 1000}] = peers

    # Tilde-prefixed paths expand against HOME rather than <datadir>/<chain>.
    err =
      assert_raise ArgumentError, fn ->
        Exnode.Node.resolve_asmap!("~/exnode_nonexistent_asmap.dat", chain_dir)
      end

    assert err.message =~ Path.expand("~/exnode_nonexistent_asmap.dat")
    refute err.message =~ Path.join(chain_dir, "~")
  end

  defp spawn_info_stub do
    spawn(fn -> info_stub_loop() end)
  end

  defp info_stub_loop do
    receive do
      {:"$gen_call", from, :info} ->
        GenServer.reply(from, %{})
        info_stub_loop()
    end
  end

  defp rpc_call(port, method, params) do
    body = Jason.encode!(%{jsonrpc: "2.0", id: 1, method: method, params: params})
    auth = "Basic " <> Base.encode64("u:p")

    {:ok, sock} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false], 2_000)

    req =
      "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: #{auth}\r\n" <>
        "Content-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n" <>
        "Connection: close\r\n\r\n" <> body

    :ok = :gen_tcp.send(sock, req)
    resp = recv_all(sock, "")
    :gen_tcp.close(sock)

    [_headers, json_body] = String.split(resp, "\r\n\r\n", parts: 2)
    Jason.decode!(json_body)
  end

  defp recv_all(sock, acc) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> recv_all(sock, acc <> chunk)
      {:error, :closed} -> acc
    end
  end
end
