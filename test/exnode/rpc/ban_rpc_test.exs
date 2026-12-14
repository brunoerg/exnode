defmodule Exnode.RPC.BanRPCTest do
  @moduledoc """
  JSON-RPC tests for `setban`, `listbanned`, `clearbanned`, and
  `disconnectnode` (Core v32.1 `rpc/net.cpp` shapes, named parameters, error
  codes, and interaction with `Connman` / `banlist.json`).
  """
  use ExUnit.Case, async: true
  import Exnode.Test.Wait

  alias Exnode.{ChainParams, Clock}
  alias Exnode.P2P.{BanList, BanMan, Connman, NetAddr}
  alias Exnode.RPC.{Methods, Server}

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)
  @now 1_800_000_000

  defp start_rpc_env(dir, opts \\ []) do
    c = Clock.new()
    Clock.set(c, @now)
    {:ok, sup} = DynamicSupervisor.start_link(strategy: :one_for_one)
    ban_path = Path.join(dir, "banlist.json")

    node_map = %{
      params: @p,
      addrman: nil,
      services: 9,
      nonce: 1,
      user_agent: "/exnode:0.1.0/",
      headers: nil,
      sync: nil
    }

    {:ok, bm} =
      BanMan.start_link(
        [
          magic: @p.magic,
          banlist_path: ban_path,
          clock: c
        ] ++ Keyword.take(opts, [:bantime, :static_bans])
      )

    {:ok, cm} =
      Connman.start_link(
        [
          node: node_map,
          peer_sup: sup,
          banman: bm,
          connect: [],
          magic: @p.magic,
          max_connections: 20,
          clock: c
        ] ++ Keyword.drop(opts, [:bantime, :static_bans])
      )

    ctx = %{
      params: @p,
      banman: bm,
      connman: cm,
      clock: c,
      services: 9,
      user_agent: "/exnode:0.1.0/"
    }

    %{ctx: ctx, bm: bm, cm: cm, clock: c, ban_path: ban_path}
  end

  defp decode_rpc({:ok, val}), do: {:ok, Jason.decode!(Jason.encode!(val))}
  defp decode_rpc(err), do: err

  defp rpc_post(ctx, body_map) do
    auth = [{"__cookie__", "secret"}]
    header = "Basic " <> Base.encode64("__cookie__:secret")

    conn =
      Plug.Test.conn(:post, "/", Jason.encode!(body_map))
      |> Plug.Conn.put_req_header("authorization", header)
      |> Plug.Conn.put_req_header("content-type", "application/json")
      |> Server.call(Server.init(%{ctx: ctx, auth: auth}))

    {conn.status, Jason.decode!(conn.resp_body)}
  end

  test "setban add/remove, listbanned field order/values, and clearbanned", %{tmp_dir: dir} do
    %{ctx: ctx, cm: cm, clock: c, ban_path: ban_path} = start_rpc_env(dir, bantime: 3_600)

    assert {:ok, []} = decode_rpc(Methods.call("listbanned", [], ctx))

    # Add single IP with default bantime, CIDR with relative bantime, IPv6 with absolute timestamp.
    assert {:ok, nil} = Methods.call("setban", ["192.0.2.5", "add"], ctx)
    assert {:ok, nil} = Methods.call("setban", ["198.51.100.42/24", "add", 600], ctx)

    assert {:ok, nil} =
             Methods.call("setban", ["2001:db8:abcd::1/32", "add", @now + 7_200, true], ctx)

    # Verify JSON key order and exact Core fields on listbanned.
    Clock.advance(c, 100)
    {:ok, raw_list} = Methods.call("listbanned", [], ctx)
    encoded = Jason.encode!(raw_list)
    decoded = Jason.decode!(encoded)

    assert Enum.map(decoded, & &1["address"]) == [
             "192.0.2.5/32",
             "198.51.100.0/24",
             "2001:db8::/32"
           ]

    assert Enum.at(decoded, 0) == %{
             "address" => "192.0.2.5/32",
             "ban_created" => @now,
             "banned_until" => @now + 3_600,
             "ban_duration" => 3_600,
             "time_remaining" => 3_500
           }

    assert Enum.at(decoded, 1) == %{
             "address" => "198.51.100.0/24",
             "ban_created" => @now,
             "banned_until" => @now + 600,
             "ban_duration" => 600,
             "time_remaining" => 500
           }

    # Exact Core key ordering.
    assert encoded =~
             ~r/"address":"192\.0\.2\.5\/32","ban_created":\d+,"banned_until":\d+,"ban_duration":3600,"time_remaining":3500/

    # Persisted to banlist.json.
    assert {:ok, on_disk} = BanList.read_file(ban_path, @now + 100)
    assert BanList.size(on_disk) == 3

    # Remove single entry.
    assert {:ok, nil} = Methods.call("setban", ["198.51.100.0/24", "remove"], ctx)
    refute Connman.banned?(cm, {"198.51.100.1", 8333})
    assert {:ok, remaining} = decode_rpc(Methods.call("listbanned", [], ctx))
    assert length(remaining) == 2

    # Clear all dynamic bans.
    assert {:ok, nil} = Methods.call("clearbanned", [], ctx)
    assert {:ok, []} = decode_rpc(Methods.call("listbanned", [], ctx))
    refute Connman.banned?(cm, {"192.0.2.5", 8333})

    # Tor v3 .onion address works via setban too.
    onion = NetAddr.onion_string(:binary.copy(<<0x33>>, 32))
    assert {:ok, nil} = Methods.call("setban", [onion, "add", 1_200], ctx)
    assert Connman.banned?(cm, {onion, 8333})
    assert {:ok, [%{"address" => ^onion}]} = decode_rpc(Methods.call("listbanned", [], ctx))
  end

  test "setban error codes match Bitcoin Core", %{tmp_dir: dir} do
    %{ctx: ctx} = start_rpc_env(dir)

    # Invalid IP/subnet -> -30.
    assert {:error, -30, "Error: Invalid IP/Subnet"} =
             Methods.call("setban", ["not-an-ip", "add"], ctx)

    assert {:error, -30, "Error: Invalid IP/Subnet"} =
             Methods.call("setban", ["example.com", "add"], ctx)

    # Invalid command -> -8.
    assert {:error, -8, _} = Methods.call("setban", ["192.0.2.1", "bogus"], ctx)

    # Wrong arg types -> -3.
    assert {:error, -3, _} = Methods.call("setban", [123, "add"], ctx)
    assert {:error, -3, _} = Methods.call("setban", ["192.0.2.1", "add", "60"], ctx)
    assert {:error, -3, _} = Methods.call("setban", ["192.0.2.1", "add", 60, "yes"], ctx)

    # Past absolute timestamp -> -8.
    assert {:error, -8, "Error: Absolute timestamp is in the past"} =
             Methods.call("setban", ["192.0.2.1", "add", @now - 1, true], ctx)

    # Already banned -> -23 (both exact subnet and single IP within banned subnet).
    assert {:ok, nil} = Methods.call("setban", ["192.0.2.0/24", "add"], ctx)

    assert {:error, -23, "Error: IP/Subnet already banned"} =
             Methods.call("setban", ["192.0.2.0/24", "add"], ctx)

    assert {:error, -23, "Error: IP/Subnet already banned"} =
             Methods.call("setban", ["192.0.2.99", "add"], ctx)

    # Removing an address not manually banned -> -30.
    assert {:error, -30, msg} = Methods.call("setban", ["203.0.113.1", "remove"], ctx)
    assert msg =~ "Unban failed"

    # Missing banman -> -31.
    no_p2p = Map.delete(ctx, :banman)
    assert {:error, -31, _} = Methods.call("listbanned", [], no_p2p)
    assert {:error, -31, _} = Methods.call("clearbanned", [], no_p2p)
    assert {:error, -31, _} = Methods.call("setban", ["192.0.2.1", "add"], no_p2p)
  end

  test "setban disconnects matching active peers and disconnectnode disconnects by address or stable nodeid",
       %{tmp_dir: dir} do
    %{ctx: ctx, cm: cm} = start_rpc_env(dir)
    parent = self()

    spawn_peer = fn label ->
      spawn(fn ->
        receive do
          {:disconnect, reason} -> send(parent, {:disconnected, label, reason})
        end
      end)
    end

    p1 = spawn_peer.(:v4)
    p2 = spawn_peer.(:v6)
    p3 = spawn_peer.(:ban_target)

    assert :ok = Connman.register_inbound(cm, p1, {"198.51.100.10", 50_001})
    assert :ok = Connman.register_inbound(cm, p2, {"2001:db8::1", 50_002})
    assert :ok = Connman.register_inbound(cm, p3, {"203.0.113.5", 50_003})

    {:ok, peers_info} = decode_rpc(Methods.call("getpeerinfo", [], ctx))
    by_addr = Map.new(peers_info, &{&1["addr"], &1["id"]})

    assert Map.has_key?(by_addr, "198.51.100.10:50001")
    assert Map.has_key?(by_addr, "[2001:db8::1]:50002")
    assert Map.has_key?(by_addr, "203.0.113.5:50003")

    # disconnectnode by address (IPv4).
    assert {:ok, nil} = Methods.call("disconnectnode", ["198.51.100.10:50001"], ctx)
    assert_receive {:disconnected, :v4, :disconnected}, 1_000
    wait_until(fn -> not Map.has_key?(Connman.peers(cm), p1) end)

    # disconnectnode by stable nodeid (via positional empty address, matching Core).
    v6_id = by_addr["[2001:db8::1]:50002"]
    assert {:ok, nil} = Methods.call("disconnectnode", ["", v6_id], ctx)
    assert_receive {:disconnected, :v6, :disconnected}, 1_000
    wait_until(fn -> not Map.has_key?(Connman.peers(cm), p2) end)

    # disconnectnode errors: unknown node (-29), both or neither arg (-32602).
    assert {:error, -29, "Node not found in connected nodes"} =
             Methods.call("disconnectnode", ["198.51.100.10:50001"], ctx)

    assert {:error, -32602, _} = Methods.call("disconnectnode", [], ctx)
    assert {:error, -32602, _} = Methods.call("disconnectnode", [""], ctx)
    assert {:error, -32602, _} = Methods.call("disconnectnode", ["203.0.113.5:50003", 99], ctx)

    # setban still succeeds and persists even if Connman is unavailable during disconnect_subnet.
    dead_cm_ctx = %{ctx | connman: :nonexistent_connman_for_ban_rpc_test}
    assert {:ok, nil} = Methods.call("setban", ["192.0.2.200", "add"], dead_cm_ctx)
    assert BanMan.banned?(ctx.banman, {"192.0.2.200", 8333})

    # setban disconnects remaining matching peer.
    assert {:ok, nil} = Methods.call("setban", ["203.0.113.0/24", "add"], ctx)
    assert_receive {:disconnected, :ban_target, :banned}, 1_000
    wait_until(fn -> not Map.has_key?(Connman.peers(cm), p3) end)
  end

  test "HTTP JSON-RPC supports named params for setban and disconnectnode", %{tmp_dir: dir} do
    %{ctx: ctx, cm: cm} = start_rpc_env(dir)
    parent = self()

    peer =
      spawn(fn ->
        receive do
          {:disconnect, reason} -> send(parent, {:disconnected, reason})
        end
      end)

    assert :ok = Connman.register_inbound(cm, peer, {"192.0.2.77", 50_123})
    peer_id = Connman.peers(cm)[peer].id

    {200, %{"jsonrpc" => "2.0", "id" => 1, "result" => nil}} =
      rpc_post(ctx, %{
        "jsonrpc" => "2.0",
        "id" => 1,
        "method" => "setban",
        "params" => %{
          "subnet" => "198.51.100.0/24",
          "command" => "add",
          "bantime" => 1_800,
          "absolute" => false
        }
      })

    assert Connman.banned?(cm, {"198.51.100.99", 8333})

    {200, %{"jsonrpc" => "2.0", "id" => 2, "result" => nil}} =
      rpc_post(ctx, %{
        "jsonrpc" => "2.0",
        "id" => 2,
        "method" => "disconnectnode",
        "params" => %{"nodeid" => peer_id}
      })

    assert_receive {:disconnected, :disconnected}, 1_000
  end
end
