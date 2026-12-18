defmodule Exnode.RPC.AddConnectionTest do
  @moduledoc """
  `addconnection` (Core v32.1 `rpc/net.cpp`, regtest only) and
  `Connman.add_connection/4` (Core `CConnman::AddConnection`): a node started
  with `connect: []` (`--noconnect`) dials the given address with the given
  connection type, outside address-book selection, within the type's slots
  and the automatic outbound ones they share, and opens nothing else.
  """
  use ExUnit.Case, async: true
  import ExUnit.CaptureLog

  alias Exnode.ChainParams
  alias Exnode.P2P.Connman
  alias Exnode.RPC.Methods

  @moduletag :tmp_dir
  @p ChainParams.get(:regtest)

  defp start_node(dir) do
    name = :"AddConnNode#{System.unique_integer([:positive])}"
    rpc_port = Exnode.Test.Node.free_port()

    start_supervised!(
      {Exnode.Node,
       name: name,
       chain: :regtest,
       datadir: dir,
       connect: [],
       max_outbound_full_relay: 1,
       max_block_relay: 1,
       snapshots: false,
       gc_probe: false,
       rpc_port: rpc_port,
       rpc_user: "u",
       rpc_password: "p"}
    )

    {Exnode.Node.names(name), rpc_port}
  end

  # A local listener standing in for the peer: {listen socket, "127.0.0.1:port"}.
  defp listener do
    {:ok, l} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(l)
    {l, "127.0.0.1:#{port}"}
  end

  # The node dials `l`; returns the first bytes it sends.
  defp accept_first_bytes(l) do
    assert {:ok, sock} = :gen_tcp.accept(l, 5_000)
    assert {:ok, bytes} = :gen_tcp.recv(sock, 24, 5_000)
    bytes
  end

  defp v1_version?(<<magic::binary-4, "version", 0::40, _::binary>>), do: magic == @p.magic
  defp v1_version?(_), do: false

  test "dials each connection type within its slots, and nothing on its own", %{tmp_dir: dir} do
    capture_log(fn ->
      {n, rpc} = start_node(dir)

      {l1, a1} = listener()

      assert %{"result" => %{"address" => ^a1, "connection_type" => "outbound-full-relay"}} =
               rpc_call(rpc, "addconnection", [a1, "outbound-full-relay", false])

      assert v1_version?(accept_first_bytes(l1))

      %{"result" => [peer]} = rpc_call(rpc, "getpeerinfo", [])
      assert peer["addr"] == a1
      assert peer["connection_type"] == "outbound-full-relay"
      refute peer["inbound"]

      # The type's own slots are full.
      {l2, a2} = listener()

      assert %{"error" => %{"code" => -34, "message" => msg}} =
               rpc_call(rpc, "addconnection", [a2, "outbound-full-relay", false])

      assert msg == "Error: Already at capacity for specified connection type."

      # Named parameters, as in Core.
      {l3, a3} = listener()

      assert %{"result" => %{"connection_type" => "block-relay-only"}} =
               rpc_call(rpc, "addconnection", %{
                 "address" => a3,
                 "connection_type" => "block-relay-only",
                 "v2transport" => false
               })

      assert v1_version?(accept_first_bytes(l3))

      assert %{"error" => %{"code" => -34}} =
               rpc_call(rpc, "addconnection", [a2, "block-relay-only", false])

      # An address already connected is not dialled again (no slot is used).
      assert %{"result" => _} = rpc_call(rpc, "addconnection", [a1, "feeler", false])

      # Feelers have no slots of their own, only the shared extra one. A v2
      # connection opens with the 64-byte ElligatorSwift key, not a version.
      {l4, a4} = listener()
      assert %{"result" => _} = rpc_call(rpc, "addconnection", [a4, "feeler", true])
      refute v1_version?(accept_first_bytes(l4))

      assert %{"error" => %{"code" => -34}} =
               rpc_call(rpc, "addconnection", [a2, "feeler", false])

      # connect: [] (--noconnect): a tick opens no connection of its own.
      send(n.connman, :tick)

      assert n.connman |> Connman.peers() |> Map.values() |> Enum.map(& &1.type) |> Enum.sort() ==
               [:block_relay, :feeler, :outbound_full_relay]

      assert {:error, :timeout} = :gen_tcp.accept(l2, 300)
    end)
  end

  test "argument and mode errors" do
    ctx = %{params: @p, connman: :unused, services: 9}
    args = ["127.0.0.1:1", "outbound-full-relay", false]

    assert {:error, -1, "addconnection is for regression testing (-regtest mode) only."} =
             Methods.call("addconnection", args, %{ctx | params: ChainParams.get(:mainnet)})

    assert {:error, -3, _} = Methods.call("addconnection", [], ctx)
    assert {:error, -3, _} = Methods.call("addconnection", ["127.0.0.1:1", 1, false], ctx)
    # v2transport is required, as in Core.
    assert {:error, -3, _} =
             Methods.call("addconnection", ["127.0.0.1:1", "outbound-full-relay"], ctx)

    for t <- ["inbound", "manual", "outbound"] do
      assert {:error, -8, "Error: Invalid connection_type" <> _} =
               Methods.call("addconnection", ["127.0.0.1:1", t, false], ctx)
    end

    assert {:error, -8, "Error: addr-fetch connections are not supported"} =
             Methods.call("addconnection", ["127.0.0.1:1", "addr-fetch", false], ctx)

    assert {:error, -8,
            "Error: Adding v2transport connections requires -v2transport init flag" <> _} =
             Methods.call("addconnection", ["127.0.0.1:1", "outbound-full-relay", true], ctx)

    assert {:error, -8, "Error: Invalid address" <> _} =
             Methods.call("addconnection", ["127.0.0.1:99999", "outbound-full-relay", false], ctx)

    assert {:error, -31, _} = Methods.call("addconnection", args, %{ctx | connman: nil})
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
