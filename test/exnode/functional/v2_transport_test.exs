defmodule Exnode.Functional.V2TransportTest do
  @moduledoc """
  The v2 transport (BIP324) between two nodes, exnode and bitcoind in either
  role: `b` dials `a`, and dials again when a connection ends.
  """
  use Exnode.Lab

  # Their connection as `node` sees it, once the handshake is done. A net's
  # scripted peers are the ones with this user agent.
  defp link(node) do
    Enum.find(rpc!(node, "getpeerinfo"), &(&1["subver"] not in ["", "/fake/"]))
  end

  defp await_link(net) do
    await(net, "a connection", fn ->
      with %{} = a <- link(net.a), %{} = b <- link(net.b), do: {a, b}
    end)
  end

  # Blocks from `a` reach `b`.
  defp blocks_flow(net) do
    chain = Chain.mine(Chain.recent(), 10)

    for chain <- [chain, Chain.mine(chain, 3)] do
      peer(net.a, chain: chain)
      await(net, "b at height #{chain.height}", fn -> tip?(net.b, chain) end)
    end
  end

  defp transport(link), do: link["transport_protocol_type"]

  matrix "is used when both sides have it: one session", [:a, b: [connect: [:a]]] do
    {a, b} = await_link(net)
    assert {transport(a), transport(b)} == {"v2", "v2"}
    assert a["inbound"] and not b["inbound"]
    assert a["session_id"] =~ ~r/^[0-9a-f]{64}$/
    assert a["session_id"] == b["session_id"]
    assert "P2P_V2" in a["servicesnames"] and "P2P_V2" in b["servicesnames"]
    blocks_flow(net)
  end

  matrix "falls back to v1 when the side dialed has only that",
    a: [v2: false],
    b: [connect: [:a]] do
    {a, b} = await_link(net)
    assert {transport(a), transport(b)} == {"v1", "v1"}
    assert {a["session_id"], b["session_id"]} == {"", ""}
    refute "P2P_V2" in b["servicesnames"]
    blocks_flow(net)
  end

  matrix "is not needed of a node that dials", [:a, b: [connect: [:a], v2: false]] do
    {a, b} = await_link(net)
    assert {transport(a), transport(b)} == {"v1", "v1"}
    refute "P2P_V2" in a["servicesnames"]
    blocks_flow(net)
  end
end
