defmodule Exnode.Functional.TxRequestTest do
  @moduledoc "When a node asks for an announced transaction."
  use Exnode.Lab

  # An hour after genesis: out of IBD, when tx invs are not ignored.
  @t0 Exnode.ChainParams.get(:regtest).genesis.header.time + 3600

  # Core times tx requests on NodeClock (GetTime in ProcessMessage "inv" and
  # SendMessages), which setmocktime sets. Only the mock time moves here: the
  # monotonic clock stands still, so a delay measured on it would never pass.
  scenario "an inbound peer's tx is requested 2 s after its inv, on the mock time",
    nodes: [a: :exnode],
    time: @t0 do
    peer = peer(net.a, version: %{relay: true})
    hash = :crypto.hash(:sha256, "a tx nobody has")

    # Inbound: not preferred, so the request waits (Core NONPREF_PEER_TX_DELAY).
    deliver(peer, {:inv, [%{type: :tx, hash: hash}]})
    sync(peer)

    rpc!(net.a, "setmocktime", [@t0 + 1])
    tick(net)
    refute_sent(peer, {:getdata, _})

    rpc!(net.a, "setmocktime", [@t0 + 2])
    tick(net)
    assert_sent(peer, {:getdata, [%{hash: ^hash}]})
  end
end
