defmodule Exnode.DoS.BlockStallingTest do
  @moduledoc """
  Regression: an attacker that announces the real chain, is asked for the
  window's first 16 blocks and withholds only the first, keeps free slots
  and so is itself window-blocked on every request. It used to be exempt
  from stall detection for that reason, and IBD sat still until the generic
  600 s download timeout, once per window. Like Core it must be disconnected
  after the stall timeout (2 s), and the honest peer asked for the block.
  """
  use Exnode.Lab
  @moduletag :dos

  # The download window: no block above it is asked for until the first connects.
  @window 1024

  scenario "a peer withholding the window's first block is disconnected as a staller",
    nodes: [a: :exnode] do
    chain = Chain.mine(Chain.new(), @window + 76)
    first = Chain.at(chain, 1)
    hash = first.header.hash

    bad = peer(net.a, name: "bad", chain: chain, withhold: [first])
    tick(net)
    assert_sent(bad, {:getdata, [%{hash: ^hash} | _]})

    good = peer(net.a, name: "good", chain: chain)
    assert_served([bad, good], Chain.slice(chain, 2..@window))
    assert rpc!(net.a, "getblockcount") == 0
    refute_sent(good, {:getdata, [%{hash: ^hash} | _]})

    advance(net, seconds: 4)
    assert_disconnected(bad, :block_stalling)

    assert_tip(net.a, chain)
  end
end
