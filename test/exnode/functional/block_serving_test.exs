defmodule Exnode.Functional.BlockServingTest do
  @moduledoc "A node tells its peers only of blocks it can also give them."
  use Exnode.Lab

  # A block the node connected cannot be served until it is committed. Here
  # commits are held back; on a slow disk they just take long.
  scenario "blocks are neither announced nor in headers until they are committed",
    nodes: [a: {:exnode, commit_at_tip: false}] do
    chain = Chain.mine(Chain.recent(), 5)
    bob = peer(net.a, name: "bob")
    peer(net.a, chain: chain)
    advance(net, seconds: 3)
    assert Exnode.Chain.State.view_tip(Exnode.Chain.State.view(net.a.n.chain_state)).height == 5
    refute_sent(bob, {:inv, _})
    deliver(bob, {:getheaders, %{version: 70016, locator: [<<1::256>>], hash_stop: <<0::256>>}})
    assert_sent(bob, {:headers, []})

    :ok = Exnode.Chain.State.commit_now(net.a.n.chain_state)
    advance(net, seconds: 1)
    hash = Chain.tip(chain).hash
    assert_sent(bob, {:inv, [%{type: :block, hash: ^hash}]})
    deliver(bob, {:getdata, [%{type: :block, witness: true, hash: hash}]})
    assert_sent(bob, {:block, _})
  end
end
