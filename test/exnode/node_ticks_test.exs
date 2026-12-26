defmodule Exnode.NodeTicksTest do
  @moduledoc """
  `Exnode.Node.tick/1` runs the periodic work of the chain state and the
  indexes too, and a clock with manual ticks leaves it all to that call.
  """
  use Exnode.NodeCase

  alias Exnode.Chain.State
  alias Exnode.{Clock, Node}
  alias Exnode.Index.{BlockFilter, Scripthash}
  alias Exnode.Lab.Chain

  # The indexes' own timers fire every 200 ms.
  @quiet_ms 500

  test "the indexes follow the chain on a tick, and not before", %{tmp_dir: dir} do
    clock = Clock.new(manual_ticks: true)
    node = TestNode.start(dir, clock: clock, block_filter_index: true, index_scripthash: true)
    chain = Chain.mine(Chain.new(), 5)

    tips = fn ->
      {height(BlockFilter, node.n.filter_index), height(Scripthash, node.n.scripthash_index)}
    end

    before = tips.()

    TestNode.load_chain(node, Chain.slice(chain, 1..5))
    assert State.tip(node.n.chain_state).height == 5
    Process.sleep(@quiet_ms)
    assert tips.() == before

    :ok = Node.tick(node.name)
    assert tips.() == {5, 5}
  end

  test "schedule_tick sends nothing on a clock with manual ticks" do
    :ok = Clock.schedule_tick(Clock.new(manual_ticks: true), 0)
    refute_receive :tick, 20

    for clock <- [nil, Clock.new()] do
      :ok = Clock.schedule_tick(clock, 0)
      assert_receive :tick, 30_000
    end
  end

  defp height(module, server), do: server |> module.tip() |> elem(0)
end
