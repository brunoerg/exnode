defmodule Exnode.Functional.LabTest do
  @moduledoc "The functional test framework itself (`Exnode.Lab`), above all that it fails when it should."
  use Exnode.Lab

  require Logger

  alias Exnode.Chain.State, as: ChainState
  alias Exnode.Lab.{OsNode, Timeline}

  @regtest Exnode.ChainParams.get(:regtest)
  @one_node [nodes: [a: :exnode]]

  describe "Chain" do
    test "the same calls build the same blocks; a fork keeps the base and changes the rest" do
      chain = Chain.mine(Chain.new(), 10)
      assert chain == Chain.new() |> Chain.mine(4) |> Chain.mine(6)

      fork = chain |> Chain.fork(7, "b") |> Chain.mine(5)
      assert fork.height == 12
      assert Chain.slice(fork, 1..7) == Chain.slice(chain, 1..7)
      assert Chain.at(fork, 8).header.prev_hash == Chain.at(chain, 7).header.hash
      assert Chain.at(fork, 8).header.hash != Chain.at(chain, 8).header.hash
      assert Chain.block(fork, Chain.at(chain, 8).header.hash) == nil
    end

    test "headers_after: from the first locator hash on the chain, to the stop hash" do
      chain = Chain.mine(Chain.new(), 10)
      fork = chain |> Chain.fork(5, "b") |> Chain.mine(9)
      heights = fn headers -> Enum.map(headers, &chain.heights[&1.hash]) end

      assert heights.(Chain.headers_after(chain, [])) == Enum.to_list(1..10)
      assert Chain.headers_after(chain, [Chain.tip(chain).hash]) == []

      locator = [Chain.tip(fork).hash, Chain.at(chain, 5).header.hash, @regtest.genesis_hash]
      assert heights.(Chain.headers_after(chain, locator)) == Enum.to_list(6..10)

      stop = Chain.at(chain, 8).header.hash
      assert heights.(Chain.headers_after(chain, locator, stop)) == Enum.to_list(6..8)
    end
  end

  scenario "a node follows a peer's chain, then a longer branch of another peer", @one_node do
    chain = Chain.mine(Chain.new(), 20)
    peer(net.a, chain: chain)
    tick(net)
    assert_tip(net.a, chain)

    longer = chain |> Chain.fork(15, "b") |> Chain.mine(10)
    peer(net.a, chain: longer)
    tick(net)
    assert_tip(net.a, longer)
  end

  scenario "a peer still serves earlier blocks after announcing an equal-work fork", @one_node do
    base = Chain.mine(Chain.new(), 5)
    fork = base |> Chain.fork(2, "b") |> Chain.mine(3)

    # Announce base, then immediately announce an equal-work fork before the
    # node downloads base: the node keeps its first-seen header tip (base)
    # and requests base's blocks from the same peer.
    peer = peer(net.a, chain: base)
    announce(peer, fork)
    tick(net)
    assert_tip(net.a, base)
  end

  # An hour after genesis: out of IBD, when blocks are announced.
  @t0 @regtest.genesis.header.time + 3600

  scenario "blocks travel from node to node, and only when the clock is ticked",
    nodes: [a: :exnode, b: :exnode, c: :exnode],
    time: @t0 do
    for {from, to} <- [{net.b, net.a}, {net.c, net.b}] do
      connect(from, to)
    end

    chain = Chain.mine(Chain.new(), 3)
    peer(net.a, chain: chain)
    assert_tip(net.c, Chain.new())

    advance(net, seconds: 5)
    for node <- net.nodes, do: assert_tip(node, chain)
  end

  scenario "with manual ticks an idle net stays idle, however long it takes", @one_node do
    peer = peer(net.a)

    pids = Exnode.Lab.Idle.members(net.lab)
    for pid <- pids, do: :erlang.trace(pid, true, [:receive])
    # Real time, longer than the nodes' own P2P timers.
    Process.sleep(1_200)
    for pid <- pids, do: :erlang.trace(pid, false, [:receive])
    assert received() == []
    refute_sent(peer, {:getdata, _})
  end

  # The traced messages, but for OTP's: idle supervisors hibernate on a timer
  # and after a `receive` timeout (traced as `:timeout`).
  defp received do
    receive do
      {:trace, _, :receive, :timeout} ->
        received()

      {:trace, _, :receive, {:timeout, timer, tag}}
      when is_reference(timer) and is_reference(tag) ->
        received()

      {:trace, pid, :receive, msg} ->
        [{pid, msg} | received()]
    after
      0 -> []
    end
  end

  scenario "RPC errors are returned by rpc/3 and fail the test in rpc!/3", @one_node do
    assert {:error, -8, "Block height out of range"} = rpc(net.a, "getblockhash", [1])

    assert_raise ExUnit.AssertionError, ~r/getblockhash failed/, fn ->
      rpc!(net.a, "getblockhash", [1])
    end
  end

  scenario "assert_sent and refute_sent: order, cursor and failures", @one_node do
    peer = peer(net.a, name: "p")
    assert_sent(peer, :verack)
    refute_sent(peer, {:version, _})
    deliver(peer, [{:ping, 1}, {:ping, 2}])
    assert_sent(peer, {:pong, nonce} when nonce > 1)

    error = assert_raise(ExUnit.AssertionError, fn -> assert_sent(peer, {:pong, 1}) end)
    assert error.message =~ "p was not sent {:pong, 1}"

    deliver(peer, {:ping, 3})

    assert_raise ExUnit.AssertionError, ~r/p was sent pong 3/, fn ->
      refute_sent(peer, {:pong, 3})
    end
  end

  scenario "a disconnection: its reason, and no silent pass afterwards", @one_node do
    peer = peer(net.a, name: "p")
    # Core disconnects a peer that sends an empty getblocktxn.
    deliver(peer, {:getblocktxn, <<0::256, 0>>})
    assert_disconnected(peer, :empty_getblocktxn)

    assert_raise ExUnit.AssertionError, ~r/not :other/, fn ->
      assert_disconnected(peer, :other)
    end

    assert_raise ExUnit.AssertionError, ~r/disconnected/, fn -> refute_sent(peer, {:tx, _}) end
  end

  describe "nodes that are OS processes" do
    @os_node [nodes: [a: :exnode_os]]

    scenario "exnode stops in order when asked, and starts again on its data", @os_node do
      chain = Chain.mine(Chain.recent(), 5)
      peer = peer(net.a, chain: chain)
      assert_tip(net.a, chain)

      assert stop(net.a) == 0
      assert_disconnected(peer)
      assert OsNode.status(net.a.os) == :stopped
      start(net.a)
      assert_tip(net.a, chain)
    end

    scenario "what needs a finished state or the clock raises", @os_node do
      peer = peer(net.a)

      for step <- [&tick/1, &advance(&1, seconds: 1)],
          do: assert_raise(ArgumentError, fn -> step.(net) end)

      assert_raise ArgumentError, ~r/real time/, fn -> refute_sent(peer, {:tx, _}) end
    end

    test "a scenario fails when one exits by itself, with its output in the timeline", ctx do
      {message, timeline} =
        failure(ctx, @os_node, fn net ->
          {:ok, _} = rpc(net.a, "getblockcount")
          System.cmd("pkill", ["-KILL", "-f", net.a.dir])
          await(net, "its end", fn -> OsNode.status(net.a.os) != :running end)
        end)

      assert message =~ "a exited with 137"
      assert timeline =~ ~r/ a +.*listening for peers/
      assert timeline =~ "exited 137"
    end

    test "a scenario fails when one does not start, with what it printed", ctx do
      {message, _} =
        failure(ctx, [nodes: [a: {:exnode_os, args: ["--ban", "x"]}]], fn _ -> :ok end)

      assert message =~ "a exited with 1:"
      assert message =~ "invalid --ban target"
    end
  end

  describe "a scenario fails, leaving its timeline," do
    # Runs `fun` as a scenario of its own; returns the failure and the timeline.
    defp failure(ctx, opts \\ @one_node, fun) do
      {error, _stderr} =
        ExUnit.CaptureIO.with_io(:stderr, fn ->
          assert_raise ExUnit.AssertionError, fn -> Exnode.Lab.run(ctx, opts, fun) end
        end)

      {error.message, File.read!(Path.join(ctx.tmp_dir, "timeline.log"))}
    end

    test "when an assertion does", ctx do
      {message, timeline} =
        failure(ctx, fn net ->
          peer(net.a, name: "alice")
          rpc!(net.a, "getblockcount")
          advance(net, seconds: 2)
          flunk("on purpose")
        end)

      assert message == "on purpose"
      assert timeline =~ "lab_test.exs:#{ctx.line} --seed"

      # In the order it happened.
      wanted = ["-> version", "<- verack", "getblockcount", "advance 1", "advance 1"]
      parts = String.split(timeline, "\n")

      assert [] ==
               Enum.reduce(parts, wanted, fn
                 line, [next | rest] = wanted -> if line =~ next, do: rest, else: wanted
                 _line, [] -> []
               end)
    end

    test "when an error was logged", ctx do
      {message, timeline} = failure(ctx, fn _net -> Logger.error("something broke") end)
      assert message =~ "errors were logged:\n  something broke"
      assert timeline =~ "[error] something broke"
    end

    test "but not when a process of before the scenario logged one", ctx do
      older =
        spawn_link(fn ->
          receive do
            {:log, from} ->
              Logger.error("still going down")
              send(from, :logged)
          end
        end)

      # Which fails for its own error, not that one.
      {message, timeline} =
        failure(ctx, fn _net ->
          send(older, {:log, self()})
          assert_receive :logged, 5_000
          Logger.error("something broke")
        end)

      assert message =~ "something broke"
      refute message =~ "still going down"
      assert timeline =~ "[error] still going down"
    end

    test "when a node logged an error, under the node's name", ctx do
      {message, _} =
        failure(ctx, fn net ->
          ChainState.with_archive(net.a.n.chain_state, fn _ -> Logger.error("disk on fire") end)
        end)

      assert message =~ "a: disk on fire"
    end

    test "when a node process restarted", ctx do
      {message, _} =
        failure(ctx, fn net ->
          pid = Process.whereis(net.a.n.banman)
          Process.exit(pid, :kill)

          Exnode.Test.Wait.wait_until(fn ->
            Process.whereis(net.a.n.banman) not in [nil, pid]
          end)
        end)

      assert message =~ "node processes restarted"
      assert message =~ ":banman"
    end
  end

  test "describe: one short line whatever the message" do
    header = Chain.tip(Chain.mine(Chain.new()))
    assert Timeline.describe(:verack) == "verack"

    assert Timeline.describe({:headers, [header, header]}) =~
             ~r/^headers \(2\) \{:header, "[0-9a-f]{64}"/

    assert String.length(Timeline.describe({:block, :binary.copy(<<1>>, 100_000)})) < 250
  end
end
