defmodule Exnode.Functional.LabTest do
  @moduledoc "The functional test framework itself (`Exnode.Lab`), above all that it fails when it should."
  use Exnode.Lab

  alias Exnode.Lab.Timeline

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

  scenario "RPC errors are returned by rpc/3 and fail the test in rpc!/3", @one_node do
    assert {:error, -8, "Block height out of range"} = rpc(net.a, "getblockhash", [1])

    assert_raise ExUnit.AssertionError, ~r/getblockhash failed/, fn ->
      rpc!(net.a, "getblockhash", [1])
    end
  end

  scenario "assert_sent and refute_sent: order, cursor and failures", @one_node do
    peer = peer(net.a, name: "p")
    sync(peer)

    # sync/1 leaves the cursor, assert_sent/2 moves it past what it found.
    assert_sent(peer, :verack)
    refute_sent(peer, {:version, _})
    deliver(peer, [{:ping, 1}, {:ping, 2}])
    assert_sent(peer, {:pong, nonce} when nonce > 1)

    error = assert_raise(ExUnit.AssertionError, fn -> assert_sent(peer, {:pong, 1}, 50) end)
    assert error.message =~ "p waited for {:pong, 1}: :timeout"

    deliver(peer, {:ping, 3})
    assert_raise ExUnit.AssertionError, ~r/sent p pong 3/, fn -> refute_sent(peer, {:pong, 3}) end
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

  describe "a scenario fails, leaving its timeline," do
    # Runs `fun` as a scenario of its own; returns the failure and the timeline.
    defp failure(ctx, fun) do
      {error, _stderr} =
        ExUnit.CaptureIO.with_io(:stderr, fn ->
          assert_raise ExUnit.AssertionError, fn -> Exnode.Lab.run(ctx, @one_node, fun) end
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
      require Logger
      {message, timeline} = failure(ctx, fn _net -> Logger.error("something broke") end)
      assert message =~ "errors were logged:\n  something broke"
      assert timeline =~ "[error] something broke"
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
