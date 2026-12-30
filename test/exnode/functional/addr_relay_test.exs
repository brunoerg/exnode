defmodule Exnode.Functional.AddrRelayTest do
  @moduledoc "Which addresses a node passes on, to whom and when."
  use Exnode.Lab
  use ExUnitProperties

  alias Exnode.Lab.Peer

  @full 9

  # Long enough for a batch to be sent to every peer: they are sent 30 s apart
  # on average, at random. A net on real time is moved by its nodes' mock time.
  defp pass(net, seconds \\ 600)
  defp pass(%{real_time: false} = net, seconds), do: advance(net, seconds: seconds)

  defp pass(net, seconds) do
    time = now(net) + seconds
    Process.put(:mock_time, time)
    for node <- net.nodes, do: rpc!(node, "setmocktime", [time])
    :ok
  end

  defp now(%{real_time: false} = net), do: Exnode.Clock.now(net.clock)
  defp now(_net), do: Process.get(:mock_time) || System.os_time(:second)

  defp addr(net, i, fields \\ %{}) do
    base = %{time: now(net), services: @full, net: :ipv4, addr: <<1, i, 2, 3>>, port: 8333}
    Map.merge(base, fields)
  end

  # A peer that takes part in address relay: it has sent an address message.
  defp joined(node, name, opts \\ []) do
    peer = peer(node, [name: name] ++ opts)
    # Wait until the node has processed the address message and enabled relay.
    deliver(peer, [{:addr, []}, {:ping, 0}])
    assert_sent(peer, {:pong, 0})
    peer
  end

  # The addresses `peer` was sent since the last call, all of them: the answer
  # to a ping comes after what was sent before it.
  defp addrs(peer) do
    nonce = System.unique_integer([:positive])
    deliver(peer, {:ping, nonce})

    msgs =
      Stream.repeatedly(fn ->
        if peer.real_time, do: Process.sleep(20)
        Peer.take(peer)
      end)
      |> Enum.reduce_while([], fn new, acc ->
        acc = acc ++ new
        if {:pong, nonce} in acc, do: {:halt, acc}, else: {:cont, acc}
      end)

    for {kind, addrs} <- msgs, kind in [:addr, :addrv2], a <- addrs, do: a
  end

  # Collects what `peers` are sent until `done` is true of it: %{name => addrs}.
  defp await_addrs(net, peers, done, got \\ %{}, tries \\ 20) do
    # In steps: an address over ten minutes old goes no further.
    pass(net, 120)
    if net.real_time, do: Process.sleep(500)
    new = Map.new(peers, &{&1.name, addrs(&1)})
    got = Map.merge(got, new, fn _name, had, more -> had ++ more end)

    cond do
      done.(got) -> got
      tries == 0 -> flunk("not relayed as expected: #{inspect(got)}")
      true -> await_addrs(net, peers, done, got, tries - 1)
    end
  end

  defp receivers(got), do: for({name, [_ | _]} <- got, do: name)

  matrix "a new address goes to two peers that take part, not back to its sender", [:a] do
    pass(net, 1)
    [sender | others] = for i <- 1..5, do: joined(net.a, "peer#{i}")
    silent = peer(net.a, name: "silent")
    addr = addr(net, 1)
    deliver(sender, {:addr, [addr]})

    got = await_addrs(net, [sender, silent | others], &(length(receivers(&1)) >= 2))
    # Nothing comes later.
    pass(net)
    got = await_addrs(net, [sender, silent | others], fn _ -> true end, got)
    assert length(receivers(got)) == 2
    assert got["peer1"] == [] and got["silent"] == []
    assert for({_, addrs} <- got, a <- addrs, do: a) == [addr, addr]

    # Again, by another: whoever has it is not sent it again.
    deliver(hd(others), {:addr, [%{addr | time: now(net)}]})
    pass(net)
    got2 = await_addrs(net, [sender, silent | others], fn _ -> true end)
    for name <- receivers(got), do: assert(got2[name] == [])
  end

  matrix "what is not relayed", [:a] do
    pass(net, 1)
    [sender, other] = for name <- ["sender", "other"], do: joined(net.a, name)
    # For the rate limit to let them through.
    pass(net)
    rpc!(net.a, "setban", ["1.66.2.3", "add"])

    deliver(sender, {:addr, [addr(net, 10, %{time: now(net) - 700})]})
    deliver(sender, {:addr, [addr(net, 11, %{time: now(net) + 700})]})
    deliver(sender, {:addr, [addr(net, 12, %{addr: <<10, 1, 2, 3>>})]})
    deliver(sender, {:addr, [addr(net, 13, %{services: 8})]})
    deliver(sender, {:addr, [addr(net, 66)]})
    deliver(sender, {:addr, for(i <- 20..30, do: addr(net, i))})
    fresh = addr(net, 1)
    deliver(sender, {:addr, [fresh]})

    got = await_addrs(net, [sender, other], &(&1["other"] != []))
    pass(net)

    assert await_addrs(net, [sender, other], fn _ -> true end, got) ==
             %{"sender" => [], "other" => [fresh]}
  end

  matrix "an onion address goes only to peers that know addrv2", [:a] do
    pass(net, 1)
    sender = joined(net.a, "sender", features: [:sendaddrv2])
    old = joined(net.a, "old")
    new = joined(net.a, "new", features: [:sendaddrv2])
    onion = addr(net, 1, %{net: :torv3, addr: :crypto.hash(:sha256, "onion")})
    deliver(sender, {:addrv2, [onion]})
    got = await_addrs(net, [old, new], &(&1["new"] != []))
    assert got == %{"old" => [], "new" => [onion]}
  end

  matrix "getpeerinfo counts the addresses of a peer", [:a] do
    pass(net, 1)
    peer = peer(net.a, name: "peer")

    info = fn ->
      net.a
      |> rpc!("getpeerinfo")
      |> hd()
      |> Map.take(~w(addr_relay_enabled addr_processed addr_rate_limited))
    end

    assert info.() == %{
             "addr_relay_enabled" => false,
             "addr_processed" => 0,
             "addr_rate_limited" => 0
           }

    # A new peer may send one.
    deliver(peer, {:addr, for(i <- 1..10, do: addr(net, i))})
    deliver(peer, {:ping, 1})
    assert_sent(peer, {:pong, 1})

    assert info.() == %{
             "addr_relay_enabled" => true,
             "addr_processed" => 1,
             "addr_rate_limited" => 9
           }
  end

  matrix "from node to node, but not over a block-relay-only connection", [:a, :b, :c] do
    pass(net, 1)
    connect(net.a, net.b)
    rpc!(net.a, "addconnection", ["127.0.0.1:#{net.c.port}", "block-relay-only", true])

    relays = fn node ->
      node
      |> rpc!("getpeerinfo")
      |> Enum.map(&{&1["connection_type"], &1["addr_relay_enabled"]})
      |> Enum.sort()
    end

    await(net, "the connections", fn ->
      relays.(net.a) == [{"block-relay-only", false}, {"outbound-full-relay", true}] and
        relays.(net.b) == [{"inbound", true}] and relays.(net.c) == [{"inbound", false}]
    end)

    sender = joined(net.a, "sender")
    [at_b, at_c] = for {node, name} <- [{net.b, "at b"}, {net.c, "at c"}], do: joined(node, name)
    addr = addr(net, 1)
    deliver(sender, {:addr, [addr]})
    got = await_addrs(net, [at_b, at_c], &(&1["at b"] != []))
    assert got == %{"at b" => [addr], "at c" => []}
    assert relays.(net.c) == [{"inbound", false}, {"inbound", true}]
  end

  scenario "addresses are sent together, at random times", nodes: [a: :exnode] do
    [sender, other] = for name <- ["sender", "other"], do: joined(net.a, name)
    advance(net, seconds: 300)
    Peer.take(other)

    # One every 5 s, for 200 s.
    for i <- 1..40 do
      deliver(sender, {:addr, [addr(net, i)]})
      advance(net, seconds: 5)
    end

    # 7 on average; 40 would tell when each one came in.
    batches = for {:addr, addrs} <- Peer.take(other), do: length(addrs)
    assert length(batches) < 25
    advance(net, seconds: 400)
    assert Enum.sum(batches) + length(addrs(other)) == 40
  end

  # Each peer: whether it takes part, and whether it knows addrv2. Each step:
  # who sends an address, of which kind, and how long after the last one.
  property "random address traffic reaches whom it should", ctx do
    peers = list_of(tuple({boolean(), boolean()}), length: 6)
    kind = member_of([:ipv4, :torv3, :stale, :many])
    steps = list_of(tuple({integer(0..5), kind, integer(1..40)}), min_length: 5, max_length: 15)

    check all(peers <- peers, steps <- steps, max_runs: 8) do
      dir = Path.join(ctx.tmp_dir, "run#{System.unique_integer([:positive])}")
      File.mkdir_p!(dir)
      opts = [nodes: [a: :exnode, b: :exnode]]
      Exnode.Lab.run(%{ctx | tmp_dir: dir}, opts, &traffic(&1, peers, steps))
      File.rm_rf!(dir)
    end
  end

  # Found by the property: peer 0 sends 24 addresses within seconds.
  scenario "a peer that sends many addresses at once", nodes: [a: :exnode, b: :exnode] do
    steps = [{0, :ipv4, 1}, {0, :many, 1}, {1, :ipv4, 1}, {0, :many, 1}, {0, :ipv4, 1}]
    traffic(net, List.duplicate({false, false}, 6), steps)
  end

  defp traffic(net, peers, steps) do
    peers =
      for {{joined, addrv2}, i} <- Enum.with_index(peers) do
        opts = [name: "peer#{i}", features: if(addrv2, do: [:sendaddrv2], else: [])]
        peer = if joined, do: joined(net.a, opts[:name], opts), else: peer(net.a, opts)
        %{peer: peer, addrv2: addrv2, joined: joined}
      end

    # So that no address is over the rate limit. A peer starts with one and is
    # allowed one more every 10 s; a :many step is 11 addresses. Wait only as
    # long as the peer that sends the most needs.
    most =
      steps
      |> Enum.group_by(&elem(&1, 0))
      |> Enum.map(fn {_, ss} ->
        Enum.sum(for {_, k, _} <- ss, do: if(k == :many, do: 11, else: 1))
      end)
      |> Enum.max()

    advance(net, seconds: max(150, 10 * most))

    # A block-relay-only connection never carries addresses. Opened only now:
    # it is closed after 20 minutes, as the other node has no chain to offer.
    # What follows takes 1000 s at most.
    rpc!(net.a, "addconnection", ["127.0.0.1:#{net.b.port}", "block-relay-only", true])

    # addconnection returns before the connection is up.
    await(net, "the block-relay-only connection", fn ->
      match?([%{"connection_type" => "inbound"}], rpc!(net.b, "getpeerinfo"))
    end)

    everyone = Enum.with_index(peers)

    {sent, _} =
      steps
      |> Enum.with_index(1)
      |> Enum.map_reduce(MapSet.new(for {%{joined: true}, i} <- everyone, do: i), fn
        {{from, kind, wait}, n}, joined ->
          sender = Enum.at(peers, from)
          kind = if kind == :torv3 and not sender.addrv2, do: :ipv4, else: kind
          addr = addr(net, n, fields(kind, net, n))
          # Too many at once: an answer to a getaddr, not news.
          more = if kind == :many, do: for(i <- 101..110, do: addr(net, i)), else: []
          type = if sender.addrv2, do: :addrv2, else: :addr
          deliver(sender.peer, {type, [addr | more]})
          joined = MapSet.put(joined, from)
          advance(net, seconds: wait)
          {{addr, kind, from, joined}, joined}
      end)

    advance(net, seconds: 400)
    # All are still connected, and none was over the limit.
    limited = for info <- rpc!(net.a, "getpeerinfo"), do: info["addr_rate_limited"]
    assert limited == List.duplicate(0, length(peers) + 1)

    got = for {%{peer: peer}, i} <- everyone, a <- addrs(peer), do: {i, a.addr}
    assert got == Enum.uniq(got)

    for {addr, kind, from, joined} <- sent do
      receivers = for {i, bytes} <- got, bytes == addr.addr, do: i

      allowed =
        for i <- joined, i != from, kind != :torv3 or Enum.at(peers, i).addrv2, do: i

      assert receivers -- allowed == []

      case kind do
        :ipv4 -> assert length(receivers) == min(2, length(allowed))
        :torv3 -> assert length(receivers) >= min(1, length(allowed))
        _ -> assert receivers == []
      end
    end

    assert [%{"addr_relay_enabled" => false, "addr_processed" => 0}] = rpc!(net.b, "getpeerinfo")
  end

  defp fields(:torv3, _net, n), do: %{net: :torv3, addr: :crypto.hash(:sha256, <<n>>)}
  defp fields(:stale, net, _n), do: %{time: now(net) - 601}
  defp fields(_kind, _net, _n), do: %{}
end
