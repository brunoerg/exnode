defmodule Exnode.P2P.AddrRelayTest do
  @moduledoc "Which peers `AddrRelay` picks for an address."
  use ExUnit.Case, async: true

  alias Exnode.Clock
  alias Exnode.P2P.AddrRelay

  @day 24 * 60 * 60

  setup do
    clock = Clock.new()
    Clock.set(clock, 1_800_000_000)
    %{clock: clock, relay: start_supervised!({AddrRelay, clock: clock})}
  end

  defp addr(i, net \\ :ipv4) do
    bytes = if net == :ipv4, do: <<1, i, 0, 1>>, else: :crypto.hash(:sha256, <<i>>)
    %{time: 0, services: 9, net: net, addr: bytes, port: 8333}
  end

  # A peer: a process that joins, and reports the addresses relayed to it.
  defp join(relay, name, addrv2 \\ true) do
    test = self()

    pid =
      spawn_link(fn ->
        AddrRelay.join(relay, addrv2)
        send(test, :joined)
        loop(test, name, relay)
      end)

    assert_receive :joined
    pid
  end

  defp loop(test, name, relay) do
    receive do
      {:relay_addr, addr} -> send(test, {:got, name, addr})
      {:relay, addr, reachable} -> AddrRelay.relay(relay, addr, reachable)
      {:sync, from} -> send(from, {:synced, self()})
      :leave -> exit(:normal)
    end

    loop(test, name, relay)
  end

  defp sync(pid) do
    send(pid, {:sync, self()})
    assert_receive {:synced, ^pid}
  end

  # The names of the peers that `addr`, sent by the peer `from`, was relayed to.
  defp relayed(relay, peers, from, addr, reachable \\ true) do
    send(peers[from], {:relay, addr, reachable})
    sync(peers[from])
    :sys.get_state(relay)
    for {_, pid} <- peers, do: sync(pid)
    got(addr, []) |> Enum.sort()
  end

  defp got(addr, acc) do
    receive do
      {:got, name, ^addr} -> got(addr, [name | acc])
    after
      0 -> acc
    end
  end

  test "two peers, never the one it came from; the same ones for a day", ctx do
    peers = Map.new(1..10, &{&1, join(ctx.relay, &1)})

    for i <- 1..50 do
      from = rem(i, 10) + 1
      chosen = relayed(ctx.relay, peers, from, addr(i))
      assert length(chosen) == 2
      refute from in chosen
    end

    # From whichever peer that is not one of them, but for one change of day.
    seen =
      for _ <- 0..23 do
        chosen = relayed(ctx.relay, peers, 1, addr(77))
        other = Enum.find(2..10, &(&1 not in chosen))
        if 1 not in chosen, do: assert(length(relayed(ctx.relay, peers, other, addr(77))) == 2)
        Clock.advance(ctx.clock, 3600)
        chosen
      end

    assert length(Enum.uniq(seen)) <= 2

    # Over many days all of them get it.
    days =
      for _ <- 1..60 do
        Clock.advance(ctx.clock, @day)
        relayed(ctx.relay, peers, 1, addr(77))
      end

    assert days |> List.flatten() |> Enum.uniq() |> Enum.sort() == Enum.to_list(2..10)
  end

  test "an address of a network out of reach goes to one or two", ctx do
    peers = Map.new(1..6, &{&1, join(ctx.relay, &1)})
    counts = for i <- 1..60, do: length(relayed(ctx.relay, peers, 1, addr(i, :torv3), false))
    assert counts |> Enum.uniq() |> Enum.sort() == [1, 2]
  end

  test "only peers that sent sendaddrv2 get other addresses than IPv4 and IPv6", ctx do
    peers = %{1 => join(ctx.relay, 1), 2 => join(ctx.relay, 2, false), 3 => join(ctx.relay, 3)}
    for i <- 1..10, do: assert(relayed(ctx.relay, peers, 1, addr(i, :torv3)) == [3])
    assert relayed(ctx.relay, peers, 1, addr(1)) == [2, 3]
  end

  test "a peer that has left gets nothing more", ctx do
    peers = Map.new(1..3, &{&1, join(ctx.relay, &1)})
    ref = Process.monitor(peers[2])
    send(peers[2], :leave)
    assert_receive {:DOWN, ^ref, _, _, _}
    :sys.get_state(ctx.relay)
    peers = Map.delete(peers, 2)
    assert relayed(ctx.relay, peers, 1, addr(1)) == [3]
    assert map_size(:sys.get_state(ctx.relay).peers) == 2
  end
end
