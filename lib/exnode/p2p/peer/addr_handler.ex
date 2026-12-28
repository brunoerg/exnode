defmodule Exnode.P2P.Peer.AddrHandler do
  @moduledoc """
  A peer's side of address relay. Port of Core v32.1 `net_processing.cpp`
  `ProcessAddrs`, the `GETADDR` answer, `PushAddress` and `MaybeSendAddr`.

  Block-relay-only and feeler connections never take part, so that address
  traffic does not reveal them. An outbound peer takes part from the
  handshake on, an inbound one from its first `addr`, `addrv2` or `getaddr`.

  Addresses for the peer are queued and sent together at random times, 30 s
  apart on average. Those it sent us or we sent it are left out.
  """
  import Bitwise

  alias Exnode.Clock
  alias Exnode.P2P.{AddrMan, AddrRate, AddrRelay, BanMan, Connman, Message, NetAddr, Peer}
  alias Exnode.P2P.Peer.Data
  alias Exnode.P2P.Peer.Data.Proto
  alias Exnode.Util.RollingBloom

  # Core: MAX_ADDR_TO_SEND, AVG_ADDRESS_BROADCAST_INTERVAL
  @max_addr_to_send 1000
  @send_interval_ms 30_000
  # Core m_addr_known
  @known_cap 5000
  @known_fp 0.001
  # Only fresh addresses in small messages are relayed: announcements, not
  # answers to a getaddr.
  @max_relay_message 10
  @fresh_s 10 * 60
  @gossip_penalty_s 2 * 3600

  @doc "The handshake is complete: an outbound peer takes part, and is asked for addresses."
  def handshake_done(%Data{inbound: true} = data), do: data

  def handshake_done(%Data{} = data) do
    case join(data) do
      {:ok, data} ->
        data
        |> Peer.push(:getaddr)
        |> Data.update_proto(
          &%{&1 | addr_rate: AddrRate.getaddr_sent(&1.addr_rate), getaddr_sent: true}
        )

      :no ->
        data
    end
  end

  @doc "Whether the peer takes part in address relay (Core `m_addr_relay_enabled`)."
  def relay?(%Proto{addr_known: known}), do: known != nil

  # Core SetupAddressRelay
  defp join(%Data{conn_type: type}) when type in [:block_relay, :feeler], do: :no
  defp join(%Data{proto: %Proto{addr_known: known}} = data) when known != nil, do: {:ok, data}

  defp join(%Data{} = data) do
    AddrRelay.join(data.node[:addr_relay], data.handshake.addrv2)
    known = RollingBloom.new(@known_cap, @known_fp)
    {:ok, Data.update_proto(data, &%{&1 | addr_known: known})}
  end

  @doc "The peer sent `addrs`."
  def received(%Data{} = data, addrs) do
    case join(data) do
      {:ok, data} -> data |> process(addrs) |> maybe_send()
      :no -> data
    end
  end

  defp process(%Data{proto: %Proto{} = proto} = data, addrs) do
    now = now(data)

    {rate, accepted, limited} =
      AddrRate.received(proto.addr_rate, addrs, Clock.mono(data.node[:clock]))

    accepted = for a <- accepted, full_node?(a), do: clamp_time(a, now)
    for a <- accepted, do: RollingBloom.insert(proto.addr_known, NetAddr.service_key(a))

    # Banned and discouraged ones are only remembered as known.
    wanted = reject_unwanted(accepted, data.node[:banman], data.node[:connman])
    # The configured networks (:torv3 with a proxy), not the default ones.
    reachable = data.node[:reachable_nets] || Connman.reachable_nets()

    if not proto.getaddr_sent and length(addrs) <= @max_relay_message do
      for a <- wanted,
          a.time > now - @fresh_s,
          NetAddr.routable?(a),
          do: AddrRelay.relay(data.node[:addr_relay], a, a.net in reachable)
    end

    store(data, Enum.filter(wanted, &(&1.net in reachable)))

    Data.update_proto(
      data,
      &%{
        &1
        | addr_rate: rate,
          addr_processed: &1.addr_processed + length(wanted),
          addr_rate_limited: &1.addr_rate_limited + limited,
          # A full message may be followed by the rest of the answer.
          getaddr_sent: &1.getaddr_sent and length(addrs) >= @max_addr_to_send
      }
    )
  end

  defp store(_data, []), do: :ok

  defp store(data, addrs) do
    if data.node[:addrman] do
      source = if data.target, do: target_key(data), else: :seed
      AddrMan.add(data.node.addrman, addrs, source, @gossip_penalty_s)
    end
  end

  defp full_node?(a),
    do: (a.services &&& (Message.service(:network) ||| Message.service(:network_limited))) != 0

  defp clamp_time(a, now) when a.time <= 100_000_000 or a.time > now + 600,
    do: %{a | time: now - 5 * 86_400}

  defp clamp_time(a, _now), do: a

  defp reject_unwanted([], _banman, _connman), do: []

  defp reject_unwanted(addrs, banman, _connman) when banman != nil do
    BanMan.reject_unwanted(banman, addrs)
  catch
    :exit, _ -> addrs
  end

  defp reject_unwanted(addrs, nil, nil), do: addrs

  defp reject_unwanted(addrs, nil, connman) do
    Connman.reject_discouraged(connman, addrs)
  catch
    :exit, _ -> addrs
  end

  @doc """
  The peer sent `getaddr`: once per connection it gets what `AddrMan` answers.
  Outbound peers get nothing, or they could find out by what they get which
  addresses they had sent us before.
  """
  def getaddr(%Data{inbound: true, proto: %Proto{getaddr_answered: false}} = data) do
    {:ok, data} = join(data)
    data = Data.update_proto(data, &%{&1 | getaddr_answered: true, addrs_to_send: %{}})
    data |> addr_response() |> Enum.reduce(data, &queue(&2, &1)) |> maybe_send()
  end

  def getaddr(%Data{} = data), do: data

  defp addr_response(data) do
    if data.node[:addrman] do
      net = if data.target, do: elem(target_key(data), 0), else: :ipv4
      AddrMan.addr_response(data.node.addrman, net)
    else
      []
    end
  catch
    :exit, _ -> []
  end

  @doc "Queues `addr` for the peer, unless it knows it (Core `PushAddress`)."
  def queue(%Data{proto: %Proto{addr_known: known} = proto} = data, addr) do
    if known != nil and NetAddr.valid?(addr) and
         not RollingBloom.contains?(known, NetAddr.service_key(addr)) and
         AddrRelay.compatible?(addr, data.handshake.addrv2) do
      size = map_size(proto.addrs_to_send)
      # When full, a random one gives way.
      slot = if size < @max_addr_to_send, do: size, else: :rand.uniform(size) - 1
      Data.update_proto(data, &%{&1 | addrs_to_send: Map.put(&1.addrs_to_send, slot, addr)})
    else
      data
    end
  end

  @doc "Sends what is queued, if it is time to (Core `MaybeSendAddr`)."
  def maybe_send(%Data{proto: %Proto{addr_known: nil}} = data), do: data

  def maybe_send(%Data{proto: %Proto{} = proto} = data) do
    now = Clock.now_ms(data.node[:clock])

    if now > proto.next_addr_send do
      # Again: it may have sent us some since, and one can be queued twice.
      addrs =
        Enum.filter(Map.values(proto.addrs_to_send), fn addr ->
          key = NetAddr.service_key(addr)
          new = not RollingBloom.contains?(proto.addr_known, key)
          if new, do: RollingBloom.insert(proto.addr_known, key)
          new
        end)

      delay = round(-@send_interval_ms * :math.log(1.0 - :rand.uniform()))
      data = Data.update_proto(data, &%{&1 | addrs_to_send: %{}, next_addr_send: now + delay})
      kind = if data.handshake.addrv2, do: :addrv2, else: :addr
      if addrs == [], do: data, else: Peer.push(data, {kind, addrs})
    else
      data
    end
  end

  defp target_key(%Data{target: target}), do: AddrMan.key(NetAddr.from_target(target))
  defp now(%Data{node: node}), do: Clock.now(node[:clock])
end
