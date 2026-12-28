defmodule Exnode.P2P.AddrRelay do
  @moduledoc """
  Picks the peers an address is relayed to. Port of Core v32.1
  `net_processing.cpp` `RelayAddress`.

  An address goes to two of the peers that take part in address relay, other
  than the one it came from. A secret hash of the address and the day picks
  them, so that for about 24 hours it is the same two (while they stay
  connected), whose filters of known addresses stop repeats: a peer does not
  spread its address further by sending it again. The day begins at another
  time for each address.

  Peers join once they take part (`Exnode.P2P.Peer.AddrHandler`) and leave by
  exiting. A chosen peer gets `{:relay_addr, addr}` and sends it on in its
  next batch.
  """
  use GenServer

  alias Exnode.Clock
  alias Exnode.P2P.NetAddr

  # Core ROTATE_ADDR_RELAY_DEST_INTERVAL
  @rotate_s 24 * 60 * 60

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  @doc "The calling peer takes part; `addrv2`: it sent sendaddrv2."
  def join(nil, _addrv2), do: :ok
  def join(server, addrv2), do: GenServer.cast(server, {:join, self(), addrv2})

  @doc "Relays `addr`, which the calling peer sent us. `reachable`: we can connect to its network."
  def relay(nil, _addr, _reachable), do: :ok

  def relay(server, addr, reachable),
    do: GenServer.cast(server, {:relay, self(), addr, reachable})

  @doc "Whether a peer can be sent `addr`: `addr` messages hold only IPv4 and IPv6 (Core `IsAddrCompatible`)."
  def compatible?(addr, addrv2), do: addrv2 or addr.net in [:ipv4, :ipv6]

  # peers: %{pid => {id, addrv2}}
  @impl true
  def init(opts),
    do:
      {:ok, %{peers: %{}, next_id: 0, clock: opts[:clock], secret: :crypto.strong_rand_bytes(32)}}

  @impl true
  def handle_cast({:join, pid, _addrv2}, st) when is_map_key(st.peers, pid), do: {:noreply, st}

  def handle_cast({:join, pid, addrv2}, st) do
    Process.monitor(pid)
    peers = Map.put(st.peers, pid, {st.next_id, addrv2})
    {:noreply, %{st | peers: peers, next_id: st.next_id + 1}}
  end

  def handle_cast({:relay, from, addr, reachable}, st) do
    for pid <- pick(st, from, addr, reachable), do: send(pid, {:relay_addr, addr})
    {:noreply, st}
  end

  @impl true
  def handle_info({:DOWN, _ref, :process, pid, _reason}, st),
    do: {:noreply, %{st | peers: Map.delete(st.peers, pid)}}

  def handle_info(_msg, st), do: {:noreply, st}

  defp pick(st, from, addr, reachable) do
    key = [Atom.to_string(addr.net), NetAddr.service_key(addr)]
    <<offset::64, _::binary>> = hash(st, key)
    day = div(Clock.now(st.clock) + offset, @rotate_s)
    <<_::7, odd::1, _::binary>> = seed = hash(st, [key, <<day::64>>])
    # An address we cannot use, and so cannot check, spreads less.
    count = if reachable or odd == 1, do: 2, else: 1

    candidates =
      for {pid, {id, addrv2}} <- st.peers, pid != from, compatible?(addr, addrv2), do: {id, pid}

    candidates
    |> Enum.sort_by(fn {id, _} -> hash(st, [seed, <<id::64>>]) end)
    |> Enum.take(count)
    |> Enum.map(&elem(&1, 1))
  end

  defp hash(st, data), do: :crypto.mac(:hmac, :sha256, st.secret, data)
end
