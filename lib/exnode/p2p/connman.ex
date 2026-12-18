defmodule Exnode.P2P.Connman do
  @moduledoc """
  Connection manager, in the spirit of Core v32.1 `CConnman` (net.cpp):

  * Outbound slots: MAX_OUTBOUND_FULL_RELAY_CONNECTIONS (8) full-relay plus
    MAX_BLOCK_RELAY_ONLY_CONNECTIONS (2) block-relay-only. At most one
    outbound connection per network group.
  * `connect: [{host, port}]` behaves like `-connect`: only these manual
    peers, no automatic outbound, no DNS seeding.
  * Inbound: the limit is `max_connections - outbound slots - 1 feeler`
    (Core nMaxInbound). The listener asks `accept_inbound?/2`. When inbound
    slots are full, an existing inbound peer is evicted
    (`P2P.Eviction`, Core `AttemptToEvictConnection`); if none can be, the
    new connection is dropped (Core `CreateNodeFromAcceptedSocket`).
  * At most half the inbound slots relay transactions (Core
    `-inboundrelaypercent` 50, `EvictTxPeerIfFull`): a new tx-relaying
    inbound peer evicts another tx-relaying one or is itself dropped
    (`tx_relay_capacity/2`, Core `MaybeDisconnectForTxRelayCapacity`).
  * A peer that exits with `{:misbehaving, _}` is discouraged via
    `Exnode.P2P.BanMan`: no new outbound connections to it, and inbound
    accepted only if slots are not (almost) full; a discouraged inbound peer
    is preferred for eviction (Core `DiscourageAddress`, `prefer_evict`).
    Manual bans and discouragement state (plus `banlist.json` and
    `discouraged.dat`) live in `BanMan` and are read lock-free via ETS.
  * Outbound targets come from the address book as in Core's
    `ThreadOpenConnections`: anchors first (the block-relay peers of the
    last run, `anchors.dat`), then full-relay slots, then block-relay ones;
    once full, an extra full-relay outbound peer when a stale tip is detected
    (`CheckForStaleTipAndEvictPeers` / `TipMayBeStale`), an extra
    block-relay-only peer every ~5 minutes (exponential) once initial sync
    catches up near the tip (`CanDirectFetch` / `StartExtraBlockRelayPeers`),
    or a **feeler** every ~2 minutes (exponential) to a new-table address or
    to a tried entry a pending move would displace (test-before-evict). Extra
    outbound slots share one permit above `max_full + max_block` (Core
    `semOutbound`) and are trimmed every 45 s by `OutboundRotation` (Core
    `EvictExtraOutboundPeers`). Each pick is retried up to 100 times, skipping a
    network group already used, an address tried in the last 10 minutes
    (until 30 picks), missing services, bad ports (until 50 picks),
    discouraged and already-connected addresses. Failures count against an
    address only while at least 2 outbound groups are connected (Core
    fCountFailure), so going offline does not wear down the book.
  * Peers report their eviction fields (`{:peer_stats, pid, map}`: min
    ping, last novel block and tx, relay and services flags) as they change,
    so eviction never waits on a busy peer process.

  Each peer is a temporary child of a DynamicSupervisor, so a crashing peer
  never affects the others or this process.

  Time comes from `:clock` (an `Exnode.Clock`, default the node map's
  `clock`, nil: the system clock); the 1 s tick also runs on
  `Exnode.Clock.tick/2`.
  """
  use GenServer
  import Bitwise
  require Logger

  alias Exnode.Chain.{HeaderIndex, Headers}
  alias Exnode.Chain.State, as: ChainState
  alias Exnode.Clock

  alias Exnode.P2P.{
    AddrMan,
    BanMan,
    BlockDownload,
    NetAddr,
    OutboundRotation,
    Peer,
    PeerFile,
    Socks5,
    SubNet
  }

  @max_full_relay 8
  @max_block_relay 2
  @default_max_connections 200

  @doc "Peer connection limit when none is given (`:max_connections`)."
  def default_max_connections, do: @default_max_connections
  # net.h DEFAULT_FULL_RELAY_INBOUND_PCT
  @full_relay_inbound_pct 50
  @tick_ms 1_000
  # An evicted peer handles {:disconnect, :evicted} in its own process, which
  # may be blocked (e.g. waiting on a busy TxRelay). Core closes the socket
  # on the socket thread whatever the message thread does (DisconnectNodes),
  # so a peer still alive after this grace is killed, which closes its
  # socket. The grace is on the clock's monotonic time and checked on each
  # tick, so a peer goes between the grace and the grace plus one tick.
  @evict_grace_ms 2_000
  # While this many evicted peers have not exited yet, a full inbound side
  # refuses new connections instead of evicting more: connections cannot
  # outgrow max_inbound by more than this during a stall.
  @max_pending_evictions 8
  # File descriptors kept for everything but peers (RocksDB, RPC, REST,
  # listeners, logs). Core init clamps -maxconnections to the available fds
  # the same way (MIN_CORE_FDS + MAX_ADDNODE_CONNECTIONS + binds).
  @reserved_fds 500
  # Bootstrap (Core ThreadOpenConnections / ThreadDNSAddressSeed): fixed seeds
  # 60 s after start for reachable networks with no addresses; DNS seeding
  # retried while the book is empty (Core queries once; the retry is ours).
  @fixed_seed_delay_s 60
  @dns_retry_s 30
  @reachable_nets [:ipv4, :ipv6]
  # net.h FEELER_INTERVAL; net.cpp MAX_BLOCK_RELAY_ONLY_ANCHORS.
  @feeler_interval_s 120
  @max_anchors 2

  def start_link(opts), do: GenServer.start_link(__MODULE__, opts, Keyword.take(opts, [:name]))

  def peers(server), do: GenServer.call(server, :peers, 5_000)
  @doc "We signal NODE_P2P_V2 (BIP324 enabled)."
  def local_v2?(node), do: (node.services &&& Exnode.P2P.Message.service(:p2p_v2)) != 0

  @doc """
  May an inbound connection from `target` be accepted? May evict an inbound peer to make room.
  Defaults to `timeout: :infinity`; `Exnode.P2P.Listener` passes a bounded
  timeout (`5_000` ms) so a stalled Connman cannot wedge the accept loop.
  Note that if Connman is merely slow (rather than dead), an in-flight call
  still runs to completion and may evict an existing inbound peer even after
  the caller timed out and closed the new socket.
  """
  def accept_inbound?(server, target \\ nil, timeout \\ :infinity),
    do: GenServer.call(server, {:accept_inbound?, target}, timeout)

  @doc """
  Tracks the inbound peer `pid`: `:ok`. A call, so the Listener knows the
  peer is tracked before it hands it the socket. As a cast it was dropped
  when Connman was restarting (its name unregistered while PeerSup was
  already back), and the peer ran untracked: outside the inbound limit and
  eviction. Exits like any call if Connman is not running; defaults to
  `timeout: :infinity` (`Exnode.P2P.Listener` bounds it to `5_000` ms).
  """
  def register_inbound(server, pid, target, timeout \\ :infinity),
    do: GenServer.call(server, {:register_inbound, pid, target}, timeout)

  @doc """
  Core `MaybeDisconnectForTxRelayCapacity` for an inbound peer that relays
  txs (`stats` from its version): `:ok`, or `:disconnect` when the
  tx-relaying inbound peers are over the limit and none can be evicted.
  Waits like Core's peer thread on `cs_main` (no timeout); the peer's inactivity timeout bounds it.
  """
  def tx_relay_capacity(server, stats),
    do: GenServer.call(server, {:tx_relay_capacity, self(), stats}, :infinity)

  @doc "Whether a peer address (any form `Discouraged.key/1` takes) is discouraged now."
  def discouraged?(server, addr), do: GenServer.call(server, {:discouraged?, addr}, 5_000)

  @doc "Whether a peer address is manually banned (by IP, CIDR, or Tor v3) now."
  def banned?(server, addr), do: GenServer.call(server, {:banned?, addr}, 5_000)

  @doc """
  Disconnects all connected peers whose address falls within `subnet`
  (used by RPC `setban` after `BanMan.ban/3`).
  """
  def disconnect_subnet(server, %SubNet{} = subnet),
    do: GenServer.call(server, {:disconnect_subnet, subnet}, 5_000)

  @doc """
  Disconnects a connected peer by `{:id, peer_id}` or `{:address, "host:port"}`
  (Core `CConnman::DisconnectNode`). Returns `:ok` or `{:error, :not_found}`.
  """
  def disconnect_node(server, selector),
    do: GenServer.call(server, {:disconnect_node, selector}, 5_000)

  @doc """
  Opens an outbound connection of `type` (`:outbound_full_relay`,
  `:block_relay` or `:feeler`) to the `{host, port}` `target`, outside
  address-book selection: Core `CConnman::AddConnection`, for the regtest
  `addconnection` RPC. As in Core, the type's own slots
  (`max_outbound_full_relay`, `max_block_relay`; feelers have none) and the
  automatic outbound ones it shares with the others (both plus one) must
  have room: `{:error, :capacity}` if not. A target already connected is
  not dialled again (Core `OpenNetworkConnection`), and the connection
  itself is made by the peer process: `:ok` does not mean it succeeded.
  """
  def add_connection(server, target, type, v2 \\ false)
      when type in [:outbound_full_relay, :block_relay, :feeler] and is_boolean(v2),
      do: GenServer.call(server, {:add_connection, target, type, v2}, 5_000)

  @doc "The addresses of `addrs` that are neither discouraged nor banned now, in one call."
  def reject_discouraged(server, addrs),
    do: GenServer.call(server, {:reject_discouraged, addrs}, 5_000)

  @doc "Default reachable networks without a Tor/SOCKS5 proxy."
  def reachable_nets, do: @reachable_nets

  @doc "Stale-tip and extra-block-relay rotation state (for diagnostics and tests)."
  def stale_tip_state(server), do: GenServer.call(server, :stale_tip_state, 5_000)

  @doc "Reachable networks configured on a running Connman."
  def reachable_nets(server), do: GenServer.call(server, :reachable_nets, 5_000)

  @impl true
  def init(opts) do
    Process.flag(:trap_exit, true)
    anchors_path = Keyword.get(opts, :anchors_path)
    node_name = Keyword.get(opts, :node_name)
    magic = Keyword.get(opts, :magic, <<0, 0, 0, 0>>)
    node = Keyword.fetch!(opts, :node)
    clock = Keyword.get(opts, :clock, node[:clock])
    banman = Keyword.get(opts, :banman, node[:banman])
    now_mono = Clock.mono(clock, :second)
    now_wall = Clock.now(clock)

    extra_peer_check_s =
      Keyword.get(
        opts,
        :extra_peer_check_interval_s,
        OutboundRotation.extra_peer_check_interval_s()
      )

    stale_check_s =
      Keyword.get(opts, :stale_check_interval_s, OutboundRotation.stale_check_interval_s())

    extra_block_relay_s =
      Keyword.get(
        opts,
        :extra_block_relay_interval_s,
        OutboundRotation.extra_block_relay_interval_s()
      )

    proxies =
      if Enum.any?([:proxy, :onion, :proxy_randomize], &Keyword.has_key?(opts, &1)) do
        Socks5.config(opts)
      else
        node[:proxies] || Socks5.config()
      end

    onlynet = Keyword.get(opts, :onlynet, node[:onlynet])
    reachable = Socks5.reachable_nets(proxies, onlynet)

    st = %{
      anchors_path: anchors_path,
      node_name: node_name,
      connman_name: Keyword.get(opts, :name),
      magic: magic,
      anchors: read_anchors(anchors_path, magic),
      next_feeler: now_mono + exp_delay(@feeler_interval_s),
      next_extra_block_relay: now_mono + exp_delay(extra_block_relay_s),
      next_extra_peer_check: now_mono + extra_peer_check_s,
      next_stale_tip_check: now_mono + stale_check_s,
      extra_peer_check_interval_s: extra_peer_check_s,
      stale_check_interval_s: stale_check_s,
      minimum_connect_time_s:
        Keyword.get(opts, :minimum_connect_time_s, OutboundRotation.minimum_connect_time_s()),
      extra_block_relay_interval_s: extra_block_relay_s,
      try_new_outbound_peer: false,
      extra_block_relay_enabled: false,
      last_tip_hash: nil,
      last_tip_update: now_wall,
      in_flight_fun: Keyword.get(opts, :in_flight_fun),
      tip_info_fun: Keyword.get(opts, :tip_info_fun),
      proxies: proxies,
      onlynet: onlynet,
      reachable_nets: reachable,
      node: Map.merge(node, %{proxies: proxies, reachable_nets: reachable}),
      sup: Keyword.fetch!(opts, :peer_sup),
      manual: filter_manual_targets(Keyword.get(opts, :connect), proxies, reachable),
      max_full: Keyword.get(opts, :max_outbound_full_relay, @max_full_relay),
      max_block: Keyword.get(opts, :max_block_relay, @max_block_relay),
      max_conn:
        fit_fds(
          Keyword.get(opts, :max_connections, @default_max_connections),
          Keyword.get_lazy(opts, :max_fds, &Exnode.FdBudget.soft_limit/0)
        ),
      evict_grace_ms: Keyword.get(opts, :evict_grace_ms, @evict_grace_ms),
      next_peer_id: 1,
      peers: %{},
      monitors: %{},
      banman: banman,
      clock: clock,
      # Bootstrap state (non-manual mode): times in monotonic seconds,
      # DNS seeding :idle | {:running, monitor ref} and when it last started,
      # and Core's add_fixed_seeds flag (fixed seeds are added once per run).
      started_at: now_mono,
      dns: :idle,
      dns_last: nil,
      add_fixed_seeds: true,
      seed_fun: Keyword.get(opts, :seed_fun, &AddrMan.seed_from_dns/4),
      addr_call_timeout_ms: Keyword.get(opts, :addr_call_timeout_ms, 5_000),
      asmap: Keyword.get(opts, :asmap, node[:asmap]),
      # Core nKeyedNetGroup: netgroups hashed with a secret, so which groups
      # eviction protects cannot be predicted.
      netgroup_key: :crypto.strong_rand_bytes(32)
    }

    st = init_tip_hash(st)
    send(self(), :tick)
    {:ok, st}
  end

  @impl true
  def handle_call({:register_inbound, pid, target}, _from, st) do
    st = track(st, pid, :inbound, target)
    # Core prefer_evict: the address was discouraged when it connected.
    prefer = target != nil and disc?(st, target)
    {:reply, :ok, update_in(st.peers[pid], &%{&1 | prefer_evict: prefer})}
  end

  def handle_call(:peers, _from, st) do
    peers =
      Map.new(st.peers, fn {pid, p} ->
        last_block = Map.get(p, :last_block) || get_in(p, [:stats, :last_block_time]) || 0
        last_tx = Map.get(p, :last_tx) || get_in(p, [:stats, :last_tx_time]) || 0
        {pid, Map.merge(p, %{last_block: last_block, last_tx: last_tx})}
      end)

    {:reply, peers, st}
  end

  # Core CreateNodeFromAcceptedSocket.
  def handle_call({:accept_inbound?, target}, _from, st) do
    inbound = Enum.count(st.peers, fn {_, p} -> p.type == :inbound end)
    max_inbound = max_inbound(st)
    banned = target != nil and banned_addr?(st, target)
    discouraged = target != nil and disc?(st, target)

    cond do
      banned ->
        {:reply, false, st}

      discouraged and inbound + 1 >= max_inbound ->
        {:reply, false, st}

      # Core counts only connections not being disconnected; ours linger up
      # to @evict_grace_ms, so their number is capped.
      inbound >= max_inbound and
          Enum.count(st.peers, fn {_, p} -> p.type == :inbound and p.evicting end) >=
            @max_pending_evictions ->
        {:reply, false, st}

      inbound >= max_inbound ->
        case evict(st, fn _ -> true end) do
          {:ok, st} -> {:reply, true, st}
          :none -> {:reply, false, st}
        end

      true ->
        {:reply, true, st}
    end
  end

  # Core EvictTxPeerIfFull(protect_peer = the new peer).
  def handle_call({:tx_relay_capacity, pid, stats}, _from, st) do
    st = update_stats(st, pid, stats)
    max_relay = max(0, trunc(@full_relay_inbound_pct / 100 * max_inbound(st)))

    relaying =
      Enum.count(st.peers, fn {_, p} ->
        p.type == :inbound and not p.evicting and p.stats.relay_txs
      end)

    if relaying > max_relay do
      case evict(st, fn {q, p} -> q != pid and p.stats.relay_txs end) do
        {:ok, st} -> {:reply, :ok, st}
        :none -> {:reply, :disconnect, st}
      end
    else
      {:reply, :ok, st}
    end
  end

  def handle_call({:discouraged?, addr}, _from, st),
    do: {:reply, disc?(st, addr), st}

  def handle_call({:banned?, addr}, _from, st),
    do: {:reply, banned_addr?(st, addr), st}

  def handle_call({:disconnect_subnet, %SubNet{} = subnet}, _from, st) do
    {:reply, :ok, disconnect_matching_peers(st, subnet)}
  end

  def handle_call({:disconnect_node, {:id, node_id}}, _from, st) do
    case Enum.find(st.peers, fn {_pid, p} -> not p.evicting and p.id == node_id end) do
      {pid, p} ->
        Logger.info("disconnecting peer #{p.id} (#{inspect(p.target)}) by RPC")
        {:reply, :ok, mark_disconnecting(st, pid, :disconnected)}

      nil ->
        {:reply, {:error, :not_found}, st}
    end
  end

  def handle_call({:disconnect_node, {:address, addr_str}}, _from, st) when is_binary(addr_str) do
    case Enum.find(st.peers, fn {_pid, p} ->
           not p.evicting and peer_addr_matches?(p.target, addr_str)
         end) do
      {pid, p} ->
        Logger.info("disconnecting peer #{p.id} (#{inspect(p.target)}) by RPC")
        {:reply, :ok, mark_disconnecting(st, pid, :disconnected)}

      nil ->
        {:reply, {:error, :not_found}, st}
    end
  end

  def handle_call({:add_connection, target, type, v2}, _from, st) do
    count = fn t -> Enum.count(st.peers, fn {_, p} -> p.type == t end) end
    automatic = count.(:outbound_full_relay) + count.(:block_relay) + count.(:feeler)

    type_cap =
      case type do
        :outbound_full_relay -> st.max_full
        :block_relay -> st.max_block
        :feeler -> nil
      end

    cond do
      type_cap != nil and count.(type) >= type_cap ->
        {:reply, {:error, :capacity}, st}

      # Core semOutbound: max_full + max_block + 1 automatic outbound at once.
      automatic >= st.max_full + st.max_block + 1 ->
        {:reply, {:error, :capacity}, st}

      Enum.any?(st.peers, fn {_, p} -> p.target == target end) ->
        {:reply, :ok, st}

      true ->
        Logger.info("adding #{type} connection to #{inspect(target)} by RPC")
        {:reply, :ok, start_outbound(st, target, type, v2)}
    end
  end

  def handle_call({:reject_discouraged, addrs}, _from, st) do
    kept =
      try do
        BanMan.reject_unwanted(st.banman, addrs)
      catch
        :exit, _ -> addrs
      end

    {:reply, kept, st}
  end

  def handle_call(:stale_tip_state, _from, st) do
    {:reply,
     %{
       try_new_outbound_peer: st.try_new_outbound_peer,
       extra_block_relay_enabled: st.extra_block_relay_enabled,
       last_tip_hash: st.last_tip_hash,
       last_tip_update: st.last_tip_update
     }, st}
  end

  def handle_call(:reachable_nets, _from, st), do: {:reply, st.reachable_nets, st}

  @impl true
  def handle_info(:tick, st) do
    Process.send_after(self(), :tick, @tick_ms)
    {:noreply, tick(st)}
  end

  def handle_info({Clock, :tick, from, ref}, st) do
    st = tick(st)
    Clock.ticked({from, ref})
    {:noreply, st}
  end

  def handle_info({:peer_stats, pid, stats}, st), do: {:noreply, update_stats(st, pid, stats)}

  # Core UpdatedBlockTip: record when our active tip last advanced.
  def handle_info({:block_connected, hash, _height}, st) do
    {:noreply, %{st | last_tip_hash: hash, last_tip_update: Clock.now(st.clock)}}
  end

  def handle_info({:block_disconnected, _hash}, st), do: {:noreply, st}
  def handle_info({:block_invalid, _hash, _reason}, st), do: {:noreply, st}
  def handle_info({:block_quarantined, _hash, _error}, st), do: {:noreply, st}

  # Core: VERSION from an outbound peer -> AddrMan::Good (moves it to tried,
  # or records a collision). Feelers report the same, then disconnect.
  def handle_info({:peer_ready, pid, target, type}, st),
    do: handle_info({:peer_ready, pid, target, type, nil}, st)

  def handle_info({:peer_ready, pid, target, type, services}, st) do
    if type != :inbound && st.node[:addrman] && target,
      do: AddrMan.good(st.node.addrman, addr_key(target))

    case st.peers do
      %{^pid => peer} ->
        {:noreply, put_in(st.peers[pid], %{peer | ready: true, services: services})}

      _ ->
        {:noreply, st}
    end
  end

  # The DNS seeding task ended (results, if any, are already in AddrMan).
  def handle_info({:DOWN, ref, :process, _pid, _reason}, %{dns: {:running, ref}} = st),
    do: {:noreply, %{st | dns: :idle}}

  def handle_info({:DOWN, ref, :process, pid, reason}, st) do
    case Map.get(st.monitors, pid) do
      ^ref ->
        handle_peer_down(st, pid, reason)

      nil ->
        if Map.has_key?(st.peers, pid),
          do: handle_peer_down(st, pid, reason),
          else: {:noreply, st}

      _other_ref ->
        {:noreply, st}
    end
  end

  defp handle_peer_down(st, pid, reason) do
    {peer, peers} = Map.pop(st.peers, pid)
    monitors = Map.delete(st.monitors, pid)

    if peer do
      level = if match?({:shutdown, {:connect_failed, _}}, reason), do: :debug, else: :info

      Logger.log(
        level,
        "peer #{inspect(peer.target)} (#{peer.type}, ready=#{peer.ready}) exited: #{inspect(reason, limit: 60)}"
      )
    end

    st = %{st | peers: peers, monitors: monitors}

    # Core FinalizeNode: AddrMan::Connected for full outbound peers that
    # completed the handshake (not block-relay, inbound or feeler).
    if peer && peer.ready && peer.type in [:outbound_full_relay, :manual] && peer.target &&
         st.node[:addrman],
       do: AddrMan.connected(st.node.addrman, addr_key(peer.target))

    st =
      case {peer, reason} do
        # Core MaybeDiscourageAndDisconnect: a manual peer is not punished.
        {%{target: t, type: :manual}, {:shutdown, {:misbehaving, why}}} when t != nil ->
          Logger.info("not discouraging manual peer #{inspect(t)}: #{why}")
          st

        {%{target: t}, {:shutdown, {:misbehaving, why}}} when t != nil ->
          case safe_discourage(st.banman, t) do
            :local ->
              # Core: "disconnecting but not discouraging local peer".
              Logger.info("disconnecting but not discouraging local peer #{inspect(t)}: #{why}")

            :ok ->
              Logger.info("discouraging #{inspect(t)}: #{why}")

            :noop ->
              :ok
          end

          st

        # Core DisconnectNodes: ShouldReconnectV1, so retry this peer with v1.
        {%{target: t, type: type, v2: true}, {:shutdown, {:reconnect_v1, _}}} when t != nil ->
          Logger.debug("retrying #{inspect(t)} with v1 transport")
          start_outbound(st, t, type, false)

        _ ->
          st
      end

    {:noreply, st}
  end

  # The periodic pass: overdue evictions, tip freshness,
  # stale-tip & extra-outbound eviction, seeding, outbound slots.
  defp tick(st) do
    st
    |> kill_overdue_evictions()
    |> refresh_tip_update()
    |> check_stale_tip_and_evict_peers()
    |> maybe_seed()
    |> fill_slots()
  end

  defp init_tip_hash(st) do
    case current_tip_info(st) do
      %{hash: hash} -> %{st | last_tip_hash: hash}
      _ -> st
    end
  end

  # Belt-and-suspenders alongside `{:block_connected, hash, _}`: notice any
  # tip change from the lock-free ChainState view (e.g. across restarts).
  defp refresh_tip_update(st) do
    case current_tip_info(st) do
      %{hash: hash} when hash != st.last_tip_hash ->
        %{st | last_tip_hash: hash, last_tip_update: Clock.now(st.clock)}

      _ ->
        st
    end
  end

  # Core PeerManagerImpl::CheckForStaleTipAndEvictPeers (net_processing.cpp),
  # scheduled every EXTRA_PEER_CHECK_INTERVAL (45 s):
  # 1. Evict extra block-relay-only and extra outbound-full-relay peers.
  # 2. Every STALE_CHECK_INTERVAL (10 min), check TipMayBeStale and toggle
  #    try_new_outbound_peer in automatic outbound mode.
  # 3. Once CanDirectFetch is true, enable periodic extra block-relay peers
  #    (StartExtraBlockRelayPeers).
  defp check_stale_tip_and_evict_peers(st) do
    now_mono = mono_s(st)

    if now_mono < st.next_extra_peer_check do
      st
    else
      now_wall = Clock.now(st.clock)

      st
      |> Map.put(:next_extra_peer_check, now_mono + st.extra_peer_check_interval_s)
      |> evict_extra_outbound_peers(now_mono)
      |> maybe_check_stale_tip(now_mono, now_wall)
      |> maybe_start_extra_block_relay(now_wall)
    end
  end

  # Core PeerManagerImpl::EvictExtraOutboundPeers (net_processing.cpp:5561).
  defp evict_extra_outbound_peers(st, now_mono) do
    candidates = rotation_candidates(st)
    extra_block? = OutboundRotation.extra_block_relay_count(candidates, st.max_block) > 0
    extra_full? = OutboundRotation.extra_full_outbound_count(candidates, st.max_full) > 0

    if extra_block? or extra_full? do
      opts = [
        min_connect_time_s: st.minimum_connect_time_s,
        in_flight_peers: in_flight_peers(st)
      ]

      st
      |> maybe_evict_extra_block_relay(candidates, extra_block?, now_mono, opts)
      |> maybe_evict_extra_full_outbound(candidates, extra_full?, now_mono, opts)
    else
      st
    end
  end

  defp maybe_evict_extra_block_relay(st, _candidates, false, _now_mono, _opts), do: st

  defp maybe_evict_extra_block_relay(st, candidates, true, now_mono, opts) do
    case OutboundRotation.select_extra_block_relay_to_evict(
           candidates,
           st.max_block,
           now_mono,
           opts
         ) do
      {:evict, pid} ->
        Logger.info("disconnecting extra block-relay-only peer #{inspect(st.peers[pid].target)}")
        mark_evicting(st, pid)

      :none ->
        st
    end
  end

  defp maybe_evict_extra_full_outbound(st, _candidates, false, _now_mono, _opts), do: st

  defp maybe_evict_extra_full_outbound(st, candidates, true, now_mono, opts) do
    case OutboundRotation.select_extra_full_outbound_to_evict(
           candidates,
           st.max_full,
           now_mono,
           opts
         ) do
      {:evict, pid} ->
        Logger.info(
          "disconnecting extra outbound-full-relay peer #{inspect(st.peers[pid].target)}"
        )

        st
        |> mark_evicting(pid)
        |> Map.put(:try_new_outbound_peer, false)

      :none ->
        st
    end
  end

  defp rotation_candidates(st) do
    for {pid, p} <- st.peers do
      %{
        pid: pid,
        id: p.id,
        type: p.type,
        ready: p.ready,
        evicting: p.evicting,
        network: p.network || :unroutable,
        connected_s: System.convert_time_unit(p.stats.connected, :microsecond, :second),
        last_block_time: p.stats.last_block_time,
        last_block_announcement: p.stats.last_block_announcement,
        chain_sync_protect: p.stats.chain_sync_protect
      }
    end
  end

  defp maybe_check_stale_tip(%{next_stale_tip_check: next} = st, now_mono, _now_wall)
       when now_mono < next,
       do: st

  defp maybe_check_stale_tip(%{manual: manual} = st, now_mono, _now_wall) when manual != nil,
    do: %{st | next_stale_tip_check: now_mono + st.stale_check_interval_s}

  defp maybe_check_stale_tip(st, now_mono, now_wall) do
    st =
      case current_tip_info(st) do
        nil ->
          st

        _tip ->
          any_in_flight? = MapSet.size(in_flight_peers(st)) > 0
          spacing = st.node.params.pow_target_spacing

          if OutboundRotation.tip_may_be_stale?(
               st.last_tip_update,
               now_wall,
               spacing,
               any_in_flight?
             ) do
            Logger.info(
              "potential stale tip detected, will try using extra outbound peer " <>
                "(last tip update: #{now_wall - st.last_tip_update} s ago)"
            )

            %{st | try_new_outbound_peer: true}
          else
            %{st | try_new_outbound_peer: false}
          end
      end

    %{st | next_stale_tip_check: now_mono + st.stale_check_interval_s}
  end

  defp maybe_start_extra_block_relay(%{extra_block_relay_enabled: true} = st, _now_wall), do: st

  defp maybe_start_extra_block_relay(st, now_wall) do
    with %{time: tip_time} <- current_tip_info(st),
         true <-
           OutboundRotation.can_direct_fetch?(
             tip_time,
             now_wall,
             st.node.params.pow_target_spacing
           ) do
      Logger.debug("enabling extra block-relay-only peers")
      %{st | extra_block_relay_enabled: true}
    else
      _ -> st
    end
  end

  defp current_tip_info(%{tip_info_fun: fun}) when is_function(fun, 0), do: fun.()

  defp current_tip_info(%{node: %{chain_state: cs, headers: headers}})
       when is_atom(cs) and cs != nil and is_atom(headers) and headers != nil do
    with view when view != nil <- ChainState.view(cs),
         idx when idx != nil <- Headers.index(headers),
         %{hash: hash} <- ChainState.view_tip(view),
         entry when entry != nil <- HeaderIndex.lookup(idx, hash) do
      %{hash: hash, time: entry.time}
    else
      _ -> nil
    end
  rescue
    ArgumentError -> nil
  end

  defp current_tip_info(_st), do: nil

  defp in_flight_peers(%{in_flight_fun: fun}) when is_function(fun, 0), do: fun.()

  defp in_flight_peers(%{node: %{block_download: bd}}) when bd != nil,
    do: book(fn -> BlockDownload.in_flight_peers(bd) end, MapSet.new())

  defp in_flight_peers(_st), do: MapSet.new()

  defp mark_evicting(st, pid), do: mark_disconnecting(st, pid, :evicted)

  defp mark_disconnecting(st, pid, reason) do
    send(pid, {:disconnect, reason})
    deadline = Clock.mono(st.clock, :millisecond) + st.evict_grace_ms
    update_in(st.peers[pid], &%{&1 | evicting: true, evict_deadline: deadline})
  end

  # An evicted peer still tracked past its deadline (no DOWN yet) did not act
  # on its eviction: kill it. Its DOWN untracks it.
  defp kill_overdue_evictions(st) do
    now = Clock.mono(st.clock, :millisecond)

    for {pid, %{evicting: true, evict_deadline: d} = p} <- st.peers, now >= d do
      Logger.info("evicted peer #{inspect(p.target)} did not exit: killing it")
      Process.exit(pid, :kill)
    end

    st
  end

  defp mono_s(st), do: Clock.mono(st.clock, :second)

  # -connect (manual mode): no seeding of any kind.
  defp maybe_seed(%{manual: m} = st) when is_list(m), do: st
  defp maybe_seed(st), do: st |> maybe_dns_seed() |> maybe_fixed_seeds()

  # Core ThreadDNSAddressSeed: query the DNS seeds when the address book is
  # empty. Core queries once; here a failed or empty round is retried every
  # @dns_retry_s while the book stays empty, so a node whose resolver was
  # down at start still bootstraps from DNS. Never while a round runs.
  defp maybe_dns_seed(st) do
    p = st.node.params
    now = mono_s(st)

    cond do
      # Do not leak clearnet DNS queries when neither IPv4 nor IPv6 is reachable (e.g. --onlynet onion).
      not Enum.any?(st.reachable_nets, &(&1 in [:ipv4, :ipv6])) ->
        st

      p.dns_seeds == [] ->
        st

      st.dns != :idle ->
        st

      st.dns_last != nil and now - st.dns_last < @dns_retry_s ->
        st

      # Not seeding while the book is unknown (AddrMan restarting) or non-empty.
      (n = book_size(st)) == nil or n > 0 ->
        st

      true ->
        {addrman, fun, clock} = {st.node.addrman, st.seed_fun, st.clock}

        {_pid, ref} =
          spawn_monitor(fn ->
            if is_function(fun, 4),
              do: fun.(addrman, p.dns_seeds, p.default_port, clock),
              else: fun.(addrman, p.dns_seeds, p.default_port)
          end)

        if st.dns_last, do: Logger.info("address book still empty; querying DNS seeds again")
        %{st | dns: {:running, ref}, dns_last: now}
    end
  end

  # Core ThreadOpenConnections: once per run, when some reachable network has
  # no addresses (GetReachableEmptyNetworks) and either 60 s have passed since
  # start or there is no DNS seeding (Core: -dnsseed=0 and no -seednode /
  # -addnode), add the fixed seeds of those networks, all with the source
  # SetInternal("fixedseeds") and SeedsAssumedServiceFlags(), each with a
  # random last-seen time one to two weeks ago (ConvertSeeds), no penalty.
  defp maybe_fixed_seeds(%{add_fixed_seeds: false} = st), do: st

  defp maybe_fixed_seeds(st) do
    p = st.node.params
    empty = for net <- st.reachable_nets, book_size(st, net) == 0, do: net

    cond do
      empty == [] ->
        st

      mono_s(st) - st.started_at > @fixed_seed_delay_s or p.dns_seeds == [] ->
        now = Clock.now(st.clock)
        week = 7 * 86_400

        seeds =
          for s <- p.fixed_seeds, s.net in empty do
            Map.merge(s, %{
              services: AddrMan.seeds_assumed_services(),
              time: now - week - :rand.uniform(week)
            })
          end

        if p.fixed_seeds != [],
          do:
            Logger.info(
              "adding #{length(seeds)} fixed seeds: 60 s passed and no addresses for #{inspect(empty)}"
            )

        AddrMan.add(st.node.addrman, seeds, {:internal, "fixedseeds"}, 0)
        %{st | add_fixed_seeds: false}

      true ->
        st
    end
  end

  defp fill_slots(%{manual: manual} = st) when is_list(manual) do
    connected = st.peers |> Map.values() |> MapSet.new(& &1.target)

    Enum.reduce(manual, st, fn target, st ->
      # Core ThreadOpenConnections (-connect): v2 whenever we support it.
      if MapSet.member?(connected, target) or banned_addr?(st, target),
        do: st,
        else: start_outbound(st, target, :manual, local_v2?(st.node))
    end)
  end

  # Core ThreadOpenConnections: which connection to open next.
  defp fill_slots(st) do
    count = fn type -> Enum.count(st.peers, fn {_, p} -> p.type == type end) end
    full = count.(:outbound_full_relay)
    block = count.(:block_relay)
    feeler = count.(:feeler)
    # Core semOutbound: at most max_full + max_block + 1 automatic outbound
    # connections at once (one extra permit shared by stale-tip extra outbound,
    # extra block-relay rotation, and feelers).
    auto_cap = st.max_full + st.max_block + 1
    auto_total = full + block + feeler
    now = mono_s(st)

    cond do
      st.anchors != [] and block < st.max_block ->
        connect_anchor(st)

      full < st.max_full ->
        try_outbound(st, :outbound_full_relay)

      block < st.max_block ->
        try_outbound(st, :block_relay)

      st.try_new_outbound_peer and st.max_full > 0 and auto_total < auto_cap ->
        try_outbound(st, :outbound_full_relay)

      st.extra_block_relay_enabled and st.max_block > 0 and
        now >= st.next_extra_block_relay and auto_total < auto_cap ->
        try_outbound(
          %{st | next_extra_block_relay: now + exp_delay(st.extra_block_relay_interval_s)},
          :block_relay
        )

      now >= st.next_feeler and feeler == 0 and auto_total < auto_cap ->
        try_outbound(%{st | next_feeler: now + exp_delay(@feeler_interval_s)}, :feeler)

      true ->
        st
    end
  end

  defp exp_delay(mean_s), do: round(-mean_s * :math.log(1.0 - :rand.uniform()))

  # Core ThreadOpenConnections (net.cpp:2765-2776): enforce distinct netgroups
  # for IPv4/IPv6 outbound slots, not privacy networks (Tor v3 groups are random).
  defp outbound_groups(st) do
    for {_, p} <- st.peers,
        p.type in [:outbound_full_relay, :block_relay, :manual],
        p.group != nil,
        p.target != nil,
        NetAddr.from_target(p.target).net in [:ipv4, :ipv6],
        into: MapSet.new(),
        do: p.group
  end

  # Core ThreadOpenConnections (net.cpp): outbound peers on privacy networks
  # (currently Tor v3) count individually toward fCountFailure.
  defp outbound_privacy_peers(st) do
    Enum.count(st.peers, fn {_, p} ->
      p.type in [:outbound_full_relay, :block_relay, :manual] and
        p.target != nil and NetAddr.from_target(p.target).net == :torv3
    end)
  end

  # Core AlreadyConnectedToAddress: the address (IP and port) or its IP
  # alone. Inbound peers carry an ephemeral port, so (IP, port) alone let us
  # open an outbound connection to a node already connected to us.
  defp connected_targets(st) do
    for %{target: t} <- Map.values(st.peers), t != nil, k = addr_key(t), reduce: MapSet.new() do
      acc -> acc |> MapSet.put(k) |> MapSet.put(ip_only(k))
    end
  end

  defp already_connected?(connected, key),
    do: MapSet.member?(connected, key) or MapSet.member?(connected, ip_only(key))

  defp ip_only({net, a, _port}) when net in [:ipv4, :ipv6, :torv3], do: {:ip, net, a}
  defp ip_only(key), do: key

  # An anchor (a block-relay peer of the last run) is reconnected as block-relay.
  defp connect_anchor(%{anchors: [a | rest]} = st) do
    st = %{st | anchors: rest}
    k = AddrMan.key(a)

    group_ok? =
      a.net not in [:ipv4, :ipv6] or AddrMan.group(a, st.asmap) not in outbound_groups(st)

    if NetAddr.valid?(a) and not NetAddr.local?(a) and a.net in st.reachable_nets and
         desirable?(a.services) and not already_connected?(connected_targets(st), k) and
         not banned_addr?(st, a) and group_ok? do
      host_str = NetAddr.ip_string(a)
      Logger.info("reconnecting anchor #{inspect(host_str)}:#{a.port}")
      AddrMan.attempt(st.node.addrman, k, count_failures?(st))

      start_outbound(
        st,
        {host_str, a.port},
        :block_relay,
        local_v2?(st.node) and v2_bit?(a.services)
      )
    else
      st
    end
  end

  defp try_outbound(st, type) do
    AddrMan.resolve_collisions(st.node.addrman)
    feeler = type == :feeler
    groups = outbound_groups(st)
    connected = connected_targets(st)
    now = Clock.now(st.clock)

    pick =
      Enum.reduce_while(1..100, nil, fn tries, _ ->
        info =
          if feeler, do: feeler_candidate(st, connected), else: book_select(st)

        cond do
          info == nil ->
            {:halt, nil}

          info.net not in st.reachable_nets ->
            {:cont, nil}

          # Outbound IPv4/IPv6 connections (not feelers or Tor v3) to distinct groups.
          not feeler and info.net in [:ipv4, :ipv6] and AddrMan.group(info, st.asmap) in groups ->
            {:cont, nil}

          not NetAddr.valid?(info) or NetAddr.local?(info) ->
            {:halt, nil}

          # Only very recently tried addresses after 30 picks.
          now - info.last_try < 600 and tries < 30 ->
            {:cont, nil}

          not feeler and not desirable?(info.services) ->
            {:cont, nil}

          feeler and not useful_addr_db?(info.services) ->
            {:cont, nil}

          tries < 50 and NetAddr.bad_port?(info.port) ->
            {:cont, nil}

          disc?(st, info) or banned_addr?(st, info) ->
            {:cont, nil}

          already_connected?(connected, info.key) ->
            {:cont, nil}

          true ->
            {:halt, info}
        end
      end)

    case pick do
      nil ->
        st

      info ->
        AddrMan.attempt(st.node.addrman, info.key, count_failures?(st))
        # Core: v2 when both we and the address advertise NODE_P2P_V2.
        v2 = local_v2?(st.node) and v2_bit?(info.services)
        start_outbound(st, {NetAddr.ip_string(info), info.port}, type, v2)
    end
  end

  # Core: a tried-table collision to test first; else a new-table address.
  # A collision with a peer we are already connected to counts as good.
  defp feeler_candidate(st, connected) do
    case book(fn -> AddrMan.select_tried_collision(st.node.addrman) end, nil) do
      nil ->
        book_select(st, new_only: true)

      old ->
        if already_connected?(connected, old.key) do
          AddrMan.good(st.node.addrman, old.key)
          book_select(st, new_only: true)
        else
          old
        end
    end
  end

  # AddrMan restarts alone, under its own supervisor, so it can be
  # absent (or still loading peers.dat) for a moment. Its casts are dropped
  # then (GenServer.cast to an unregistered name is a no-op); its calls go
  # through `book/2`, which turns an exit (noproc, or a timeout on a busy
  # book) into `default`: no address to dial this tick, size unknown, so no
  # seeding. A reply after a timeout is never delivered (calls use a process
  # alias, deactivated on timeout), so it needs no handling.
  defp book(fun, default) do
    fun.()
  catch
    :exit, _ -> default
  end

  defp book_size(st),
    do: book(fn -> AddrMan.size(st.node.addrman, :all, st.addr_call_timeout_ms) end, nil)

  defp book_size(st, net),
    do: book(fn -> AddrMan.size(st.node.addrman, net, st.addr_call_timeout_ms) end, nil)

  defp book_select(st, opts \\ []) do
    opts = Keyword.put_new(opts, :networks, st.reachable_nets)
    book(fn -> AddrMan.select(st.node.addrman, opts) end, nil)
  end

  # Core fCountFailure (net.cpp): ipv4/ipv6 netgroups + outbound privacy-network
  # peers >= min(max - 1, 2), so going offline does not wear down the book while
  # onion-only nodes still count failures once connected to privacy peers.
  defp count_failures?(st) do
    MapSet.size(outbound_groups(st)) + outbound_privacy_peers(st) >= min(st.max_conn - 1, 2)
  end

  defp v2_bit?(services), do: ((services || 0) &&& Exnode.P2P.Message.service(:p2p_v2)) != 0

  # Core HasAllDesirableServiceFlags (as during IBD): NODE_NETWORK | NODE_WITNESS.
  defp desirable?(services) do
    want = Exnode.P2P.Message.service(:network) ||| Exnode.P2P.Message.service(:witness)
    ((services || 0) &&& want) == want
  end

  # Core MayHaveUsefulAddressDB.
  defp useful_addr_db?(services),
    do:
      ((services || 0) &&&
         (Exnode.P2P.Message.service(:network) ||| Exnode.P2P.Message.service(:network_limited))) !=
        0

  # --- anchors.dat (Core DumpAnchors / ReadAnchors) ------------------------------

  # Read once at start, then deleted, so a crash loop does not keep
  # reconnecting to the same peers (Core deletes it after reading too).
  defp read_anchors(nil, _magic), do: []

  defp read_anchors(path, magic) do
    case PeerFile.read(path, magic) do
      {:ok, list} when is_list(list) ->
        File.rm(path)
        Logger.info("#{length(list)} anchor peers to reconnect")
        Enum.take(list, @max_anchors)

      :missing ->
        []

      other ->
        Logger.warning("#{path}: #{inspect(other)}")
        File.rm(path)
        []
    end
  end

  # --- BanMan helpers -------------------------------------------------------------

  defp safe_discourage(nil, _target), do: :noop

  defp safe_discourage(bm, target) do
    BanMan.discourage(bm, target)
  catch
    :exit, _ -> :noop
  end

  defp disc?(%{banman: bm}, addr) do
    BanMan.discouraged?(bm, addr)
  catch
    :exit, _ -> false
  end

  defp banned_addr?(%{banman: bm}, addr) do
    BanMan.banned?(bm, addr)
  catch
    :exit, _ -> false
  end

  defp disconnect_matching_peers(st, subnet) do
    Enum.reduce(st.peers, st, fn {pid, p}, acc ->
      if p.target != nil and not p.evicting and SubNet.match?(subnet, p.target) do
        Logger.info("disconnecting banned peer #{inspect(p.target)}")
        mark_disconnecting(acc, pid, :banned)
      else
        acc
      end
    end)
  end

  defp peer_addr_matches?(nil, _addr_str), do: false

  defp peer_addr_matches?({host, port}, addr_str) do
    host_str = to_string(host)

    addr_str == "#{host_str}:#{port}" or
      (String.contains?(host_str, ":") and addr_str == "[#{host_str}]:#{port}")
  end

  @impl true
  def terminate(reason, st) do
    write_anchors(reason, st)
  end

  # Only when the node stops (Core DumpAnchors runs in StopNodes): after a
  # crash the restart would redial the same peers, every time, in a crash
  # loop. A restart cascade (a ChainState, Headers or P2P sibling crash)
  # stops Connman with `:shutdown` too, so the reason alone cannot tell; the
  # node's stopping mark does. `:normal` is a
  # direct stop of Connman itself.
  defp write_anchors(reason, %{anchors_path: path} = st)
       when is_binary(path) and (reason == :normal or st.node_name != nil) do
    if reason == :normal or Exnode.Node.stopping?(st.node_name),
      do: dump_anchors(path, st),
      else: :ok
  end

  defp write_anchors(_reason, _st), do: :ok

  defp dump_anchors(path, st) do
    anchors =
      for {_, %{type: :block_relay, ready: true, target: t} = p} <- st.peers, t != nil do
        {net, a, port} = addr_key(t)

        %{
          net: net,
          addr: a,
          port: port,
          services: p[:services] || 0,
          time: Clock.now(st.clock)
        }
      end
      |> Enum.take(@max_anchors)

    if anchors != [], do: PeerFile.write(path, st.magic, anchors)
    :ok
  end

  defp filter_manual_targets(nil, _proxies, _reachable), do: nil

  defp filter_manual_targets(targets, proxies, reachable) when is_list(targets) do
    if Socks5.dns_allowed?(proxies, reachable) do
      targets
    else
      Enum.reject(targets, fn target ->
        if NetAddr.from_target(target).net == :dns do
          Logger.warning(
            "refusing manual --connect #{inspect(target)}: unproxied DNS lookup disallowed under --onlynet #{inspect(reachable)}"
          )

          true
        else
          false
        end
      end)
    end
  end

  defp start_outbound(st, target, type, v2) do
    connman_ref = st.connman_name || st.node[:connman] || self()
    target_net = NetAddr.from_target(target).net
    proxy = Socks5.proxy_for(st.proxies, target_net)

    if target_net == :dns and not Socks5.dns_allowed?(st.proxies, st.reachable_nets) do
      st
    else
      spec =
        {Peer,
         %{
           node: Map.put(st.node, :connman, connman_ref),
           conn_type: type,
           connect: target,
           v2: v2,
           proxy: proxy
         }}

      case DynamicSupervisor.start_child(st.sup, spec) do
        {:ok, pid} -> track(st, pid, type, target, v2)
        _ -> st
      end
    end
  end

  defp track(st, pid, type, target, v2 \\ false) do
    st =
      if Map.has_key?(st.monitors, pid) do
        st
      else
        %{st | monitors: Map.put(st.monitors, pid, Process.monitor(pid))}
      end

    key = target && addr_key(target)
    group = if target, do: AddrMan.group(key, st.asmap), else: nil
    id = st.next_peer_id

    %{st | next_peer_id: id + 1}
    |> put_in([:peers, pid], %{
      id: id,
      type: type,
      target: target,
      group: group,
      network: network(key),
      ready: false,
      v2: v2,
      evicting: false,
      evict_deadline: nil,
      prefer_evict: false,
      stats: default_stats(st),
      last_block: 0,
      last_tx: 0,
      services: nil
    })
  end

  defp max_inbound(st), do: st.max_conn - (st.max_full + st.max_block + 1)

  # Core init: trim the requested connections to the fds left after the reserve.
  @doc false
  def fit_fds(requested, limit) when limit in [nil, :unknown, :infinity], do: requested

  def fit_fds(requested, max_fds) when is_integer(max_fds) do
    n = max(0, min(requested, max_fds - @reserved_fds))

    if n < requested,
      do:
        Logger.warning(
          "reducing max connections from #{requested} to #{n} because of the file descriptor limit (#{max_fds})"
        )

    n
  end

  # Eviction fields a peer has not reported yet (Core's initial CNode values).
  defp default_stats(st) do
    %{
      connected: Clock.mono(st.clock, :microsecond),
      min_ping: :infinity,
      last_block_time: 0,
      last_block_announcement: 0,
      last_tx_time: 0,
      chain_sync_protect: false,
      relevant_services: false,
      relay_txs: false
    }
  end

  defp update_stats(st, pid, stats) do
    case st.peers do
      %{^pid => p} ->
        merged = Map.merge(p.stats, stats)

        p =
          p
          |> Map.put(:stats, merged)
          |> Map.put(:last_block, Map.get(merged, :last_block_time, Map.get(p, :last_block, 0)))
          |> Map.put(:last_tx, Map.get(merged, :last_tx_time, Map.get(p, :last_tx, 0)))

        put_in(st.peers[pid], p)

      _ ->
        st
    end
  end

  # Core AttemptToEvictConnection: candidates are the peers not already
  # being disconnected that pass `filter`; the selected one is told to go.
  defp evict(st, filter) do
    candidates =
      for {pid, p} = e <- st.peers, not p.evicting, filter.(e) do
        key = p.target && addr_key(p.target)

        Map.merge(p.stats, %{
          id: pid,
          bloom_filter: false,
          noban: false,
          prefer_evict: p.prefer_evict,
          conn_type: p.type,
          keyed_netgroup: keyed_netgroup(st, p.group),
          is_local: NetAddr.local?(key),
          network: network(key)
        })
      end

    case Exnode.P2P.Eviction.select_node_to_evict(candidates) do
      nil ->
        :none

      pid ->
        Logger.info("evicting inbound peer #{inspect(st.peers[pid].target)}")
        {:ok, mark_evicting(st, pid)}
    end
  end

  defp keyed_netgroup(st, group) do
    <<k::64, _::binary>> = :crypto.hash(:sha256, st.netgroup_key <> :erlang.term_to_binary(group))
    k
  end

  defp network({:ipv4, _, _}), do: :ipv4
  defp network({:ipv6, _, _}), do: :ipv6
  defp network({:torv3, _, _}), do: :onion
  defp network(_), do: :unroutable

  # AddrMan-facing key, (IP, port) as AddrMan entries are. Discouragement
  # uses Discouraged.key/1 (IP only).
  def addr_key(target) do
    %{net: net, addr: addr, port: port} = NetAddr.from_target(target)
    {net, addr, port}
  end
end
