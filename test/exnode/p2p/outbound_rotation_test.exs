defmodule Exnode.P2P.OutboundRotationTest do
  @moduledoc """
  Tests for stale-tip detection, extra outbound-full-relay eviction, and extra
  block-relay-only peer rotation (Core v32.1 `CheckForStaleTipAndEvictPeers`,
  `EvictExtraOutboundPeers`, `TipMayBeStale`, `CanDirectFetch`,
  `ThreadOpenConnections`, and `denialofservice_tests.cpp`).
  """
  use Exnode.NodeCase

  alias Exnode.Clock
  alias Exnode.P2P.{BlockDownload, Connman, OutboundRotation}
  alias Exnode.Test.BlockBuilder

  @p Exnode.ChainParams.get(:regtest)

  # --- Pure OutboundRotation unit tests (Core denialofservice_tests.cpp) -----

  defp peer(pid, id, type, opts \\ []) do
    %{
      pid: pid,
      id: id,
      type: type,
      ready: Keyword.get(opts, :ready, true),
      evicting: Keyword.get(opts, :evicting, false),
      network: Keyword.get(opts, :network, :ipv4),
      connected_s: Keyword.get(opts, :connected_s, 0),
      last_block_time: Keyword.get(opts, :last_block_time, 0),
      last_block_announcement: Keyword.get(opts, :last_block_announcement, 0),
      chain_sync_protect: Keyword.get(opts, :protect, false)
    }
  end

  describe "TipMayBeStale and CanDirectFetch boundaries" do
    test "tip_may_be_stale? triggers strictly past 3 * pow_target_spacing with nothing in flight" do
      spacing = 600
      last_update = 10_000

      refute OutboundRotation.tip_may_be_stale?(
               last_update,
               last_update + 3 * spacing,
               spacing,
               false
             )

      assert OutboundRotation.tip_may_be_stale?(
               last_update,
               last_update + 3 * spacing + 1,
               spacing,
               false
             )

      # Blocks in flight suppress stale-tip detection.
      refute OutboundRotation.tip_may_be_stale?(
               last_update,
               last_update + 10 * spacing,
               spacing,
               true
             )
    end

    test "can_direct_fetch? triggers strictly within 20 * pow_target_spacing" do
      spacing = 600
      now = 100_000

      refute OutboundRotation.can_direct_fetch?(now - 20 * spacing, now, spacing)
      assert OutboundRotation.can_direct_fetch?(now - 20 * spacing + 1, now, spacing)
    end
  end

  describe "select_extra_block_relay_to_evict (Core block_relay_only_eviction)" do
    test "evicts youngest after >= MINIMUM_CONNECT_TIME unless youngest gave a newer block" do
      p1 = make_ref()
      p2 = make_ref()
      p3 = make_ref()

      # At limit (2): nothing evicted.
      at_limit = [peer(p1, 1, :block_relay), peer(p2, 2, :block_relay)]
      assert OutboundRotation.select_extra_block_relay_to_evict(at_limit, 2, 100) == :none

      # Unready 3rd peer does not count as extra yet.
      unready = at_limit ++ [peer(p3, 3, :block_relay, ready: false, connected_s: 0)]
      assert OutboundRotation.select_extra_block_relay_to_evict(unready, 2, 100) == :none

      # Ready 3rd peer connected < 30 s: kept.
      young = at_limit ++ [peer(p3, 3, :block_relay, connected_s: 71)]
      assert OutboundRotation.select_extra_block_relay_to_evict(young, 2, 100) == :none

      # At exactly 30 s (>= MINIMUM_CONNECT_TIME): youngest (p3) evicted.
      at_30 = at_limit ++ [peer(p3, 3, :block_relay, connected_s: 70)]
      assert OutboundRotation.select_extra_block_relay_to_evict(at_30, 2, 100) == {:evict, p3}

      # With a block in flight from p3: kept.
      assert OutboundRotation.select_extra_block_relay_to_evict(
               at_30,
               2,
               100,
               in_flight_peers: MapSet.new([p3])
             ) == :none

      # Youngest (p3) delivered a block more recently than second-youngest (p2):
      # promote p3 and evict p2 instead.
      promoted = [
        peer(p1, 1, :block_relay, connected_s: 0, last_block_time: 90),
        peer(p2, 2, :block_relay, connected_s: 10, last_block_time: 50),
        peer(p3, 3, :block_relay, connected_s: 70, last_block_time: 80)
      ]

      assert OutboundRotation.select_extra_block_relay_to_evict(promoted, 2, 100) == {:evict, p2}

      # Equal last_block_time: evict youngest (p3).
      tied =
        Enum.map(promoted, fn
          %{pid: ^p2} = c -> %{c | last_block_time: 80}
          c -> c
        end)

      assert OutboundRotation.select_extra_block_relay_to_evict(tied, 2, 100) == {:evict, p3}
    end
  end

  describe "select_extra_full_outbound_to_evict (Core outbound_slow_chain_eviction)" do
    test "evicts oldest block announcement (tie-breaking by highest id), respecting protect, network diversity, connect time and in-flight" do
      p1 = make_ref()
      p2 = make_ref()
      p3 = make_ref()
      p4 = make_ref()

      peers = [
        peer(p1, 1, :outbound_full_relay,
          connected_s: 0,
          last_block_announcement: 0,
          protect: true
        ),
        peer(p2, 2, :outbound_full_relay, connected_s: 0, last_block_announcement: 0),
        peer(p3, 3, :outbound_full_relay, connected_s: 70, last_block_announcement: 0)
      ]

      # Strictly > 30 s required for full-relay (at 30 s, p3 is kept).
      assert OutboundRotation.select_extra_full_outbound_to_evict(peers, 2, 100) == :none

      # At 31 s: ties on announcement=0 broken by highest id -> p3 evicted.
      assert OutboundRotation.select_extra_full_outbound_to_evict(peers, 2, 101) == {:evict, p3}

      # p3 announces a newer block -> next-newest unprotected peer (p2) evicted;
      # p1 is protected (chain_sync_protect: true) and never chosen.
      announced =
        Enum.map(peers, fn
          %{pid: ^p3} = c -> %{c | last_block_announcement: 99}
          c -> c
        end)

      assert OutboundRotation.select_extra_full_outbound_to_evict(announced, 2, 101) ==
               {:evict, p2}

      # If p2 is also protected, only p3 remains eligible.
      both_prot =
        Enum.map(announced, fn
          %{pid: ^p2} = c -> %{c | chain_sync_protect: true}
          c -> c
        end)

      assert OutboundRotation.select_extra_full_outbound_to_evict(both_prot, 2, 101) ==
               {:evict, p3}

      # Sole IPv6 peer is protected by MultipleManualOrFullOutboundConns.
      with_sole_v6 =
        announced ++
          [
            peer(p4, 4, :outbound_full_relay,
              connected_s: 0,
              last_block_announcement: 0,
              network: :ipv6
            )
          ]

      assert OutboundRotation.select_extra_full_outbound_to_evict(with_sole_v6, 2, 101) ==
               {:evict, p2}

      # Adding a manual IPv6 peer gives 2 IPv6 manual/full-outbound conns,
      # so p4 (highest id among announcement=0) is now eligible and evicted.
      p_manual = make_ref()

      with_two_v6 = with_sole_v6 ++ [peer(p_manual, 5, :manual, connected_s: 0, network: :ipv6)]

      assert OutboundRotation.select_extra_full_outbound_to_evict(with_two_v6, 2, 101) ==
               {:evict, p4}

      # A block in flight from p4 keeps it.
      assert OutboundRotation.select_extra_full_outbound_to_evict(
               with_two_v6,
               2,
               101,
               in_flight_peers: MapSet.new([p4])
             ) == :none
    end
  end

  # --- Connman integration tests with mock clock -----------------------------

  defmodule FakeBook do
    use GenServer
    def init({cands, test}), do: {:ok, %{cands: cands, test: test}}
    def handle_call(:size, _f, st), do: {:reply, length(st.cands), st}
    def handle_call({:size, _net}, _f, st), do: {:reply, length(st.cands), st}
    def handle_call(:select_tried_collision, _f, st), do: {:reply, nil, st}

    def handle_call({:select, opts}, _f, %{cands: [c | rest]} = st) do
      send(st.test, {:selected, c.port, opts})
      {:reply, c, %{st | cands: rest}}
    end

    def handle_call({:select, _}, _f, st), do: {:reply, nil, st}
    def handle_cast(_, st), do: {:noreply, st}
  end

  # Stand-in DynamicSupervisor for Connman unit tests: spawns deterministic
  # stub peer processes instead of opening real TCP sockets to test IPs.
  defmodule StubPeerSup do
    use GenServer
    def init(test), do: {:ok, test}

    def handle_call(
          {:start_child, {{Exnode.P2P.Peer, :start_link, [opts]}, _, _, _, _}},
          _from,
          test
        ) do
      pid =
        spawn(fn ->
          receive do
            {:disconnect, reason} ->
              send(test, {:evicted, self(), opts.connect, reason})
          end
        end)

      send(test, {:started_peer, pid, opts.conn_type, opts.connect})
      {:reply, {:ok, pid}, test}
    end
  end

  defp cand(octet, port) do
    ip = <<250, octet, 1, 1>>

    %{
      net: :ipv4,
      addr: ip,
      port: port,
      key: {:ipv4, ip, port},
      services: 1 + 8,
      last_try: 0,
      attempts: 0,
      in_tried: false
    }
  end

  # Starts a stub peer process under `sup` and registers it in `cm` as a ready
  # outbound peer (so we can test Connman's stale-tip & rotation state machine
  # without flaky network sockets).
  defp add_stub_peer(cm, type, target, opts \\ []) do
    test = self()

    pid =
      spawn(fn ->
        receive do
          {:disconnect, reason} ->
            send(test, {:evicted, self(), target, reason})
        end
      end)

    :sys.replace_state(cm, fn st ->
      id = st.next_peer_id
      mon = Process.monitor(pid)
      key = Connman.addr_key(target)

      peer = %{
        id: id,
        type: type,
        target: target,
        group: Exnode.P2P.AddrMan.group(key),
        network: :ipv4,
        ready: Keyword.get(opts, :ready, true),
        v2: false,
        evicting: false,
        evict_deadline: nil,
        prefer_evict: false,
        stats: %{
          connected: Clock.mono(st.clock, :microsecond),
          min_ping: :infinity,
          last_block_time: Keyword.get(opts, :last_block_time, 0),
          last_block_announcement: Keyword.get(opts, :last_block_announcement, 0),
          last_tx_time: 0,
          chain_sync_protect: Keyword.get(opts, :protect, false),
          relevant_services: true,
          relay_txs: type != :block_relay
        },
        last_block: Keyword.get(opts, :last_block_time, 0),
        last_tx: 0,
        services: 9
      }

      %{
        st
        | next_peer_id: id + 1,
          monitors: Map.put(st.monitors, pid, mon),
          peers: Map.put(st.peers, pid, peer)
      }
    end)

    pid
  end

  test "Connman detects stale tip, opens one extra outbound peer, evicts worst after connect time, and resets flag" do
    clock = Clock.new()
    Clock.advance(clock, 0)
    t0 = Clock.now(clock)

    tip_agent =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> %{hash: <<1::256>>, time: t0} end}, id: :tip_agent)
      )

    in_flight_agent =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> MapSet.new() end}, id: :in_flight_agent)
      )

    # Empty book until the 2 normal full-relay peers are tracked (Connman ticks on init).
    {:ok, book} = GenServer.start_link(FakeBook, {[], self()})
    {:ok, sup} = GenServer.start_link(StubPeerSup, self())

    node = %{
      params: @p,
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil,
      clock: clock
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        clock: clock,
        max_outbound_full_relay: 2,
        max_block_relay: 0,
        tip_info_fun: fn -> Agent.get(tip_agent, & &1) end,
        in_flight_fun: fn -> Agent.get(in_flight_agent, & &1) end
      )

    # Pre-populate the 2 normal full-relay slots, then supply candidates.
    p1 = add_stub_peer(cm, :outbound_full_relay, {"250.10.1.1", 18_101}, protect: true)
    p2 = add_stub_peer(cm, :outbound_full_relay, {"250.11.1.1", 18_102})
    :sys.replace_state(cm, &%{&1 | next_feeler: Clock.mono(clock, :second) + 100_000})

    :sys.replace_state(
      book,
      &%{&1 | cands: [cand(30, 18_301), cand(31, 18_302), cand(32, 18_303)]}
    )

    Clock.tick(cm)
    refute Connman.stale_tip_state(cm).try_new_outbound_peer

    # Advance past 3 * pow_target_spacing (1800 s), but with a block in flight:
    # stale tip must NOT trigger while blocks are in flight.
    Agent.update(in_flight_agent, fn _ -> MapSet.new([p2]) end)
    Clock.advance(clock, 1_900)
    Clock.tick(cm)
    refute Connman.stale_tip_state(cm).try_new_outbound_peer

    # Clear in-flight and advance past next STALE_CHECK_INTERVAL (600 s):
    # stale tip triggers and Connman dials exactly ONE extra full-relay peer.
    Agent.update(in_flight_agent, fn _ -> MapSet.new() end)
    Clock.advance(clock, 600)
    Clock.tick(cm)
    assert Connman.stale_tip_state(cm).try_new_outbound_peer
    assert_receive {:started_peer, extra_pid, :outbound_full_relay, {"250.30.1.1", 18_301}}, 2_000
    # semOutbound cap: a second tick must NOT dial a 4th peer.
    Clock.tick(cm)
    refute_received {:started_peer, _, :outbound_full_relay, _}

    # Mark the extra peer ready and give it a newer block announcement so p2
    # (which announced nothing) is evicted instead of the useful extra peer.
    send(cm, {:peer_ready, extra_pid, {"250.30.1.1", 18_301}, :outbound_full_relay, 9})
    send(cm, {:peer_stats, extra_pid, %{last_block_announcement: Clock.now(clock)}})

    # Advance past EXTRA_PEER_CHECK_INTERVAL (45 s > 30 s MINIMUM_CONNECT_TIME):
    # p2 is evicted and try_new_outbound_peer resets to false.
    Clock.advance(clock, 45)
    Clock.tick(cm)
    assert_receive {:evicted, ^p2, {"250.11.1.1", 18_102}, :evicted}, 2_000
    refute Connman.stale_tip_state(cm).try_new_outbound_peer
    assert Map.has_key?(Connman.peers(cm), extra_pid)
    assert Map.has_key?(Connman.peers(cm), p1)
  end

  test "Connman refreshes last_tip_update on :block_connected and clears stale flag" do
    clock = Clock.new()
    Clock.advance(clock, 0)
    t0 = Clock.now(clock)

    tip_agent = start_supervised!({Agent, fn -> %{hash: <<1::256>>, time: t0} end})
    {:ok, book} = GenServer.start_link(FakeBook, {[], self()})
    {:ok, sup} = DynamicSupervisor.start_link(strategy: :one_for_one)

    node = %{
      params: @p,
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil,
      clock: clock
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        clock: clock,
        max_outbound_full_relay: 1,
        max_block_relay: 0,
        tip_info_fun: fn -> Agent.get(tip_agent, & &1) end
      )

    _p1 = add_stub_peer(cm, :outbound_full_relay, {"250.10.1.1", 18_101})
    Clock.advance(clock, 1_900)
    Clock.tick(cm)
    assert Connman.stale_tip_state(cm).try_new_outbound_peer

    # New tip connects: refreshes last_tip_update.
    Agent.update(tip_agent, fn _ -> %{hash: <<2::256>>, time: Clock.now(clock)} end)
    send(cm, {:block_connected, <<2::256>>, 1})

    # Next stale-tip check clears try_new_outbound_peer.
    Clock.advance(clock, 600)
    Clock.tick(cm)
    refute Connman.stale_tip_state(cm).try_new_outbound_peer
  end

  test "Connman enables extra block-relay rotation after CanDirectFetch and promotes a block-delivering peer" do
    clock = Clock.new()
    Clock.advance(clock, 0)
    t0 = Clock.now(clock)

    # Start far in IBD (tip older than 20 * 600 = 12,000 s): rotation disabled.
    tip_agent =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> %{hash: <<1::256>>, time: t0 - 20_000} end},
          id: :tip_agent_br
        )
      )

    # Empty book until the 2 normal block-relay slots are tracked (Connman ticks on init).
    {:ok, book} = GenServer.start_link(FakeBook, {[], self()})
    {:ok, sup} = GenServer.start_link(StubPeerSup, self())

    node = %{
      params: @p,
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil,
      clock: clock
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        clock: clock,
        max_outbound_full_relay: 0,
        max_block_relay: 2,
        extra_block_relay_interval_s: 60,
        tip_info_fun: fn -> Agent.get(tip_agent, & &1) end
      )

    p1 = add_stub_peer(cm, :block_relay, {"250.20.1.1", 18_201}, last_block_time: t0 - 500)
    p2 = add_stub_peer(cm, :block_relay, {"250.21.1.1", 18_202}, last_block_time: t0 - 1_000)
    # Push the feeler timer far out so feelers don't consume candidates during this test.
    :sys.replace_state(cm, &%{&1 | next_feeler: Clock.mono(clock, :second) + 100_000})
    :sys.replace_state(book, &%{&1 | cands: [cand(40, 18_401), cand(41, 18_402)]})

    # While in IBD, advancing far past extra_block_relay_interval_s does not rotate.
    Clock.advance(clock, 1_000)
    Clock.tick(cm)
    refute Connman.stale_tip_state(cm).extra_block_relay_enabled
    refute_received {:started_peer, _, :block_relay, _}

    # Catch up near tip (CanDirectFetch true): rotation latches on.
    Agent.update(tip_agent, fn _ -> %{hash: <<2::256>>, time: Clock.now(clock) - 60} end)
    send(cm, {:block_connected, <<2::256>>, 10})
    Clock.advance(clock, 45)
    Clock.tick(cm)
    assert Connman.stale_tip_state(cm).extra_block_relay_enabled

    # Advance enough for the exponential timer to fire and dial one extra block-relay peer.
    Clock.advance(clock, 1_200)
    Clock.tick(cm)
    assert_receive {:started_peer, extra_pid, :block_relay, {"250.40.1.1", 18_401}}, 2_000
    # semOutbound cap prevents a 4th block-relay peer.
    Clock.tick(cm)
    refute_received {:started_peer, _, :block_relay, _}

    # Mark the extra peer ready and have it deliver a fresh block -> promotes it
    # and evicts the second-youngest block-relay peer (p2).
    send(cm, {:peer_ready, extra_pid, {"250.40.1.1", 18_401}, :block_relay, 9})
    send(cm, {:peer_stats, extra_pid, %{last_block_time: Clock.now(clock)}})

    Clock.advance(clock, 45)
    Clock.tick(cm)
    assert_receive {:evicted, ^p2, {"250.21.1.1", 18_202}, :evicted}, 2_000
    assert Map.has_key?(Connman.peers(cm), extra_pid)
    assert Map.has_key?(Connman.peers(cm), p1)
  end

  test "extra block-relay peer that delivers no block is evicted itself after connect time" do
    clock = Clock.new()
    Clock.advance(clock, 0)
    t0 = Clock.now(clock)

    tip_agent =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> %{hash: <<1::256>>, time: t0 - 30} end},
          id: :tip_agent_br_evict
        )
      )

    {:ok, book} = GenServer.start_link(FakeBook, {[], self()})
    {:ok, sup} = GenServer.start_link(StubPeerSup, self())

    node = %{
      params: @p,
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil,
      clock: clock
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        clock: clock,
        max_outbound_full_relay: 0,
        max_block_relay: 2,
        extra_block_relay_interval_s: 60,
        tip_info_fun: fn -> Agent.get(tip_agent, & &1) end
      )

    p1 = add_stub_peer(cm, :block_relay, {"250.20.1.1", 18_201}, last_block_time: t0 - 500)
    p2 = add_stub_peer(cm, :block_relay, {"250.21.1.1", 18_202}, last_block_time: t0 - 1_000)
    :sys.replace_state(cm, &%{&1 | next_feeler: Clock.mono(clock, :second) + 100_000})
    :sys.replace_state(book, &%{&1 | cands: [cand(42, 18_403)]})

    # Enable extra block-relay rotation and trigger one rotation peer.
    Clock.advance(clock, 45)
    Clock.tick(cm)
    assert Connman.stale_tip_state(cm).extra_block_relay_enabled

    Clock.advance(clock, 1_200)
    Clock.tick(cm)
    assert_receive {:started_peer, extra_pid, :block_relay, {"250.42.1.1", 18_403}}, 2_000
    send(cm, {:peer_ready, extra_pid, {"250.42.1.1", 18_403}, :block_relay, 9})

    # Delivers no blocks: after MINIMUM_CONNECT_TIME + check interval, extra_pid is evicted.
    Clock.advance(clock, 45)
    Clock.tick(cm)
    assert_receive {:evicted, ^extra_pid, {"250.42.1.1", 18_403}, :evicted}, 2_000
    assert Map.has_key?(Connman.peers(cm), p1)
    assert Map.has_key?(Connman.peers(cm), p2)
  end

  test "manual (-connect) mode never triggers stale-tip extra outbound peers" do
    clock = Clock.new()
    Clock.advance(clock, 0)
    t0 = Clock.now(clock)

    tip_agent =
      start_supervised!(
        Supervisor.child_spec({Agent, fn -> %{hash: <<1::256>>, time: t0} end},
          id: :tip_agent_man
        )
      )

    {:ok, book} = GenServer.start_link(FakeBook, {[cand(50, 18_501)], self()})
    {:ok, sup} = DynamicSupervisor.start_link(strategy: :one_for_one)

    node = %{
      params: @p,
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil,
      clock: clock
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        clock: clock,
        connect: [],
        tip_info_fun: fn -> Agent.get(tip_agent, & &1) end
      )

    Clock.advance(clock, 3_600)
    Clock.tick(cm)
    refute Connman.stale_tip_state(cm).try_new_outbound_peer
    refute_received {:selected, _, _}
  end

  test "real Peer reports last_block_announcement and chain_sync_protect to Connman on new best headers",
       %{tmp_dir: dir} do
    clock = Clock.new()
    Clock.advance(clock, 0)

    %{n: n} = TestNode.start(dir, listen: 0, clock: clock)

    {peer_pid, sock} =
      FakePeer.connect_from(n,
        conn_type: :outbound_full_relay,
        node: %{connman: n.connman, clock: clock}
      )

    # Track the fake-connected outbound peer in Connman so it receives peer_stats.
    :sys.replace_state(n.connman, fn st ->
      id = st.next_peer_id
      mon = Process.monitor(peer_pid)

      p = %{
        id: id,
        type: :outbound_full_relay,
        target: {"127.0.0.1", 18_444},
        group: <<1, 127, 0>>,
        network: :ipv4,
        ready: true,
        v2: false,
        evicting: false,
        evict_deadline: nil,
        prefer_evict: false,
        stats: %{
          connected: Clock.mono(clock, :microsecond),
          min_ping: :infinity,
          last_block_time: 0,
          last_block_announcement: 0,
          last_tx_time: 0,
          chain_sync_protect: false,
          relevant_services: true,
          relay_txs: true
        },
        last_block: 0,
        last_tx: 0,
        services: 9
      }

      %{
        st
        | next_peer_id: id + 1,
          monitors: Map.put(st.monitors, peer_pid, mon),
          peers: Map.put(st.peers, peer_pid, p)
      }
    end)

    # Initially no block announcements and not chain-sync protected.
    p0 = Map.fetch!(Connman.peers(n.connman), peer_pid)
    assert p0.stats.last_block_announcement == 0
    refute p0.stats.chain_sync_protect

    # Peer announces a valid new block header above our genesis tip.
    b1 = BlockBuilder.build(@p.genesis.header, [BlockBuilder.coinbase(1, 50 * 100_000_000)])
    FakePeer.send_msgs(sock, [{:headers, [b1.header]}])

    wait_until(fn ->
      p = Map.fetch!(Connman.peers(n.connman), peer_pid)
      p.stats.last_block_announcement > 0 and p.stats.chain_sync_protect
    end)

    ann1 = Map.fetch!(Connman.peers(n.connman), peer_pid).stats.last_block_announcement

    # Re-sending the same already-known header later must NOT refresh last_block_announcement.
    Clock.advance(clock, 120)
    FakePeer.send_msgs(sock, [{:headers, [b1.header]}, {:ping, 777}])
    assert [{"pong", <<777::little-64>>}] = FakePeer.recv(sock, ["pong"], 1)
    assert Map.fetch!(Connman.peers(n.connman), peer_pid).stats.last_block_announcement == ann1

    # Verify BlockDownload.in_flight_peers/1 returns an empty set once idle.
    assert MapSet.size(BlockDownload.in_flight_peers(n.block_download)) == 0
    :gen_tcp.close(sock)
  end
end
