defmodule Exnode.P2P.Socks5TorTest do
  @moduledoc """
  Tests for Tor v3 `.onion` address coding (`NetAddr`), SOCKS5 client &
  stream-isolation handshake (`Socks5`), `.onion` no-DNS-leak guard (`Peer.Conn`),
  `Discouraged` Tor v3 keys, `Connman` proxy/onlynet/anchor/privacy-netgroup
  selection, and end-to-end `TestNode` + RPC dialing through a mock SOCKS5 proxy.
  """
  use Exnode.NodeCase

  alias Exnode.P2P.{AddrMan, Connman, Discouraged, NetAddr, Socks5}
  alias Exnode.P2P.Peer.Conn
  alias Exnode.RPC.Methods

  @p Exnode.ChainParams.get(:regtest)
  # Known valid Tor v3 address from Bitcoin Core `denialofservice_tests.cpp`.
  @core_onion "pg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"

  # --- Tor v3 encoding/decoding & Discouraged --------------------------------

  describe "NetAddr Tor v3 .onion" do
    test "parses and round-trips Core's Tor v3 vector and random pubkeys" do
      assert {:ok, pubkey} = NetAddr.parse_onion(@core_onion)
      assert byte_size(pubkey) == 32
      assert NetAddr.onion_string(pubkey) == @core_onion
      # Case-insensitive parsing normalizes back to lowercase.
      assert {:ok, ^pubkey} = NetAddr.parse_onion(String.upcase(@core_onion))

      # from_target and ip_string round-trip.
      addr = NetAddr.from_target({@core_onion, 8333})
      assert addr == %{net: :torv3, addr: pubkey, port: 8333}
      assert NetAddr.ip_string(addr) == @core_onion
      assert NetAddr.valid?(addr)
      assert NetAddr.routable?(addr)
      refute NetAddr.local?(addr)

      for _ <- 1..20 do
        pk = :crypto.strong_rand_bytes(32)
        onion = NetAddr.onion_string(pk)
        assert byte_size(onion) == 62
        assert String.ends_with?(onion, ".onion")
        assert {:ok, ^pk} = NetAddr.parse_onion(onion)
      end
    end

    test "rejects malformed, wrong-version, bad-checksum, and Tor v2 onion strings" do
      # Flip one char -> checksum mismatch.
      bad_cksum = "qg6mmjiyjmcrsslvykfwnntlaru7p5svn6y2ymmju6nubxndf4pscryd.onion"
      assert NetAddr.parse_onion(bad_cksum) == :error

      # Wrong version byte (version 4 instead of 3).
      pk = :crypto.strong_rand_bytes(32)
      ck = NetAddr.torv3_checksum(pk)

      bad_ver =
        Base.encode32(<<pk::binary, ck::binary, 4>>, case: :lower, padding: false) <> ".onion"

      assert NetAddr.parse_onion(bad_ver) == :error

      # Tor v2 (16 chars) rejected.
      assert NetAddr.parse_onion("aaaaaaaaaaaaaaaa.onion") == :error
      # Missing suffix / NUL byte / bad base32.
      assert NetAddr.parse_onion(String.trim_trailing(@core_onion, ".onion")) == :error
      assert NetAddr.parse_onion(@core_onion <> <<0>>) == :error
      assert NetAddr.parse_onion(String.duplicate("!", 56) <> ".onion") == :error
    end

    test "Discouraged keys and persists Tor v3 .onion peers" do
      {:ok, pubkey} = NetAddr.parse_onion(@core_onion)
      assert Discouraged.key({@core_onion, 8333}) == {:torv3, pubkey}
      assert Discouraged.key({:torv3, pubkey, 8333}) == {:torv3, pubkey}
      assert Discouraged.key(%{net: :torv3, addr: pubkey, port: 8333}) == {:torv3, pubkey}

      now = 1_700_000_000
      t = Discouraged.new() |> Discouraged.put({:torv3, pubkey}, now)
      assert Discouraged.member?(t, {:torv3, pubkey}, now + 100)
      t2 = Discouraged.from_term(Discouraged.to_term(t), now + 100)
      assert Discouraged.member?(t2, {:torv3, pubkey}, now + 100)
    end
  end

  # --- SOCKS5 wire codecs & proxy routing ------------------------------------

  describe "Socks5 codecs and routing" do
    test "proxy_for and reachable_nets honor --proxy, --onion, and --onlynet" do
      none = Socks5.config()
      assert Socks5.proxy_for(none, :ipv4) == nil
      assert Socks5.proxy_for(none, :torv3) == nil
      assert Socks5.reachable_nets(none) == [:ipv4, :ipv6]

      onion_only = Socks5.config(onion: {"127.0.0.1", 9050})
      assert Socks5.proxy_for(onion_only, :ipv4) == nil

      assert Socks5.proxy_for(onion_only, :torv3) == %{
               host: "127.0.0.1",
               port: 9050,
               randomize: true
             }

      assert Socks5.reachable_nets(onion_only) == [:ipv4, :ipv6, :torv3]
      assert Socks5.reachable_nets(onion_only, [:torv3]) == [:torv3]

      both =
        Socks5.config(proxy: {"127.0.0.1", 9050}, onion: {"::1", 9150}, proxy_randomize: false)

      assert Socks5.proxy_for(both, :ipv4) == %{host: "127.0.0.1", port: 9050, randomize: false}
      assert Socks5.proxy_for(both, :torv3) == %{host: "::1", port: 9150, randomize: false}
      assert Socks5.format_proxy(Socks5.proxy_for(both, :torv3)) == "[::1]:9150"
      assert Socks5.format_proxy(nil) == ""

      assert Socks5.dns_allowed?(none, [:ipv4, :ipv6])
      assert Socks5.dns_allowed?(onion_only, [:ipv4, :ipv6, :torv3])
      refute Socks5.dns_allowed?(onion_only, [:torv3])
      assert Socks5.dns_allowed?(both, [:torv3])
    end

    test "rejects .onion hosts as SOCKS5 proxy endpoints (no local DNS leak)" do
      assert_raise ArgumentError, ~r/cannot be a \.onion/, fn ->
        Socks5.config(proxy: {@core_onion, 9050})
      end

      assert_raise ArgumentError, ~r/cannot be a \.onion/, fn ->
        Socks5.config(onion: {String.upcase(@core_onion), 9050})
      end

      assert_raise ArgumentError, ~r/cannot be a \.onion/, fn ->
        Socks5.config(onion: %{host: "bad.onion", port: 9050})
      end

      assert {:error, :invalid_proxy_host} =
               Socks5.connect(@core_onion, 9050, "203.0.113.1", 8333)
    end

    test "encode_connect enforces length and port limits and error_reason maps RFC 1928 + Tor codes" do
      assert {:error, :invalid_destination} = Socks5.encode_connect("", 8333)

      assert {:error, :invalid_destination} =
               Socks5.encode_connect(String.duplicate("a", 256), 8333)

      assert {:error, :invalid_destination} = Socks5.encode_connect(@core_onion, 0)
      assert {:error, :invalid_destination} = Socks5.encode_connect(@core_onion, 65_536)

      assert {:ok, <<5, 1, 0, 3, 62, @core_onion::binary, 8333::big-16>>} =
               Socks5.encode_connect(@core_onion, 8333)

      assert Socks5.error_reason(0x05) == :connection_refused
      assert Socks5.error_reason(0xF0) == :tor_hs_desc_not_found
      assert Socks5.error_reason(0xF7) == :tor_hs_intro_timeout
      assert Socks5.error_reason(0x99) == {:unknown_reply, 0x99}

      c1 = Socks5.random_credentials()
      c2 = Socks5.random_credentials()
      assert c1 != c2
    end

    test "Peer.Conn refuses direct .onion dials without a proxy (no DNS leak)" do
      conn = Conn.new(magic: @p.magic, inbound: false, v2: false, proxy: nil)
      assert {:error, :no_proxy_for_onion} = Conn.connect(conn, {@core_onion, 8333}, nil)
    end
  end

  # --- Live mock SOCKS5 server tests -----------------------------------------

  # Starts a one-shot mock SOCKS5 server running `handler.(sock)`.
  defp start_mock_proxy(handler) do
    {:ok, lsock} = :gen_tcp.listen(0, [:binary, active: false, reuseaddr: true])
    {:ok, port} = :inet.port(lsock)

    pid =
      spawn_link(fn ->
        case :gen_tcp.accept(lsock, 5_000) do
          {:ok, sock} ->
            :gen_tcp.close(lsock)
            handler.(sock)

          _ ->
            :gen_tcp.close(lsock)
        end
      end)

    {port, pid}
  end

  describe "Socks5 live handshake" do
    test "USER_PASS stream isolation sends unique credentials and tunnels bytes cleanly" do
      test = self()

      handler = fn sock ->
        {:ok, <<5, 2, 0, 2>>} = :gen_tcp.recv(sock, 4, 2_000)
        :ok = :gen_tcp.send(sock, <<5, 2>>)
        {:ok, <<1, ulen>>} = :gen_tcp.recv(sock, 2, 2_000)
        {:ok, user} = :gen_tcp.recv(sock, ulen, 2_000)
        {:ok, <<plen>>} = :gen_tcp.recv(sock, 1, 2_000)
        {:ok, pass} = :gen_tcp.recv(sock, plen, 2_000)
        send(test, {:auth, user, pass})
        :ok = :gen_tcp.send(sock, <<1, 0>>)

        {:ok, <<5, 1, 0, 3, dlen>>} = :gen_tcp.recv(sock, 5, 2_000)
        {:ok, dest} = :gen_tcp.recv(sock, dlen, 2_000)
        {:ok, <<dport::big-16>>} = :gen_tcp.recv(sock, 2, 2_000)
        send(test, {:connect, dest, dport})

        # Reply with DOMAINNAME bound address to exercise variable-length drain.
        :ok = :gen_tcp.send(sock, <<5, 0, 0, 3, 4, "bind", 9050::big-16>>)
        {:ok, "hello-tor"} = :gen_tcp.recv(sock, 9, 2_000)
        :ok = :gen_tcp.send(sock, "pong-tor")
        :gen_tcp.close(sock)
      end

      {port1, _} = start_mock_proxy(handler)
      {port2, _} = start_mock_proxy(handler)

      {:ok, s1} = Socks5.connect("127.0.0.1", port1, @core_onion, 8333, randomize: true)
      assert_receive {:auth, u1, p1}, 2_000
      assert_receive {:connect, @core_onion, 8333}, 2_000
      :ok = :gen_tcp.send(s1, "hello-tor")
      assert_receive {:tcp, ^s1, "pong-tor"}, 2_000
      :gen_tcp.close(s1)

      {:ok, s2} = Socks5.connect("127.0.0.1", port2, @core_onion, 8333, randomize: true)
      assert_receive {:auth, u2, p2}, 2_000
      assert {u1, p1} != {u2, p2}
      :ok = :gen_tcp.send(s2, "hello-tor")
      assert_receive {:tcp, ^s2, "pong-tor"}, 2_000
      :gen_tcp.close(s2)
    end

    test "NOAUTH handshake and IPv6 bound reply succeed" do
      {port, _} =
        start_mock_proxy(fn sock ->
          {:ok, <<5, 1, 0>>} = :gen_tcp.recv(sock, 3, 2_000)
          :ok = :gen_tcp.send(sock, <<5, 0>>)
          {:ok, <<5, 1, 0, 3, dlen>>} = :gen_tcp.recv(sock, 5, 2_000)
          {:ok, _dest} = :gen_tcp.recv(sock, dlen + 2, 2_000)
          :ok = :gen_tcp.send(sock, <<5, 0, 0, 4, 0::128, 8333::big-16>>)
          :ok = :gen_tcp.send(sock, "ok")
          :gen_tcp.close(sock)
        end)

      {:ok, s} = Socks5.connect("127.0.0.1", port, "203.0.113.1", 8333, randomize: false)
      assert_receive {:tcp, ^s, "ok"}, 2_000
      :gen_tcp.close(s)
    end

    test "maps Tor extended reply codes and auth failures cleanly" do
      {port_tor_err, _} =
        start_mock_proxy(fn sock ->
          {:ok, _} = :gen_tcp.recv(sock, 3, 2_000)
          :ok = :gen_tcp.send(sock, <<5, 0>>)
          {:ok, <<5, 1, 0, 3, dlen>>} = :gen_tcp.recv(sock, 5, 2_000)
          {:ok, _} = :gen_tcp.recv(sock, dlen + 2, 2_000)
          :ok = :gen_tcp.send(sock, <<5, 0xF0, 0, 1, 0::32, 0::16>>)
          :gen_tcp.close(sock)
        end)

      assert {:error, {:socks5, :tor_hs_desc_not_found}} =
               Socks5.connect("127.0.0.1", port_tor_err, @core_onion, 8333, randomize: false)

      {port_auth_err, _} =
        start_mock_proxy(fn sock ->
          {:ok, <<5, 2, 0, 2>>} = :gen_tcp.recv(sock, 4, 2_000)
          :ok = :gen_tcp.send(sock, <<5, 2>>)
          {:ok, <<1, ulen>>} = :gen_tcp.recv(sock, 2, 2_000)
          {:ok, _} = :gen_tcp.recv(sock, ulen, 2_000)
          {:ok, <<plen>>} = :gen_tcp.recv(sock, 1, 2_000)
          {:ok, _} = :gen_tcp.recv(sock, plen, 2_000)
          :ok = :gen_tcp.send(sock, <<1, 1>>)
          :gen_tcp.close(sock)
        end)

      assert {:error, {:socks5, :auth_failed}} =
               Socks5.connect("127.0.0.1", port_auth_err, @core_onion, 8333, randomize: true)
    end
  end

  # --- End-to-end TestNode + Peer + RPC through mock SOCKS5 proxy ------------

  test "full node dials a Tor v3 .onion peer through --onion SOCKS5 proxy and reports it in RPC",
       %{tmp_dir: dir} do
    test = self()

    # Mock SOCKS5 proxy that completes SOCKS5 + RFC1929 auth, then acts as a
    # remote Bitcoin P2P v1 peer completing version/verack!
    {proxy_port, _} =
      start_mock_proxy(fn sock ->
        {:ok, <<5, 2, 0, 2>>} = :gen_tcp.recv(sock, 4, 5_000)
        :ok = :gen_tcp.send(sock, <<5, 2>>)
        {:ok, <<1, ulen>>} = :gen_tcp.recv(sock, 2, 5_000)
        {:ok, _user} = :gen_tcp.recv(sock, ulen, 5_000)
        {:ok, <<plen>>} = :gen_tcp.recv(sock, 1, 5_000)
        {:ok, _pass} = :gen_tcp.recv(sock, plen, 5_000)
        :ok = :gen_tcp.send(sock, <<1, 0>>)

        {:ok, <<5, 1, 0, 3, dlen>>} = :gen_tcp.recv(sock, 5, 5_000)
        {:ok, dest} = :gen_tcp.recv(sock, dlen, 5_000)
        {:ok, <<dport::big-16>>} = :gen_tcp.recv(sock, 2, 5_000)
        send(test, {:proxy_connect, dest, dport})
        :ok = :gen_tcp.send(sock, <<5, 0, 0, 1, 127, 0, 0, 1, 9050::big-16>>)

        # Now speak Bitcoin P2P v1 over the tunneled socket.
        FakePeer.send_msgs(sock, [{:version, FakePeer.version()}, :verack])
        _ = FakePeer.recv(sock, ["verack"], 1)
        send(test, :p2p_handshake_done)

        receive do
          :stop -> :gen_tcp.close(sock)
        after
          10_000 -> :gen_tcp.close(sock)
        end
      end)

    %{n: n} =
      TestNode.start(dir,
        onion: {"127.0.0.1", proxy_port},
        connect: [{@core_onion, 8333}],
        v2_transport: false
      )

    assert_receive {:proxy_connect, @core_onion, 8333}, 5_000
    assert_receive :p2p_handshake_done, 5_000

    wait_until(fn ->
      Enum.any?(Connman.peers(n.connman), fn {_, p} ->
        p.target == {@core_onion, 8333} and p.ready
      end)
    end)

    ctx = %{
      chain_state: n.chain_state,
      headers: n.headers,
      mempool: n.mempool,
      tx_relay: n.tx_relay,
      connman: n.connman,
      params: @p,
      services: 9,
      user_agent: "/exnode:test/",
      proxies: Socks5.config(onion: {"127.0.0.1", proxy_port}),
      reachable_nets: [:ipv4, :ipv6, :torv3]
    }

    {:ok, net_info} = Methods.call("getnetworkinfo", [], ctx)
    net_json = Jason.decode!(Jason.encode!(net_info))
    nets = Map.new(net_json["networks"], &{&1["name"], &1})

    assert nets["onion"] == %{
             "name" => "onion",
             "limited" => false,
             "reachable" => true,
             "proxy" => "127.0.0.1:#{proxy_port}",
             "proxy_randomize_credentials" => true
           }

    assert nets["ipv4"]["reachable"] == true
    assert nets["ipv4"]["proxy"] == ""

    {:ok, peer_info} = Methods.call("getpeerinfo", [], ctx)
    [peer_json] = Jason.decode!(Jason.encode!(peer_info))
    assert peer_json["addr"] == "#{@core_onion}:8333"
    assert peer_json["network"] == "onion"
  end

  # --- Connman Tor v3 automatic selection & privacy guarantees ---------------

  test "Connman with --onlynet onion skips DNS seeding and dials Tor v3 peers without netgroup restriction",
       %{tmp_dir: dir} do
    test = self()
    {:ok, pk1} = NetAddr.parse_onion(@core_onion)
    # Second Tor v3 pubkey with the SAME first byte (same 4-bit netgroup!) to
    # verify privacy networks are exempt from IPv4/IPv6 one-per-netgroup cap.
    <<first, _::binary>> = pk1
    pk2 = <<first, 0xFE::248>>
    onion2 = NetAddr.onion_string(pk2)

    {:ok, book} =
      AddrMan.start_link(
        path: Path.join(dir, "peers.dat"),
        magic: @p.magic
      )

    now = System.os_time(:second)

    AddrMan.add(
      book,
      [
        %{net: :torv3, addr: pk1, port: 8333, services: 9, time: now},
        %{net: :torv3, addr: pk2, port: 8333, services: 9, time: now}
      ],
      {:internal, "seed"},
      0
    )

    # Stand-in PeerSup capturing every outbound peer's target & proxy.
    defmodule CapturePeerSup do
      use GenServer
      def init(t), do: {:ok, t}

      def handle_call({:start_child, {{Exnode.P2P.Peer, :start_link, [opts]}, _, _, _, _}}, _, t) do
        pid = spawn(fn -> receive do: (:stop -> :ok) end)
        send(t, {:dialed, opts.connect, opts.proxy, opts.conn_type})
        {:reply, {:ok, pid}, t}
      end
    end

    {:ok, sup} = GenServer.start_link(CapturePeerSup, test)

    seed_fun = fn _, _, _, _ ->
      send(test, :dns_seed_leaked)
      0
    end

    node = %{
      params: %{@p | dns_seeds: ["seed.example.test"]},
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        onion: {"127.0.0.1", 9050},
        onlynet: [:torv3],
        max_outbound_full_relay: 2,
        max_block_relay: 0,
        seed_fun: seed_fun
      )

    assert Connman.reachable_nets(cm) == [:torv3]

    # Tick twice so both Tor v3 peers (sharing the same 4-bit group!) are dialed.
    Exnode.Clock.tick(cm)
    Exnode.Clock.tick(cm)

    assert_receive {:dialed, target1, %{host: "127.0.0.1", port: 9050, randomize: true},
                    :outbound_full_relay},
                   2_000

    assert_receive {:dialed, target2, %{host: "127.0.0.1", port: 9050, randomize: true},
                    :outbound_full_relay},
                   2_000

    assert MapSet.new([target1, target2]) == MapSet.new([{@core_onion, 8333}, {onion2, 8333}])
    refute_received :dns_seed_leaked
  end

  test "Connman counts outbound Tor v3 peers toward fCountFailure and guards manual DNS under --onlynet onion",
       %{tmp_dir: dir} do
    test = self()
    {:ok, pk1} = NetAddr.parse_onion(@core_onion)
    pk2 = :crypto.strong_rand_bytes(32)
    pk3 = :crypto.strong_rand_bytes(32)

    {:ok, book} =
      AddrMan.start_link(
        path: Path.join(dir, "peers.dat"),
        magic: @p.magic
      )

    now = System.os_time(:second)

    AddrMan.add(
      book,
      [
        %{net: :torv3, addr: pk1, port: 8333, services: 9, time: now},
        %{net: :torv3, addr: pk2, port: 8333, services: 9, time: now},
        %{net: :torv3, addr: pk3, port: 8333, services: 9, time: now}
      ],
      {:internal, "seed"},
      0
    )

    defmodule CapturePeerSup2 do
      use GenServer
      def init(t), do: {:ok, t}

      def handle_call({:start_child, {{Exnode.P2P.Peer, :start_link, [opts]}, _, _, _, _}}, _, t) do
        pid = spawn(fn -> receive do: (:stop -> :ok) end)
        send(t, {:dialed, opts.connect, opts.proxy})
        {:reply, {:ok, pid}, t}
      end
    end

    {:ok, sup} = GenServer.start_link(CapturePeerSup2, test)

    node = %{
      params: %{@p | dns_seeds: []},
      addrman: book,
      services: 9,
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil
    }

    {:ok, cm} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        onion: {"127.0.0.1", 9050},
        onlynet: [:torv3],
        max_outbound_full_relay: 3,
        max_block_relay: 0
      )

    # First two dials have < 2 outbound privacy peers -> count_failures? == false.
    Exnode.Clock.tick(cm)
    assert_receive {:dialed, {h1, 8333}, _}, 2_000
    Exnode.Clock.tick(cm)
    assert_receive {:dialed, {h2, 8333}, _}, 2_000

    # Third dial has 2 outbound Tor v3 peers -> count_failures? == true.
    Exnode.Clock.tick(cm)
    assert_receive {:dialed, {h3, 8333}, _}, 2_000

    {:ok, p1} = NetAddr.parse_onion(h1)
    {:ok, p2} = NetAddr.parse_onion(h2)
    {:ok, p3} = NetAddr.parse_onion(h3)

    %{t: table} = :sys.get_state(book)
    attempts = fn pk -> table.info[table.ids[{:torv3, pk, 8333}]].attempts end

    assert attempts.(p1) == 0
    assert attempts.(p2) == 0
    assert attempts.(p3) == 1

    # Manual --connect with a clearnet DNS hostname under --onlynet onion + --onion
    # (no default --proxy) must be refused instead of leaking a local DNS lookup.
    {:ok, cm_onion_only} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        onion: {"127.0.0.1", 9050},
        onlynet: [:torv3],
        connect: [{"clearnet.example.test", 8333}, {@core_onion, 8333}]
      )

    Exnode.Clock.tick(cm_onion_only)
    assert_receive {:dialed, {@core_onion, 8333}, %{host: "127.0.0.1", port: 9050}}, 2_000
    refute_receive {:dialed, {"clearnet.example.test", 8333}, _}, 100

    # With a default --proxy, a manual DNS target IS dialed through the default proxy.
    {:ok, cm_default_proxy} =
      Connman.start_link(
        node: node,
        peer_sup: sup,
        proxy: {"127.0.0.1", 9050},
        onlynet: [:torv3],
        connect: [{"clearnet.example.test", 8333}]
      )

    Exnode.Clock.tick(cm_default_proxy)

    assert_receive {:dialed, {"clearnet.example.test", 8333}, %{host: "127.0.0.1", port: 9050}},
                   2_000
  end
end
