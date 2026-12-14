defmodule Exnode.P2P.ConnmanBanTest do
  @moduledoc """
  Connman enforcement of manual bans (`Exnode.P2P.BanList` / `banlist.json`):
    * Unconditional inbound rejection (even when inbound slots are free)
    * Outbound selection & anchor reconnection skip banned addresses/subnets
    * Gossip filtering (`reject_discouraged/2`) drops banned addresses/subnets
    * Active peers matching a newly added ban receive `{:disconnect, :banned}`
    * `banlist.json` persists immediately on mutation and reloads across restarts
    * Pre-seeded `banlist.json` and startup `static_bans` take effect before any RPC
  """
  use ExUnit.Case, async: false
  import Exnode.Test.Wait

  alias Exnode.Clock
  alias Exnode.P2P.{AddrMan, BanList, BanMan, Connman, Message, NetAddr, PeerFile, SubNet}

  @moduletag :tmp_dir
  @p Exnode.ChainParams.get(:regtest)
  @now 1_800_000_000

  defp clocks do
    c = Clock.new()
    Clock.set(c, @now)
    c
  end

  defp node_map(addrman \\ nil) do
    %{
      params: @p,
      addrman: addrman,
      services: Message.service(:network) + Message.service(:witness),
      nonce: 1,
      user_agent: "/t/",
      headers: nil,
      sync: nil
    }
  end

  defp start_cm(dir, c, opts \\ []) do
    {:ok, sup} = DynamicSupervisor.start_link(strategy: :one_for_one)
    bm_name = :"BanManTest_#{System.unique_integer([:positive])}"

    {:ok, bm_pid} =
      BanMan.start_link(
        [
          name: bm_name,
          magic: @p.magic,
          banlist_path: Keyword.get(opts, :banlist_path, Path.join(dir, "banlist.json")),
          clock: c
        ] ++ Keyword.take(opts, [:bantime, :static_bans])
      )

    {:ok, cm} =
      Connman.start_link(
        [
          node: Keyword.get(opts, :node, node_map()),
          peer_sup: sup,
          banman: bm_name,
          connect: Keyword.get(opts, :connect, []),
          magic: @p.magic,
          max_connections: Keyword.get(opts, :max_connections, 20),
          clock: c
        ] ++
          Keyword.drop(opts, [
            :node,
            :connect,
            :max_connections,
            :banlist_path,
            :bantime,
            :static_bans
          ])
      )

    # Pass the registered name so Connman exercises the lock-free ETS path.
    _ = bm_pid
    {cm, bm_name}
  end

  test "banned IP/CIDR is rejected on inbound even with plenty of free slots", %{tmp_dir: dir} do
    c = clocks()
    {cm, bm} = start_cm(dir, c, max_connections: 50)

    assert Connman.accept_inbound?(cm, {"198.51.100.7", 50_000})
    assert {:ok, _} = BanMan.ban(bm, "198.51.100.0/24", bantime: 3_600)

    assert Connman.banned?(cm, {"198.51.100.7", 50_000})
    assert Connman.banned?(cm, {"::ffff:198.51.100.99", 50_001})
    refute Connman.accept_inbound?(cm, {"198.51.100.7", 50_000})
    refute Connman.accept_inbound?(cm, {"::ffff:198.51.100.99", 50_001})
    assert Connman.accept_inbound?(cm, {"198.51.101.7", 50_000})

    # Expires after bantime.
    Clock.advance(c, 3_600)
    refute Connman.banned?(cm, {"198.51.100.7", 50_000})
    assert Connman.accept_inbound?(cm, {"198.51.100.7", 50_000})
  end

  test "banning a CIDR + disconnect_subnet immediately disconnects matching connected peers and leaves others alone",
       %{tmp_dir: dir} do
    c = clocks()
    {cm, bm} = start_cm(dir, c)
    parent = self()

    spawn_peer = fn label ->
      spawn(fn ->
        receive do
          {:disconnect, reason} ->
            send(parent, {:disconnected, label, reason})
        end
      end)
    end

    p_hit1 = spawn_peer.(:hit1)
    p_hit2 = spawn_peer.(:hit2)
    p_keep = spawn_peer.(:keep)

    assert :ok = Connman.register_inbound(cm, p_hit1, {"203.0.113.10", 50_001})
    assert :ok = Connman.register_inbound(cm, p_hit2, {"203.0.113.200", 50_002})
    assert :ok = Connman.register_inbound(cm, p_keep, {"198.51.100.1", 50_003})

    assert {:ok, subnet} = BanMan.ban(bm, "203.0.113.0/24")
    assert :ok = Connman.disconnect_subnet(cm, subnet)

    assert_receive {:disconnected, :hit1, :banned}, 1_000
    assert_receive {:disconnected, :hit2, :banned}, 1_000
    refute_receive {:disconnected, :keep, _}, 100

    wait_until(fn ->
      peers = Connman.peers(cm)
      not Map.has_key?(peers, p_hit1) and not Map.has_key?(peers, p_hit2)
    end)

    assert Map.has_key?(Connman.peers(cm), p_keep)
    Process.exit(p_keep, :kill)
  end

  test "banlist.json persists immediately and reloads across restarts; pre-seeded files work",
       %{tmp_dir: dir} do
    c = clocks()
    ban_path = Path.join(dir, "banlist.json")

    # Pre-seed a Core-format banlist.json before first boot.
    File.write!(
      ban_path,
      Jason.encode!(%{
        "banned_nets" => [
          %{
            "version" => 1,
            "ban_created" => @now - 10,
            "banned_until" => @now + 7_200,
            "address" => "192.0.2.0/24"
          }
        ]
      })
    )

    {cm1, bm1} = start_cm(dir, c, banlist_path: ban_path)
    assert Connman.banned?(cm1, {"192.0.2.42", 8333})
    refute Connman.accept_inbound?(cm1, {"192.0.2.42", 8333})

    # Add another ban and check duplicate/unban/clear semantics.
    assert {:error, :already_banned} = BanMan.ban(bm1, "192.0.2.42")
    assert {:error, :already_banned} = BanMan.ban(bm1, "192.0.2.0/24")
    assert {:ok, _} = BanMan.ban(bm1, "2001:db8::/32", bantime: 3_600)
    assert {:error, :invalid_subnet} = BanMan.ban(bm1, "not-an-ip")

    # Immediately written to banlist.json (no tick required).
    assert {:ok, on_disk} = BanList.read_file(ban_path, @now)
    assert BanList.size(on_disk) == 2

    GenServer.stop(cm1)
    GenServer.stop(bm1)

    # Restart BanMan + Connman: both bans are active.
    {cm2, bm2} = start_cm(dir, c, banlist_path: ban_path)
    assert Connman.banned?(cm2, {"192.0.2.42", 8333})
    assert Connman.banned?(cm2, {"2001:db8:abcd::1", 8333})
    assert length(BanMan.list_banned(bm2)) == 2

    assert :ok = BanMan.unban(bm2, "2001:db8::/32")
    assert {:error, :not_found} = BanMan.unban(bm2, "2001:db8::/32")
    refute Connman.banned?(cm2, {"2001:db8:abcd::1", 8333})

    assert :ok = BanMan.clear_banned(bm2)
    assert BanMan.list_banned(bm2) == []
    refute Connman.banned?(cm2, {"192.0.2.42", 8333})

    assert {:ok, empty_on_disk} = BanList.read_file(ban_path, @now)
    assert BanList.size(empty_on_disk) == 0
    GenServer.stop(cm2)
    GenServer.stop(bm2)
  end

  test "static_bans from startup options survive clear_banned and are not written to banlist.json",
       %{tmp_dir: dir} do
    c = clocks()
    ban_path = Path.join(dir, "banlist.json")
    {:ok, static_cidr} = SubNet.parse("198.51.100.0/24")

    {cm, bm} = start_cm(dir, c, banlist_path: ban_path, static_bans: [static_cidr])
    assert Connman.banned?(cm, {"198.51.100.5", 8333})
    refute Connman.accept_inbound?(cm, {"198.51.100.5", 8333})
    assert BanMan.list_banned(bm) == []

    assert {:ok, _} = BanMan.ban(bm, "203.0.113.1")
    assert :ok = BanMan.clear_banned(bm)
    refute Connman.banned?(cm, {"203.0.113.1", 8333})
    assert Connman.banned?(cm, {"198.51.100.5", 8333})

    assert {:ok, on_disk} = BanList.read_file(ban_path, @now)
    assert BanList.size(on_disk) == 0
    GenServer.stop(cm)
    GenServer.stop(bm)
  end

  test "Exnode.Node boots with static_bans and pre-seeded banlist.json", %{tmp_dir: dir} do
    chain_dir = Path.join(dir, "regtest")
    File.mkdir_p!(chain_dir)
    ban_path = Path.join(chain_dir, "banlist.json")

    File.write!(
      ban_path,
      Jason.encode!(%{
        "banned_nets" => [
          %{
            "version" => 1,
            "ban_created" => @now,
            "banned_until" => @now + 7_200,
            "address" => "192.0.2.0/24"
          }
        ]
      })
    )

    c = clocks()

    %{n: n} =
      Exnode.Test.Node.start(dir,
        clock: c,
        static_bans: ["198.51.100.0/24"],
        bantime: 1_800
      )

    assert BanMan.banned?(n.banman, {"192.0.2.5", 18444})
    assert BanMan.banned?(n.banman, {"198.51.100.5", 18444})
    refute BanMan.banned?(n.banman, {"203.0.113.5", 18444})
    assert Connman.banned?(n.connman, {"192.0.2.5", 18444})

    assert {:ok, _} = BanMan.ban(n.banman, "203.0.113.5")
    [_, %{address: "203.0.113.5/32", ban_duration: 1_800}] = BanMan.list_banned(n.banman)
  end

  test "gossip filter (reject_discouraged / BanMan.reject_unwanted), outbound selection, and anchor reconnection skip banned peers",
       %{tmp_dir: dir} do
    c = clocks()
    {:ok, addrman} = AddrMan.start_link(path: Path.join(dir, "peers.dat"), magic: @p.magic)
    svc = Message.service(:network) + Message.service(:witness)

    banned_addr = %{
      net: :ipv4,
      addr: <<198, 51, 100, 10>>,
      port: 18444,
      services: svc,
      time: @now
    }

    ok_addr = %{net: :ipv4, addr: <<203, 0, 113, 10>>, port: 18444, services: svc, time: @now}

    # Add banned anchor to anchors.dat.
    anchors_path = Path.join(dir, "anchors.dat")
    :ok = PeerFile.write(anchors_path, @p.magic, [banned_addr])

    # Add only the banned address to AddrMan.
    AddrMan.add(addrman, [banned_addr], {:internal, "seed"}, 0)

    {:ok, ban_cidr} = SubNet.parse("198.51.100.0/24")

    {cm, bm} =
      start_cm(dir, c,
        node: node_map(addrman),
        connect: nil,
        anchors_path: anchors_path,
        static_bans: [ban_cidr]
      )

    # Gossip filter drops banned addresses alongside discouraged ones.
    assert Connman.reject_discouraged(cm, [banned_addr, ok_addr]) == [ok_addr]
    assert BanMan.reject_unwanted(bm, [banned_addr, ok_addr]) == [ok_addr]

    # Tick Connman: neither anchor nor outbound selection should dial the banned address.
    Clock.tick(cm)
    assert Connman.peers(cm) == %{}

    # Also verify Tor v3 static ban works in gossip filtering and inbound checks.
    onion_pub = :binary.copy(<<0x7A>>, 32)
    onion_host = NetAddr.onion_string(onion_pub)
    assert {:ok, _} = BanMan.ban(bm, onion_host)
    assert Connman.banned?(cm, {onion_host, 8333})
    onion_entry = %{net: :torv3, addr: onion_pub, port: 8333, services: svc, time: @now}
    assert BanMan.reject_unwanted(bm, [onion_entry, ok_addr]) == [ok_addr]

    GenServer.stop(cm)
    GenServer.stop(bm)
    GenServer.stop(addrman)
  end
end
