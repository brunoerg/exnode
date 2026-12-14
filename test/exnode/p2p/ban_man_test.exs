defmodule Exnode.P2P.BanManTest do
  @moduledoc """
  Tests for `Exnode.P2P.BanMan`:
    * Lock-free ETS reads via registered name and via `BanMan.table/1` ref
      (verified while the `BanMan` GenServer is suspended with `:sys.suspend/1`)
    * Single-host exact bans, CIDR bans, Tor v3 bans, and discouragement cap
      evictions stay reconciled in ETS
    * `BanMan` survives `Connman` crashes/restarts under `Exnode.Node`
      (`p2p_sup` `:rest_for_one` places `BanMan` before `conns_sup`)
  """
  use ExUnit.Case, async: false
  import Exnode.Test.Wait

  alias Exnode.Clock
  alias Exnode.P2P.{BanMan, Connman, NetAddr}

  @moduletag :tmp_dir
  @p Exnode.ChainParams.get(:regtest)
  @now 1_800_000_000

  defp clocks do
    c = Clock.new()
    Clock.set(c, @now)
    c
  end

  test "lock-free ETS reads succeed even while BanMan GenServer is suspended", %{tmp_dir: dir} do
    c = clocks()
    name = :"BanManLockFree_#{System.unique_integer([:positive])}"

    {:ok, pid} =
      BanMan.start_link(
        name: name,
        magic: @p.magic,
        clock: c,
        banlist_path: Path.join(dir, "banlist.json"),
        discouraged_path: Path.join(dir, "discouraged.dat"),
        static_bans: ["198.51.100.0/24"]
      )

    tab = BanMan.table(name)

    assert :ok = BanMan.discourage(name, {"1.2.3.4", 8333})
    assert {:ok, _} = BanMan.ban(name, "203.0.113.7", bantime: 3_600)
    assert {:ok, _} = BanMan.ban(name, "2001:db8::/32", bantime: 3_600)

    onion_pub = :binary.copy(<<0x42>>, 32)
    onion_host = NetAddr.onion_string(onion_pub)
    assert {:ok, _} = BanMan.ban(name, onion_host, bantime: 3_600)

    # Suspend the GenServer: any GenServer.call would block until timeout.
    :sys.suspend(pid)

    try do
      for target <- [name, tab] do
        assert BanMan.discouraged?(target, {"1.2.3.4", 9999})
        assert BanMan.discouraged?(target, {"::ffff:1.2.3.4", 9999})
        refute BanMan.discouraged?(target, {"5.6.7.8", 9999})

        assert BanMan.banned?(target, {"203.0.113.7", 8333})
        assert BanMan.banned?(target, {"198.51.100.55", 8333})
        assert BanMan.banned?(target, {"2001:db8:abcd::1", 8333})
        assert BanMan.banned?(target, {onion_host, 8333})
        refute BanMan.banned?(target, {"203.0.113.8", 8333})

        addrs = [
          %{net: :ipv4, addr: <<1, 2, 3, 4>>, port: 8333},
          %{net: :ipv4, addr: <<203, 0, 113, 7>>, port: 8333},
          %{net: :ipv4, addr: <<198, 51, 100, 9>>, port: 8333},
          %{net: :torv3, addr: onion_pub, port: 8333},
          %{net: :ipv4, addr: <<8, 8, 8, 8>>, port: 8333}
        ]

        assert BanMan.reject_unwanted(target, addrs) == [
                 %{net: :ipv4, addr: <<8, 8, 8, 8>>, port: 8333}
               ]
      end

      # Expiry is evaluated lock-free against the clock in ETS.
      Clock.advance(c, 3_600)
      refute BanMan.banned?(name, {"203.0.113.7", 8333})
      refute BanMan.banned?(name, {"2001:db8:abcd::1", 8333})
      refute BanMan.banned?(name, {onion_host, 8333})
      # Static bans never expire.
      assert BanMan.banned?(name, {"198.51.100.55", 8333})
    after
      :sys.resume(pid)
      GenServer.stop(pid)
    end
  end

  test "discouragement cap eviction reconciles ETS entries", %{tmp_dir: dir} do
    c = clocks()
    name = :"BanManCap_#{System.unique_integer([:positive])}"

    {:ok, pid} =
      BanMan.start_link(
        name: name,
        magic: @p.magic,
        clock: c,
        discouraged_path: Path.join(dir, "discouraged.dat"),
        discouraged_cap: 10
      )

    for i <- 1..11 do
      Clock.advance(c, 1)
      assert :ok = BanMan.discourage(name, {"10.0.0.#{i}", 8333})
    end

    # Oldest entry was evicted both in state and in ETS.
    refute BanMan.discouraged?(name, {"10.0.0.1", 8333})
    assert BanMan.discouraged?(name, {"10.0.0.11", 8333})

    ets_disc_count = length(:ets.match_object(name, {{:disc, :_}, :_}))
    assert ets_disc_count <= 10
    GenServer.stop(pid)
  end

  test "discouragement prune-at-cap (unchanged size) still removes expired ETS rows", %{
    tmp_dir: dir
  } do
    c = clocks()
    name = :"BanManPruneCap_#{System.unique_integer([:positive])}"

    {:ok, pid} =
      BanMan.start_link(
        name: name,
        magic: @p.magic,
        clock: c,
        discouraged_path: Path.join(dir, "discouraged.dat"),
        discouraged_cap: 3
      )

    assert :ok = BanMan.discourage(name, {"10.0.0.1", 8333})
    Clock.advance(c, 10)
    assert :ok = BanMan.discourage(name, {"10.0.0.2", 8333})
    assert :ok = BanMan.discourage(name, {"10.0.0.3", 8333})

    # Expire only 10.0.0.1, then insert 10.0.0.4: map size stays 3 (3 -> 2 -> 3),
    # and ETS must also drop 10.0.0.1 instead of leaking it.
    Clock.advance(c, 24 * 3600 - 5)
    assert :ok = BanMan.discourage(name, {"10.0.0.4", 8333})

    ets_keys =
      :ets.match_object(name, {{:disc, :_}, :_})
      |> Enum.map(fn {{:disc, k}, _} -> k end)
      |> MapSet.new()

    assert MapSet.size(ets_keys) == 3
    refute MapSet.member?(ets_keys, {:ipv4, <<10, 0, 0, 1>>})
    assert MapSet.member?(ets_keys, {:ipv4, <<10, 0, 0, 4>>})
    GenServer.stop(pid)
  end

  test "reads against a missing/stopped named table degrade gracefully to false/passthrough" do
    missing = :"BanManDoesNotExist_#{System.unique_integer([:positive])}"
    refute BanMan.banned?(missing, {"192.0.2.1", 8333})
    refute BanMan.discouraged?(missing, {"192.0.2.1", 8333})
    addrs = [%{net: :ipv4, addr: <<192, 0, 2, 1>>, port: 8333}]
    assert BanMan.reject_unwanted(missing, addrs) == addrs
  end

  test "BanMan survives a Connman crash in Exnode.Node and keeps bans + discouragements",
       %{tmp_dir: dir} do
    c = clocks()
    %{n: n} = Exnode.Test.Node.start(dir, clock: c)

    bm_pid_before = GenServer.whereis(n.banman)
    cm_pid_before = GenServer.whereis(n.connman)

    assert {:ok, _} = BanMan.ban(n.banman, "198.51.100.0/24", bantime: 3_600)
    assert :ok = BanMan.discourage(n.banman, {"203.0.113.9", 8333})

    # Kill Connman: ConnsSup restarts Connman + PeerSup, BanMan stays up untouched.
    ref = Process.monitor(cm_pid_before)
    Process.exit(cm_pid_before, :kill)
    assert_receive {:DOWN, ^ref, :process, ^cm_pid_before, :killed}, 2_000
    wait_until(fn -> (p = GenServer.whereis(n.connman)) && p != cm_pid_before end)

    assert GenServer.whereis(n.banman) == bm_pid_before
    assert BanMan.banned?(n.banman, {"198.51.100.42", 8333})
    assert BanMan.discouraged?(n.banman, {"203.0.113.9", 8333})
    assert Connman.banned?(n.connman, {"198.51.100.42", 8333})
    assert Connman.discouraged?(n.connman, {"203.0.113.9", 8333})
    refute Connman.accept_inbound?(n.connman, {"198.51.100.42", 8333})
  end
end
