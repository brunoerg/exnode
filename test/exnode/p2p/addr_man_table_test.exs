defmodule Exnode.P2P.AddrMan.TableTest do
  @moduledoc """
  `AddrMan.Table` against Core v32.1 `src/test/addrman_tests.cpp`. The
  deterministic cases (bucket numbers, which address collides with which)
  depend only on the bucket hashes and the key, so they are ported with
  Core's exact expectations. Core's deterministic AddrMan uses the key
  `uint256{1}`; the bucket tests use `nKey1 = SHA256d(int32 1)`.
  """
  use ExUnit.Case, async: true

  alias Exnode.P2P.AddrMan.Table
  alias Exnode.P2P.{ASMap, NetAddr}

  @det_key <<1, 0::248>>
  @now 1_800_000_000
  @asmap_raw_path Path.expand("../../../vendor/bitcoin/src/test/data/asmap.raw", __DIR__)

  defp ip(s) do
    {:ok, t} = :inet.parse_address(to_charlist(s))

    case t do
      {a, b, c, d} -> %{net: :ipv4, addr: <<a, b, c, d>>}
      t -> %{net: :ipv6, addr: for(x <- Tuple.to_list(t), into: <<>>, do: <<x::16>>)}
    end
  end

  defp svc(s, port \\ 0), do: Map.put(ip(s), :port, port)

  # CAddress(addr, NODE_NONE): time TIME_INIT unless given.
  defp caddr(s, port \\ 0, time \\ nil),
    do: svc(s, port) |> Map.put(:time, time || Table.time_init()) |> Map.put(:services, 0)

  defp add(t, a, src, now \\ @now), do: Table.add(t, [a], src, 0, now)
  defp good(t, a, now \\ @now), do: Table.good(t, Table.key(a), true, now)

  defp hostport(nil), do: "[::]:0"

  defp hostport(%{addr: %{net: :ipv4, addr: <<a, b, c, d>>, port: p}}),
    do: "#{a}.#{b}.#{c}.#{d}:#{p}"

  describe "bucket placement (caddrinfo_get_*_bucket_legacy)" do
    setup do
      %{
        k1: Exnode.Crypto.Hash.hash256(<<1::little-32>>),
        k2: Exnode.Crypto.Hash.hash256(<<2::little-32>>)
      }
    end

    test "tried bucket", %{k1: k1, k2: k2} do
      a1 = svc("250.1.1.1", 8333)
      assert Table.tried_bucket(k1, a1) == 40
      assert Table.tried_bucket(k1, a1) != Table.tried_bucket(k2, a1)
      assert Table.tried_bucket(k1, a1) != Table.tried_bucket(k1, svc("250.1.1.1", 9999))
      assert MapSet.size(MapSet.new(0..254, &Table.tried_bucket(k1, svc("250.1.1.#{&1}")))) == 8
      assert MapSet.size(MapSet.new(0..254, &Table.tried_bucket(k1, svc("250.#{&1}.1.1")))) == 160
    end

    test "new bucket", %{k1: k1, k2: k2} do
      a1 = svc("250.1.2.1", 8333)
      src = ip("250.1.2.1")
      assert Table.new_bucket(k1, a1, src) == 786
      assert Table.new_bucket(k1, a1, src) != Table.new_bucket(k2, a1, src)
      assert Table.new_bucket(k1, a1, src) == Table.new_bucket(k1, svc("250.1.2.1", 9999), src)
      # Same group as the source: one bucket.
      assert MapSet.size(
               MapSet.new(
                 0..254,
                 &Table.new_bucket(k1, svc("250.1.1.#{&1}"), ip("250.1.1.#{&1}"))
               )
             ) == 1

      # Same source group: at most 64 buckets.
      same_src =
        for j <- 0..(4 * 255 - 1),
            do:
              Table.new_bucket(
                k1,
                svc("#{250 + div(j, 255)}.#{rem(j, 256)}.1.1"),
                ip("251.4.1.1")
              )

      assert MapSet.size(MapSet.new(same_src)) <= 64
      # Different source groups: more than 64.
      assert MapSet.size(
               MapSet.new(0..254, &Table.new_bucket(k1, svc("250.1.1.1"), ip("250.#{&1}.1.1")))
             ) > 64
    end
  end

  test "addrman_new_collisions: 250.1.1.1-22 fit, 23 replaces a terrible entry" do
    src = ip("252.2.2.2")

    t =
      Enum.reduce(1..22, Table.new(@det_key), fn i, t ->
        {t, 1} = add(t, caddr("250.1.1.#{i}"), src)
        assert Table.size(t) == i
        t
      end)

    {t, 1} = add(t, caddr("250.1.1.23"), src)
    assert Table.size(t) == 22
    {t, 1} = add(t, caddr("250.1.1.24"), src)
    assert Table.size(t) == 23
  end

  test "addrman_tried_collisions: 1-35 move to tried, 36 collides, 37 does not" do
    src = ip("252.2.2.2")

    t =
      Enum.reduce(1..35, Table.new(@det_key), fn i, t ->
        {t, 1} = add(t, caddr("250.1.1.#{i}"), src)
        {t, true} = good(t, caddr("250.1.1.#{i}"))
        t
      end)

    {t, 1} = add(t, caddr("250.1.1.36"), src)
    {t, false} = good(t, caddr("250.1.1.36"))
    {t, 1} = add(t, caddr("250.1.1.37"), src)
    {_t, true} = good(t, caddr("250.1.1.37"))
  end

  test "addrman_selecttriedcollision: duplicates are not collisions" do
    src = ip("252.2.2.2")
    assert {_, nil} = Table.select_tried_collision(Table.new(@det_key))

    t =
      Enum.reduce(1..22, Table.new(@det_key), fn i, t ->
        {t, 1} = add(t, caddr("250.1.1.#{i}"), src)
        {t, true} = good(t, caddr("250.1.1.#{i}"))
        assert {_, nil} = Table.select_tried_collision(t)
        t
      end)

    for i <- 1..22 do
      {t2, false} = good(t, caddr("250.1.1.#{i}"))
      assert {_, nil} = Table.select_tried_collision(t2)
    end
  end

  test "addrman_noevict: the old tried entry stays when it is reachable" do
    src = ip("252.2.2.2")

    fill = fn t, range ->
      Enum.reduce(range, t, fn i, t ->
        {t, 1} = add(t, caddr("250.1.1.#{i}"), src)
        {t, true} = good(t, caddr("250.1.1.#{i}"))
        t
      end)
    end

    t = fill.(Table.new(@det_key), 1..35)

    {t, 1} = add(t, caddr("250.1.1.36"), src)
    {t, false} = good(t, caddr("250.1.1.36"))
    {t, old} = Table.select_tried_collision(t)
    assert hostport(old) == "250.1.1.19:0"
    # 19 connected just now: 36 is discarded, 19 stays.
    t = Table.resolve_collisions(t, @now)
    assert {_, nil} = Table.select_tried_collision(t)

    t = fill.(t, 37..58)
    {t, 1} = add(t, caddr("250.1.1.59"), src)
    {t, false} = good(t, caddr("250.1.1.59"))
    {t, old} = Table.select_tried_collision(t)
    assert hostport(old) == "250.1.1.10:0"
    # Re-adding 36 does not create a second new entry...
    {t, 0} = add(t, caddr("250.1.1.36"), src)
    # ...and 36 still collides with 19.
    {t, false} = good(t, caddr("250.1.1.36"))
    assert {_, %{}} = Table.select_tried_collision(t)
    t = Table.resolve_collisions(t, @now)
    assert {_, nil} = Table.select_tried_collision(t)
  end

  test "addrman_evictionworks: an unreachable tried entry is replaced; after 4 h anyway" do
    src = ip("252.2.2.2")

    t =
      Enum.reduce(1..35, Table.new(@det_key), fn i, t ->
        {t, 1} = add(t, caddr("250.1.1.#{i}"), src)
        {t, true} = good(t, caddr("250.1.1.#{i}"))
        t
      end)

    a36 = caddr("250.1.1.36")
    {t, 1} = add(t, a36, src)
    {t, false} = good(t, a36)
    {t, old} = Table.select_tried_collision(t)
    assert hostport(old) == "250.1.1.19:0"

    # 19's last success far in the past, and a failed try 61 s ago.
    {t, false} = Table.good(t, Table.key(old.addr), true, 1)
    t = Table.attempt(t, Table.key(old.addr), false, @now - 61)
    t = Table.resolve_collisions(t, @now)
    assert {_, nil} = Table.select_tried_collision(t)
    assert Table.find_entry(t, Table.key(a36)).tried

    # 36 is in tried now: Good is a duplicate, no collision.
    {t, false} = good(t, a36)
    assert {_, nil} = Table.select_tried_collision(t)
    # 19 back from new collides with 36.
    {t, false} = good(t, caddr("250.1.1.19"))
    {t, old} = Table.select_tried_collision(t)
    assert hostport(old) == "250.1.1.36:0"
    # 4 hours later the collision resolves by eviction anyway.
    t = Table.resolve_collisions(t, @now + 4 * 3600)
    assert {_, nil} = Table.select_tried_collision(t)
    assert Table.find_entry(t, Table.key(caddr("250.1.1.19"))).tried
    refute Table.find_entry(t, Table.key(a36)).tried
  end

  test "addrman_new_multiplicity: same time keeps 1 reference; newer times reach at most 8" do
    a = caddr("253.3.3.3", 8333, @now)

    t =
      Enum.reduce(1..19, Table.new(@det_key), fn i, t ->
        {t, _} = Table.add(t, [a], ip("#{rem(i, 256)}.#{div(i, 256)}.1.1"), 0, @now)
        t
      end)

    assert Table.find_entry(t, Table.key(a)).multiplicity == 1
    assert Table.size(t) == 1

    # Core's deterministic RNG reaches 8 within 400 tries; with a real RNG, allow more.
    t =
      Enum.reduce(1..3000, t, fn i, t ->
        {t, _} =
          Table.add(
            t,
            [%{a | time: @now + i}],
            ip("#{rem(i, 256)}.#{div(i, 256)}.1.1"),
            0,
            @now + 3000
          )

        t
      end)

    assert Table.find_entry(t, Table.key(a)).multiplicity == 8
    assert Table.size(t) == 1
  end

  test "addrman_terrible_many_failures: 10 failures in a week filter an entry out of getaddr" do
    src = ip("250.1.2.1")
    a = caddr("250.250.2.1", 8333, @now)
    {t, 1} = add(t0 = Table.new(@det_key), a, src)
    _ = t0
    {t, true} = good(t, a)
    later = @now + 7 * 86_400 + 86_400
    helper = caddr("251.252.2.3", 8333, later)
    {t, 1} = add(t, helper, src, later)
    {t, true} = good(t, helper, later)
    t = Enum.reduce(1..10, t, fn _, t -> Table.attempt(t, Table.key(a), true, later - 61) end)
    filtered = Table.get_addr(t, 0, 0, later)
    assert [%{addr: %{addr: <<251, 252, 2, 3>>}}] = filtered
    assert length(Table.get_addr(t, 0, 0, later, false)) == 2
  end

  test "addrman_penalty_self_announcement: no time penalty when a source announces itself" do
    base = @now - 10_000
    a1 = caddr("250.1.1.1", 8333, base)
    {t, 1} = Table.add(Table.new(@det_key), [a1], ip("250.1.1.1"), 3600, @now)
    assert Table.get(t, Table.key(a1)).time == base
    a2 = caddr("250.1.1.2", 8333, base)
    {t, 1} = Table.add(t, [a2], ip("250.1.1.1"), 3600, @now)
    assert Table.get(t, Table.key(a2)).time == base - 3600
  end

  test "addrman_ports: the same IP with another port is a separate entry" do
    src = ip("252.5.1.1")
    {t, 1} = add(Table.new(@det_key), caddr("250.1.1.1", 8333), src)
    {t, 1} = add(t, caddr("250.1.1.1", 8334), src)
    assert Table.size(t) == 2
  end

  test "select: tried or new, never a missing network, and new_only" do
    src = ip("252.2.2.2")
    assert Table.select(Table.new(@det_key), false, nil, @now) == nil
    {t, 1} = add(Table.new(@det_key), caddr("250.1.1.1", 8333, @now), src)
    assert %{addr: %{addr: <<250, 1, 1, 1>>}} = Table.select(t, false, nil, @now)
    assert %{} = Table.select(t, true, nil, @now)
    assert Table.select(t, false, [:ipv6], @now) == nil
    {t, true} = good(t, caddr("250.1.1.1", 8333))
    assert Table.select(t, true, nil, @now) == nil
    assert %{} = Table.select(t, false, [:ipv4], @now)
  end

  test "unroutable addresses are refused; 240/4 and port 0 are allowed as in Core" do
    t = Table.new(@det_key)
    src = ip("8.8.8.8")

    for bad <- [
          "10.0.0.1",
          "192.168.1.1",
          "127.0.0.1",
          "169.254.1.1",
          "100.64.1.1",
          "0.0.0.0",
          "198.18.0.1",
          "203.0.113.5"
        ] do
      assert {_, 0} = add(t, caddr(bad, 8333), src)
    end

    assert {_, 1} = add(t, caddr("250.1.1.1"), src)
    assert {_, 0} = Table.add(t, [Map.merge(svc("fe80::1", 8333), %{time: @now})], src, 0, @now)

    assert {_, 0} =
             Table.add(t, [Map.merge(svc("2001:db8::1", 8333), %{time: @now})], src, 0, @now)

    assert {_, 1} = Table.add(t, [Map.merge(svc("2a01::1", 8333), %{time: @now})], src, 0, @now)
  end

  # Regression: IPv6 addresses with Core's embedded prefixes (IPv4-mapped,
  # TORv2, internal) were valid and routable, so ::ffff:127.0.0.1 was accepted
  # and grouped as IPv6; a peers.dat holding one kept it on load.
  test "IPv6 with an embedded IPv4, TORv2 or internal prefix is invalid, also on load" do
    src = ip("8.8.8.8")

    embedded =
      for a <- [
            <<0::80, 0xFF, 0xFF, 127, 0, 0, 1>>,
            <<0::80, 0xFF, 0xFF, 192, 168, 1, 1>>,
            <<0::80, 0xFF, 0xFF, 8, 8, 8, 8>>,
            <<0xFD, 0x87, 0xD8, 0x7E, 0xEB, 0x43, 1::80>>,
            <<0xFD, 0x6B, 0x88, 0xC0, 0x87, 0x24, 1::80>>
          ],
          do: %{net: :ipv6, addr: a, port: 8333, time: @now, services: 0}

    for a <- embedded do
      refute NetAddr.valid?(a)
      refute NetAddr.routable?(a)
      assert NetAddr.group(a) == <<0>>
      assert {_, 0} = add(Table.new(@det_key), a, src)
    end

    # RFC 6145 (::ffff:0:a.b.c.d) is not the IPv4-mapped prefix.
    assert NetAddr.valid?(ip("::ffff:0:102:304"))

    # An older peers.dat: forge the entries into a saved table.
    {t, 1} = add(Table.new(@det_key), caddr("250.1.1.1", 8333), src)
    term = Table.to_term(t)
    [e] = term.entries

    forged =
      for a <- embedded,
          do: %{e | addr: Map.take(a, [:net, :addr, :port]), refs: [7]}

    t2 = Table.from_term(%{term | entries: [e | forged]})
    assert Table.size(t2) == 1
    assert t2.n_new == 1
  end

  test "persistence term round trip keeps buckets and tried state" do
    src = ip("252.2.2.2")

    t =
      Enum.reduce(1..40, Table.new(@det_key), fn i, t ->
        {t, _} = add(t, caddr("250.1.#{rem(i, 3)}.#{i}", 8333, @now), src)
        t
      end)

    t =
      Enum.reduce(1..10, t, fn i, t ->
        {t, _} = good(t, caddr("250.1.#{rem(i, 3)}.#{i}", 8333))
        t
      end)

    t2 = Table.from_term(Table.to_term(t))
    assert Table.size(t2) == Table.size(t)
    assert {t2.n_new, t2.n_tried} == {t.n_new, t.n_tried}

    for {_, i} <- t.info do
      assert Table.find_entry(t2, Table.key(i.addr)) == Table.find_entry(t, Table.key(i.addr))
    end
  end

  test "netbase_getgroup: Core's group vectors" do
    for unroutable <- ["127.0.0.1", "10.0.0.1", "169.254.1.1"],
        do: assert(NetAddr.group(ip(unroutable)) == <<0>>)

    for linked <- [
          "1.2.3.4",
          "::FFFF:0:102:304",
          "64:FF9B::102:304",
          "2002:102:304:9999:9999:9999:9999:9999",
          "2001:0:9999:9999:9999:9999:FEFD:FCFB"
        ],
        do: assert(NetAddr.group(ip(linked)) == <<1, 1, 2>>, linked)

    assert NetAddr.group(ip("2001:470:abcd:9999:9999:9999:9999:9999")) ==
             <<2, 32, 1, 4, 112, 175>>

    assert NetAddr.group(ip("2001:2001:9999:9999:9999:9999:9999:9999")) == <<2, 32, 1, 32, 1>>
    # Internal: NET_INTERNAL followed by the 10 name-hash bytes.
    assert NetAddr.group(NetAddr.internal("baz.net")) ==
             <<6>> <> binary_part(:crypto.hash(:sha256, "baz.net"), 0, 10)
  end

  describe "ASMap netgroup & AddrMan buckets (Core addrman_tests.cpp)" do
    setup do
      {:ok, asmap} = ASMap.load(@asmap_raw_path)

      %{
        asmap: asmap,
        k1: Exnode.Crypto.Hash.hash256(<<1::little-32>>),
        k2: Exnode.Crypto.Hash.hash256(<<2::little-32>>)
      }
    end

    test "NetAddr.mapped_as/2 and NetAddr.group/2 with ASMap", %{asmap: asmap} do
      # Mapped IPv4 and linked-IPv4 embeddings return ASN and NET_IPV6 <> <<asn::little-32>>.
      for addr_str <- [
            "250.1.1.1",
            "::FFFF:0:fa01:0101",
            "64:FF9B::fa01:0101",
            "2002:fa01:0101:9999::1"
          ] do
        a = ip(addr_str)
        assert NetAddr.mapped_as(a, asmap) == 1000
        assert NetAddr.group(a, asmap) == <<2, 1000::little-32>>
      end

      # Unmapped clearnet IPv4 falls back to /16 prefix group.
      assert NetAddr.mapped_as(ip("1.2.3.4"), asmap) == 0
      assert NetAddr.group(ip("1.2.3.4"), asmap) == <<1, 1, 2>>

      # Unroutable, internal, and non-clearnet (Tor/I2P/CJDNS) return ASN 0 and keep normal groups.
      for unroutable <- ["127.0.0.1", "10.0.0.1"] do
        assert NetAddr.mapped_as(ip(unroutable), asmap) == 0
        assert NetAddr.group(ip(unroutable), asmap) == <<0>>
      end

      internal = NetAddr.internal("baz.net")
      assert NetAddr.mapped_as(internal, asmap) == 0
      assert NetAddr.group(internal, asmap) == NetAddr.group(internal)

      tor = %{net: :torv3, addr: :binary.copy(<<0xAB>>, 32)}
      assert NetAddr.mapped_as(tor, asmap) == 0
      assert NetAddr.group(tor, asmap) == NetAddr.group(tor)

      # Dual-stack: IPv4 and native IPv6 mapped to the same ASN share the exact same group.
      # Constant RETURN 42 maps every 128-bit address (IPv4 or IPv6) to AS42.
      # RETURN 42: [0] + [0] + 15-bit BE (42 - 1 = 41) = 17 bits -> 3 bytes LE-packed.
      # Byte 0: bits 0..7 = 00000000 -> 0x00
      # Byte 1: bits 8..15 = 00010100 (LSB-first: bit 11=1, bit 13=1 -> 0x08 | 0x20 = 0x28)
      # Byte 2: bit 16 = 1 -> 0x01
      const_42 = <<0x00, 0x28, 0x01>>
      {:ok, all_42} = ASMap.new(const_42)
      assert NetAddr.mapped_as(ip("1.2.3.4"), all_42) == 42
      assert NetAddr.mapped_as(ip("2001:2001::1"), all_42) == 42
      assert NetAddr.group(ip("1.2.3.4"), all_42) == <<2, 42::little-32>>
      assert NetAddr.group(ip("2001:2001::1"), all_42) == <<2, 42::little-32>>
    end

    test "caddrinfo_get_tried_bucket with asmap.raw", %{asmap: asmap, k1: k1, k2: k2} do
      a1 = svc("250.1.1.1", 8333)
      assert Table.tried_bucket(k1, a1, asmap) == 236
      assert Table.tried_bucket(k1, a1, asmap) != Table.tried_bucket(k2, a1, asmap)

      assert Table.tried_bucket(k1, a1, asmap) !=
               Table.tried_bucket(k1, svc("250.1.1.1", 9999), asmap)

      # 101.{0..254}.1.1 span multiple ASNs/unmapped /16s -> > 8 buckets.
      assert MapSet.size(MapSet.new(0..254, &Table.tried_bucket(k1, svc("101.#{&1}.1.1"), asmap))) >
               8

      # 250.{0..254}.1.1 are all AS1000 despite different /16s -> capped at 8 tried buckets!
      assert MapSet.size(MapSet.new(0..254, &Table.tried_bucket(k1, svc("250.#{&1}.1.1"), asmap))) ==
               8
    end

    test "caddrinfo_get_new_bucket with asmap.raw", %{asmap: asmap, k1: k1, k2: k2} do
      a1 = svc("250.1.2.1", 8333)
      src = ip("250.1.2.1")
      assert Table.new_bucket(k1, a1, src, asmap) == 795
      assert Table.new_bucket(k1, a1, src, asmap) != Table.new_bucket(k2, a1, src, asmap)

      assert Table.new_bucket(k1, a1, src, asmap) ==
               Table.new_bucket(k1, svc("250.1.2.1", 9999), src, asmap)

      # Same AS for addr and source -> 1 bucket across all 250.1.1.x.
      assert MapSet.size(
               MapSet.new(
                 0..254,
                 &Table.new_bucket(k1, svc("250.1.1.#{&1}"), ip("250.1.1.#{&1}"), asmap)
               )
             ) == 1

      # Same source group (251.4.1.1 is AS1000) -> at most 64 buckets.
      same_src =
        for j <- 0..(4 * 255 - 1),
            do:
              Table.new_bucket(
                k1,
                svc("#{250 + div(j, 255)}.#{rem(j, 256)}.1.1"),
                ip("251.4.1.1"),
                asmap
              )

      assert MapSet.size(MapSet.new(same_src)) <= 64

      # 250.0.0.0/8 all map to AS1000 (1 source group) -> <= 64 buckets (in fact 1 since addr is also AS1000).
      assert MapSet.size(
               MapSet.new(
                 0..254,
                 &Table.new_bucket(k1, svc("250.1.1.1"), ip("250.#{&1}.1.1"), asmap)
               )
             ) == 1

      # Different source groups (101.{0..254}.1.1) -> > 64 buckets.
      assert MapSet.size(
               MapSet.new(
                 0..254,
                 &Table.new_bucket(k1, svc("250.1.1.1"), ip("101.#{&1}.1.1"), asmap)
               )
             ) > 64
    end

    test "from_term/2 restores buckets on matching asmap and re-buckets on mismatch", %{
      asmap: asmap
    } do
      src = ip("250.1.2.1")
      a_new = caddr("250.1.2.1", 8333, @now)
      a_tried = caddr("250.1.1.1", 8333, @now)

      t_asmap = Table.new(@det_key, asmap)
      {t_asmap, 1} = add(t_asmap, a_new, src)
      {t_asmap, 1} = add(t_asmap, a_tried, src)
      {t_asmap, true} = good(t_asmap, a_tried)

      pos_new_asmap = Table.find_entry(t_asmap, Table.key(a_new))
      pos_tried_asmap = Table.find_entry(t_asmap, Table.key(a_tried))
      term_asmap = Table.to_term(t_asmap)
      assert term_asmap.asmap_version == asmap.version

      # Same ASMap -> exact same buckets & positions.
      t_same = Table.from_term(term_asmap, asmap)
      assert Table.find_entry(t_same, Table.key(a_new)) == pos_new_asmap
      assert Table.find_entry(t_same, Table.key(a_tried)) == pos_tried_asmap
      assert Map.has_key?(t_same.new, {pos_new_asmap.bucket, pos_new_asmap.position})

      # Deserializing ASMap term into non-ASMap table -> re-bucketed into /16 buckets.
      t_noasmap = Table.from_term(term_asmap, nil)
      pos_new_no = Table.find_entry(t_noasmap, Table.key(a_new))
      pos_tried_no = Table.find_entry(t_noasmap, Table.key(a_tried))
      assert pos_new_no.bucket != pos_new_asmap.bucket
      assert pos_tried_no.bucket != pos_tried_asmap.bucket
      assert Map.has_key?(t_noasmap.new, {pos_new_no.bucket, pos_new_no.position})
      assert Map.has_key?(t_noasmap.tried, {pos_tried_no.bucket, pos_tried_no.position})

      # Deserializing non-ASMap term (including legacy term without :asmap_version) into ASMap table -> re-bucketed.
      legacy_term = Map.delete(Table.to_term(t_noasmap), :asmap_version)
      t_re = Table.from_term(legacy_term, asmap)
      assert Table.find_entry(t_re, Table.key(a_new)) == pos_new_asmap
      assert Table.find_entry(t_re, Table.key(a_tried)) == pos_tried_asmap
      assert Map.has_key?(t_re.new, {pos_new_asmap.bucket, pos_new_asmap.position})
      assert Map.has_key?(t_re.tried, {pos_tried_asmap.bucket, pos_tried_asmap.position})
    end

    test "asmap_health/1 reports clearnet, distinct ASNs, and unmapped counts", %{asmap: asmap} do
      assert Table.asmap_health(Table.new(@det_key)) == nil

      src = ip("8.8.8.8")
      t = Table.new(@det_key, asmap)
      {t, 1} = add(t, caddr("250.1.1.1", 8333, @now), src)
      {t, 1} = add(t, caddr("250.2.1.1", 8333, @now), src)
      {t, 1} = add(t, caddr("101.2.1.1", 8333, @now), src)
      {t, 1} = add(t, caddr("1.2.3.4", 8333, @now), src)
      {t, 1} = add(t, %{net: :torv3, addr: :binary.copy(<<1>>, 32), port: 8333, time: @now}, src)

      assert Table.asmap_health(t) == %{clearnet: 4, asns: 2, unmapped: 1}

      # Unroutable IPv4/IPv6 entries (e.g. deserialized from peers.dat via from_term/2)
      # must not be counted as clearnet or unmapped.
      unroutable_v4 = %{
        addr: caddr("127.0.0.1", 8333, @now),
        source: src,
        refs: [0],
        in_tried: false,
        last_try: 0,
        last_count_attempt: 0,
        attempts: 0,
        last_success: 0
      }

      unroutable_v6 = %{
        addr: caddr("fe80::1", 8333, @now),
        source: src,
        refs: [1],
        in_tried: false,
        last_try: 0,
        last_count_attempt: 0,
        attempts: 0,
        last_success: 0
      }

      term = Table.to_term(t)

      t_with_unroutable =
        Table.from_term(%{term | entries: [unroutable_v4, unroutable_v6 | term.entries]}, asmap)

      assert Table.size(t_with_unroutable) == Table.size(t) + 2
      assert Table.asmap_health(t_with_unroutable) == %{clearnet: 4, asns: 2, unmapped: 1}
    end
  end
end
