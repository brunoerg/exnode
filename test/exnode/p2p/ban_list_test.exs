defmodule Exnode.P2P.BanListTest do
  use ExUnit.Case, async: true

  alias Exnode.P2P.{BanList, NetAddr, SubNet}

  @moduletag :tmp_dir

  @now 1_800_000_000
  @day 24 * 3600
  @sample_onion_pubkey :binary.copy(<<0x42>>, 32)
  @sample_onion NetAddr.onion_string(@sample_onion_pubkey)

  describe "SubNet parsing, canonicalization, and formatting" do
    test "parses IPv4 single IP, CIDR, and dotted-quad netmask with canonical masking" do
      assert {:ok, s1} = SubNet.parse("192.0.2.5")
      assert s1 == %SubNet{net: :ipv4, addr: <<192, 0, 2, 5>>, prefix_len: 32}
      assert SubNet.single_host?(s1)
      assert SubNet.format(s1) == "192.0.2.5/32"

      assert {:ok, s2} = SubNet.parse("192.0.2.123/24")
      assert s2 == %SubNet{net: :ipv4, addr: <<192, 0, 2, 0>>, prefix_len: 24}
      refute SubNet.single_host?(s2)
      assert SubNet.format(s2) == "192.0.2.0/24"

      assert {:ok, s3} = SubNet.parse("192.0.2.255/255.255.255.0")
      assert s3 == s2

      assert {:ok, s0} = SubNet.parse("192.0.2.1/0")
      assert s0 == %SubNet{net: :ipv4, addr: <<0, 0, 0, 0>>, prefix_len: 0}
      assert SubNet.format(s0) == "0.0.0.0/0"

      assert {:ok, s_odd} = SubNet.parse("10.255.128.1/13")
      assert SubNet.format(s_odd) == "10.248.0.0/13"
    end

    test "parses IPv6 single IP, CIDR, full netmask, and folds IPv4-mapped IPv6 to IPv4" do
      assert {:ok, s1} = SubNet.parse("2001:db8::1")
      assert s1.net == :ipv6
      assert s1.prefix_len == 128
      assert SubNet.single_host?(s1)
      assert SubNet.format(s1) == "2001:db8::1/128"

      assert {:ok, s2} = SubNet.parse("2001:db8:abcd::1/32")
      assert SubNet.format(s2) == "2001:db8::/32"

      assert {:ok, s3} = SubNet.parse("2001:db8:abcd::1/ffff:ffff::")
      assert s3 == s2

      assert {:ok, mapped} = SubNet.parse("::ffff:192.0.2.7")
      assert mapped == %SubNet{net: :ipv4, addr: <<192, 0, 2, 7>>, prefix_len: 32}
    end

    test "parses single Tor v3 .onion addresses and rejects masked onions" do
      assert {:ok, s} = SubNet.parse(@sample_onion)
      assert s == %SubNet{net: :torv3, addr: @sample_onion_pubkey, prefix_len: nil}
      assert SubNet.single_host?(s)
      assert SubNet.format(s) == @sample_onion
      assert SubNet.parse(String.upcase(@sample_onion)) == {:ok, s}
      assert SubNet.parse(@sample_onion <> "/16") == :error
    end

    test "rejects malformed inputs, out-of-range masks, non-contiguous netmasks, and DNS names" do
      bad = [
        "",
        "example.com",
        "example.com/24",
        "192.0.2.1/33",
        "192.0.2.1/00",
        "192.0.2.1/024",
        "192.0.2.1/" <> String.duplicate("0", 100) <> "24",
        "192.0.2.1/-1",
        "192.0.2.1/+24",
        "192.0.2.1/24 ",
        "192.0.2.1/",
        "192.0.2.1/24/8",
        "192.0.2.1/255.0.255.0",
        "192.0.2.1/ffff::",
        "2001:db8::1/129",
        "2001:db8::1/255.255.0.0",
        "192.0.2.1\0/24",
        "999.0.0.1"
      ]

      for input <- bad do
        assert SubNet.parse(input) == :error, "expected :error for #{inspect(input)}"
      end
    end

    test "matches CIDR boundaries across IP tuples, targets, AddrMan maps, and keys" do
      {:ok, cidr} = SubNet.parse("192.0.2.0/24")
      assert SubNet.match?(cidr, {"192.0.2.0", 8333})
      assert SubNet.match?(cidr, {"192.0.2.255", 18444})
      assert SubNet.match?(cidr, {"::ffff:192.0.2.42", 8333})
      assert SubNet.match?(cidr, {{192, 0, 2, 1}, 8333})
      assert SubNet.match?(cidr, %{net: :ipv4, addr: <<192, 0, 2, 99>>, port: 8333})
      assert SubNet.match?(cidr, {:ipv4, <<192, 0, 2, 99>>, 8333})
      refute SubNet.match?(cidr, {"192.0.3.0", 8333})
      refute SubNet.match?(cidr, {"192.0.1.255", 8333})
      refute SubNet.match?(cidr, {"2001:db8::1", 8333})
      refute SubNet.match?(cidr, {"example.com", 8333})

      {:ok, v6_cidr} = SubNet.parse("2001:db8:1234::/48")
      assert SubNet.match?(v6_cidr, {"2001:db8:1234:ffff::1", 8333})
      refute SubNet.match?(v6_cidr, {"2001:db8:1235::1", 8333})

      {:ok, onion} = SubNet.parse(@sample_onion)
      assert SubNet.match?(onion, {@sample_onion, 8333})
      assert SubNet.match?(onion, %{net: :torv3, addr: @sample_onion_pubkey, port: 8333})
      refute SubNet.match?(onion, {"192.0.2.1", 8333})
    end
  end

  describe "BanList operations and expiration" do
    test "bans with default duration, custom relative duration, and absolute timestamp" do
      bl = BanList.new(default_bantime: 3_600)
      {:ok, s1} = SubNet.parse("198.51.100.1")
      {:ok, s2} = SubNet.parse("198.51.100.0/24")
      {:ok, s3} = SubNet.parse("2001:db8::/32")

      assert {:ok, bl} = BanList.ban(bl, s1, @now)
      assert BanList.banned?(bl, {"198.51.100.1", 8333}, @now)
      assert BanList.banned?(bl, {"198.51.100.1", 8333}, @now + 3_599)
      refute BanList.banned?(bl, {"198.51.100.1", 8333}, @now + 3_600)

      assert {:ok, bl} = BanList.ban(bl, s2, @now, bantime: 600)
      assert BanList.banned?(bl, {"198.51.100.42", 8333}, @now + 599)
      refute BanList.banned?(bl, {"198.51.100.42", 8333}, @now + 600)

      assert {:error, :past_timestamp} =
               BanList.ban(bl, s3, @now, bantime: @now - 1, absolute: true)

      assert {:ok, bl} = BanList.ban(bl, s3, @now, bantime: @now + 7_200, absolute: true)
      assert BanList.banned?(bl, {"2001:db8:abcd::5", 8333}, @now + 7_199)
      refute BanList.banned?(bl, {"2001:db8:abcd::5", 8333}, @now + 7_200)
    end

    test "unban, clear, sweep, and list work as expected while preserving static bans" do
      {:ok, static_sub} = SubNet.parse("203.0.113.0/24")
      {:ok, dyn_sub} = SubNet.parse("198.51.100.5")

      bl = BanList.new(static: [static_sub])
      assert BanList.banned?(bl, {"203.0.113.9", 8333}, @now + 100 * @day)

      {:ok, bl} = BanList.ban(bl, dyn_sub, @now, bantime: 100)
      assert BanList.size(bl) == 1
      assert BanList.static_size(bl) == 1
      assert BanList.total_size(bl) == 2

      {bl, rows} = BanList.list(bl, @now + 40)

      assert rows == [
               %{
                 subnet: dyn_sub,
                 address: "198.51.100.5/32",
                 ban_created: @now,
                 banned_until: @now + 100,
                 ban_duration: 100,
                 time_remaining: 60
               }
             ]

      # Unbanning a static ban does not touch static entries.
      assert :not_found = BanList.unban(bl, static_sub)
      assert {:ok, bl} = BanList.unban(bl, dyn_sub)
      refute BanList.banned?(bl, {"198.51.100.5", 8333}, @now)
      assert BanList.banned?(bl, {"203.0.113.9", 8333}, @now)

      # Re-ban and clear: dynamic gone, static kept.
      {:ok, bl} = BanList.ban(bl, dyn_sub, @now, bantime: 100)
      bl = BanList.clear(bl)
      assert BanList.size(bl) == 0
      assert BanList.banned?(bl, {"203.0.113.9", 8333}, @now)
    end
  end

  describe "Core-compatible banlist.json persistence" do
    test "round-trips Core banlist.json format and excludes static bans", %{tmp_dir: dir} do
      path = Path.join(dir, "banlist.json")
      {:ok, static_sub} = SubNet.parse("10.0.0.0/8")
      {:ok, v4} = SubNet.parse("192.0.2.0/24")
      {:ok, v6} = SubNet.parse("2001:db8::1")
      {:ok, onion} = SubNet.parse(@sample_onion)

      bl = BanList.new(static: [static_sub])
      {:ok, bl} = BanList.ban(bl, v4, @now, bantime: 3_600)
      {:ok, bl} = BanList.ban(bl, v6, @now, bantime: 7_200)
      {:ok, bl} = BanList.ban(bl, onion, @now, bantime: 1_800)

      assert :ok = BanList.write_file(bl, path)

      raw = Jason.decode!(File.read!(path))
      assert Map.keys(raw) == ["banned_nets"]
      addrs = Enum.map(raw["banned_nets"], & &1["address"])
      assert Enum.sort(addrs) == Enum.sort(["192.0.2.0/24", "2001:db8::1/128", @sample_onion])
      refute "10.0.0.0/8" in addrs

      for entry <- raw["banned_nets"] do
        assert entry["version"] == 1
        assert entry["ban_created"] == @now
      end

      assert {:ok, loaded} = BanList.read_file(path, @now + 100)
      refute loaded.dirty
      assert BanList.size(loaded) == 3
      assert BanList.banned?(loaded, {"192.0.2.99", 8333}, @now + 100)
      assert BanList.banned?(loaded, {"2001:db8::1", 8333}, @now + 100)
      assert BanList.banned?(loaded, {@sample_onion, 8333}, @now + 100)
      refute BanList.banned?(loaded, {"10.1.2.3", 8333}, @now + 100)
    end

    test "sweeps expired entries and skips unknown versions / bad addresses on load", %{
      tmp_dir: dir
    } do
      path = Path.join(dir, "banlist.json")

      json =
        Jason.encode!(%{
          "banned_nets" => [
            %{
              "version" => 1,
              "ban_created" => @now - 1000,
              "banned_until" => @now + 1000,
              "address" => "198.51.100.0/24"
            },
            %{
              "version" => 1,
              "ban_created" => @now - 1000,
              "banned_until" => @now - 1,
              "address" => "192.0.2.1/32"
            },
            %{
              "version" => 99,
              "ban_created" => @now,
              "banned_until" => @now + 1000,
              "address" => "203.0.113.1/32"
            },
            %{
              "version" => 1,
              "ban_created" => @now,
              "banned_until" => @now + 1000,
              "address" => "not-a-subnet"
            }
          ]
        })

      File.write!(path, json)

      assert {:ok, loaded} = BanList.read_file(path, @now)
      assert loaded.dirty
      assert BanList.size(loaded) == 1
      assert BanList.banned?(loaded, {"198.51.100.50", 8333}, @now)
      refute BanList.banned?(loaded, {"192.0.2.1", 8333}, @now)
      refute BanList.banned?(loaded, {"203.0.113.1", 8333}, @now)
    end

    test "returns :missing for absent file and {:error, _} for corrupt JSON", %{tmp_dir: dir} do
      assert :missing == BanList.read_file(Path.join(dir, "nope.json"), @now)

      bad_path = Path.join(dir, "bad.json")
      File.write!(bad_path, "{not valid json")
      assert {:error, _} = BanList.read_file(bad_path, @now)
    end

    test "deduplicates overlapping canonical subnets in banlist.json keeping the longest expiry",
         %{tmp_dir: dir} do
      path = Path.join(dir, "banlist.json")

      json =
        Jason.encode!(%{
          "banned_nets" => [
            %{
              "version" => 1,
              "ban_created" => @now,
              "banned_until" => @now + 5_000,
              "address" => "192.0.2.1/24"
            },
            %{
              "version" => 1,
              "ban_created" => @now,
              "banned_until" => @now + 1_000,
              "address" => "192.0.2.2/24"
            }
          ]
        })

      File.write!(path, json)

      assert {:ok, loaded} = BanList.read_file(path, @now)
      assert loaded.dirty
      assert BanList.size(loaded) == 1
      assert {_, [%{banned_until: until}]} = BanList.list(loaded, @now)
      assert until == @now + 5_000
    end
  end
end
