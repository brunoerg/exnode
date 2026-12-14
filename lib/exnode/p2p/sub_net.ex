defmodule Exnode.P2P.SubNet do
  @moduledoc """
  IPv4/IPv6 CIDR subnets and single-address targets (Core `CSubNet` /
  `LookupSubNet`).

  Supports:
    * IPv4 single IP (`"192.0.2.1"` → `/32`), CIDR (`"192.0.2.0/24"`), and
      dotted-quad netmasks (`"192.0.2.0/255.255.255.0"`).
    * IPv6 single IP (`"2001:db8::1"` → `/128`), CIDR (`"2001:db8::/32"`),
      and full IPv6 netmasks (`"2001:db8::/ffff:ffff::"`). IPv4-mapped IPv6
      addresses (`::ffff:1.2.3.4`) are folded to IPv4, matching Core's
      `CNetAddr` and `Exnode.P2P.Discouraged`.
    * Single Tor v3 `.onion` addresses (exact match; no subnet mask).

  Host bits beyond `prefix_len` are cleared on construction so equivalent
  inputs (e.g. `"192.0.2.5/24"` and `"192.0.2.0/24"`) normalize to the same
  struct and map key. DNS hostnames are never resolved (matching Core's
  `LookupHost(..., false)`).
  """

  alias Exnode.P2P.NetAddr

  @enforce_keys [:net, :addr]
  defstruct [:net, :addr, :prefix_len]

  @type t :: %__MODULE__{
          net: :ipv4 | :ipv6 | :torv3,
          addr: binary(),
          prefix_len: non_neg_integer() | nil
        }

  @doc """
  Parses an IP, IP/CIDR, IP/netmask, or Tor v3 `.onion` string into a
  canonical `%SubNet{}`. Returns `{:ok, subnet}` or `:error`.
  """
  @spec parse(binary()) :: {:ok, t()} | :error
  def parse(str) when is_binary(str) do
    if String.contains?(str, <<0>>) or str == "" do
      :error
    else
      case String.split(str, "/") do
        [addr_str] ->
          parse_single(addr_str)

        [addr_str, mask_str] when mask_str != "" ->
          parse_masked(addr_str, mask_str)

        _ ->
          :error
      end
    end
  end

  def parse(_), do: :error

  @doc """
  Builds a single-host `%SubNet{}` from an address map, `{host, port}` target,
  `{net, addr, port}` key, or IP tuple. Returns `{:ok, subnet}` or `:error`.
  """
  @spec from_addr(term()) :: {:ok, t()} | :error
  def from_addr(%__MODULE__{} = s), do: {:ok, s}

  def from_addr(target) do
    case normalize_addr(target) do
      {:ipv4, <<_::32>> = bin} -> {:ok, %__MODULE__{net: :ipv4, addr: bin, prefix_len: 32}}
      {:ipv6, <<_::128>> = bin} -> {:ok, %__MODULE__{net: :ipv6, addr: bin, prefix_len: 128}}
      {:torv3, <<_::256>> = bin} -> {:ok, %__MODULE__{net: :torv3, addr: bin, prefix_len: nil}}
      nil -> :error
    end
  end

  @doc "True if the subnet matches only a single host (`/32`, `/128`, or `.onion`)."
  @spec single_host?(t()) :: boolean()
  def single_host?(%__MODULE__{net: :ipv4, prefix_len: 32}), do: true
  def single_host?(%__MODULE__{net: :ipv6, prefix_len: 128}), do: true
  def single_host?(%__MODULE__{net: :torv3, prefix_len: nil}), do: true
  def single_host?(%__MODULE__{}), do: false

  @doc """
  Formats a `%SubNet{}` in Core `CSubNet::ToString()` form:
  `"<ipv4>/<cidr>"`, `"<ipv6>/<cidr>"`, or `"<v3>.onion"`.
  """
  @spec format(t()) :: binary()
  def format(%__MODULE__{net: :ipv4, addr: addr, prefix_len: len}) do
    "#{NetAddr.ip_string(%{net: :ipv4, addr: addr})}/#{len}"
  end

  def format(%__MODULE__{net: :ipv6, addr: addr, prefix_len: len}) do
    "#{NetAddr.ip_string(%{net: :ipv6, addr: addr})}/#{len}"
  end

  def format(%__MODULE__{net: :torv3, addr: addr}) do
    NetAddr.onion_string(addr)
  end

  @doc """
  Returns true if `addr` (any form accepted by `from_addr/1` or a `{host, port}`
  target, AddrMan entry/key, or IP tuple) belongs to `subnet`.
  """
  @spec match?(t(), term()) :: boolean()
  def match?(%__MODULE__{} = subnet, addr) do
    case normalize_addr(addr) do
      nil -> false
      normalized -> match_normalized?(subnet, normalized)
    end
  end

  @doc false
  def match_normalized?(%__MODULE__{net: :ipv4, addr: net_bin, prefix_len: len}, {:ipv4, ip_bin}) do
    <<p1::bits-size(^len), _::bits>> = net_bin
    <<p2::bits-size(^len), _::bits>> = ip_bin
    p1 == p2
  end

  def match_normalized?(%__MODULE__{net: :ipv6, addr: net_bin, prefix_len: len}, {:ipv6, ip_bin}) do
    <<p1::bits-size(^len), _::bits>> = net_bin
    <<p2::bits-size(^len), _::bits>> = ip_bin
    p1 == p2
  end

  def match_normalized?(%__MODULE__{net: :torv3, addr: a}, {:torv3, b}), do: a == b
  def match_normalized?(_, _), do: false

  @doc """
  Normalizes a peer target, AddrMan entry, `{net, addr, port}` key, IP tuple,
  or address string into `{:ipv4, <<_::32>>}`, `{:ipv6, <<_::128>>}`,
  `{:torv3, <<_::256>>}`, or `nil` (for DNS names and invalid addresses).
  IPv4-mapped IPv6 addresses are folded into `:ipv4`.
  """
  @spec normalize_addr(term()) ::
          {:ipv4, <<_::32>>} | {:ipv6, <<_::128>>} | {:torv3, <<_::256>>} | nil
  def normalize_addr({host, _port}) when is_binary(host) or is_list(host) do
    parse_host_bytes(to_string(host))
  end

  def normalize_addr({{a, b, c, d}, _port}), do: {:ipv4, <<a, b, c, d>>}
  def normalize_addr({{0, 0, 0, 0, 0, 0xFFFF, x, y}, _port}), do: {:ipv4, <<x::16, y::16>>}

  def normalize_addr({{_, _, _, _, _, _, _, _} = ip, _port}),
    do: {:ipv6, NetAddr.ip_bytes(ip)}

  def normalize_addr({a, b, c, d})
      when is_integer(a) and is_integer(b) and is_integer(c) and is_integer(d),
      do: {:ipv4, <<a, b, c, d>>}

  def normalize_addr({0, 0, 0, 0, 0, 0xFFFF, x, y}), do: {:ipv4, <<x::16, y::16>>}

  def normalize_addr({_, _, _, _, _, _, _, _} = ip),
    do: {:ipv6, NetAddr.ip_bytes(ip)}

  def normalize_addr({:ipv4, <<_::32>> = a, _port}), do: {:ipv4, a}
  def normalize_addr({:ipv6, <<0::80, 0xFFFF::16, v4::binary-size(4)>>, _port}), do: {:ipv4, v4}
  def normalize_addr({:ipv6, <<_::128>> = a, _port}), do: {:ipv6, a}
  def normalize_addr({:torv3, <<_::256>> = a, _port}), do: {:torv3, a}

  def normalize_addr({:ipv4, <<_::32>> = a}), do: {:ipv4, a}
  def normalize_addr({:ipv6, <<0::80, 0xFFFF::16, v4::binary-size(4)>>}), do: {:ipv4, v4}
  def normalize_addr({:ipv6, <<_::128>> = a}), do: {:ipv6, a}
  def normalize_addr({:torv3, <<_::256>> = a}), do: {:torv3, a}

  def normalize_addr(%{net: net, addr: addr}), do: normalize_addr({net, addr, 0})
  def normalize_addr(host) when is_binary(host), do: parse_host_bytes(host)
  def normalize_addr(_), do: nil

  # --- Parsing helpers -------------------------------------------------------

  defp parse_single(addr_str) do
    case parse_host_bytes(addr_str) do
      {:ipv4, bin} -> {:ok, %__MODULE__{net: :ipv4, addr: bin, prefix_len: 32}}
      {:ipv6, bin} -> {:ok, %__MODULE__{net: :ipv6, addr: bin, prefix_len: 128}}
      {:torv3, bin} -> {:ok, %__MODULE__{net: :torv3, addr: bin, prefix_len: nil}}
      nil -> :error
    end
  end

  defp parse_masked(addr_str, mask_str) do
    case parse_host_bytes(addr_str) do
      {:ipv4, bin} ->
        with {:ok, len} <- parse_mask(mask_str, :ipv4, 32) do
          {:ok, %__MODULE__{net: :ipv4, addr: apply_mask(bin, len), prefix_len: len}}
        end

      {:ipv6, bin} ->
        with {:ok, len} <- parse_mask(mask_str, :ipv6, 128) do
          {:ok, %__MODULE__{net: :ipv6, addr: apply_mask(bin, len), prefix_len: len}}
        end

      _ ->
        :error
    end
  end

  defp parse_host_bytes(str) when is_binary(str) do
    case :inet.parse_strict_address(to_charlist(str)) do
      {:ok, {a, b, c, d}} ->
        {:ipv4, <<a, b, c, d>>}

      {:ok, {0, 0, 0, 0, 0, 0xFFFF, x, y}} ->
        {:ipv4, <<x::16, y::16>>}

      {:ok, {_, _, _, _, _, _, _, _} = ip} ->
        {:ipv6, NetAddr.ip_bytes(ip)}

      {:error, _} ->
        case NetAddr.parse_onion(str) do
          {:ok, pubkey} -> {:torv3, pubkey}
          :error -> nil
        end
    end
  end

  defp parse_mask(mask_str, net, max_bits) do
    case parse_cidr_int(mask_str, max_bits) do
      {:ok, len} ->
        {:ok, len}

      :error ->
        parse_full_netmask(mask_str, net)
    end
  end

  # Strict unsigned decimal integer in 0..max_bits (max 3 digits, no leading
  # zeros other than "0", no sign, whitespace, or trailing junk).
  defp parse_cidr_int("0", _max_bits), do: {:ok, 0}

  defp parse_cidr_int(<<first, _::binary>> = str, max_bits)
       when first in ?1..?9 and byte_size(str) <= 3 do
    if Enum.all?(:binary.bin_to_list(str), &(&1 in ?0..?9)) do
      n = String.to_integer(str)
      if n <= max_bits, do: {:ok, n}, else: :error
    else
      :error
    end
  end

  defp parse_cidr_int(_, _max_bits), do: :error

  defp parse_full_netmask(mask_str, expected_net) do
    case :inet.parse_strict_address(to_charlist(mask_str)) do
      {:ok, {a, b, c, d}} when expected_net == :ipv4 ->
        netmask_prefix_len(<<a, b, c, d>>)

      {:ok, {_, _, _, _, _, _, _, _} = ip} when expected_net == :ipv6 ->
        netmask_prefix_len(NetAddr.ip_bytes(ip))

      _ ->
        :error
    end
  end

  defp netmask_prefix_len(bytes) do
    bytes
    |> :binary.bin_to_list()
    |> Enum.reduce_while({0, false}, fn byte, {acc, seen_zero} ->
      case byte_prefix_bits(byte) do
        :error ->
          {:halt, :error}

        0 ->
          {:cont, {acc, true}}

        bits when not seen_zero ->
          {:cont, {acc + bits, bits < 8}}

        _bits ->
          {:halt, :error}
      end
    end)
    |> case do
      :error -> :error
      {len, _} -> {:ok, len}
    end
  end

  defp byte_prefix_bits(0x00), do: 0
  defp byte_prefix_bits(0x80), do: 1
  defp byte_prefix_bits(0xC0), do: 2
  defp byte_prefix_bits(0xE0), do: 3
  defp byte_prefix_bits(0xF0), do: 4
  defp byte_prefix_bits(0xF8), do: 5
  defp byte_prefix_bits(0xFC), do: 6
  defp byte_prefix_bits(0xFE), do: 7
  defp byte_prefix_bits(0xFF), do: 8
  defp byte_prefix_bits(_), do: :error

  defp apply_mask(bin, len) do
    total_bits = bit_size(bin)
    zero_bits = total_bits - len
    <<prefix::bits-size(^len), _::bits>> = bin
    <<prefix::bits, 0::size(zero_bits)>>
  end
end
