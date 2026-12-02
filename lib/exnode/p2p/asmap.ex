defmodule Exnode.P2P.ASMap do
  @moduledoc """
  Bitcoin Core ASMap bytecode validator and interpreter (`src/util/asmap.cpp`).

  An ASMap is a bit-packed binary trie mapping 128-bit IPv6 prefixes (with IPv4
  in `::ffff:0:0/96`) to 32-bit Autonomous System Numbers (ASNs; `0` means
  unmapped).

  On disk, bytecode bits are stored LSB-first within each byte while variable-
  length mantissas and IP prefixes are MSB-first. Reversing the bits of each
  byte once at load time turns the entire bytecode into MSB-first order so both
  validation (`sanity_check?/2`) and lookup (`interpret/2`) run directly on
  Elixir bitstring pattern matching, while `version` stays the SHA-256 of the
  original file bytes (matching `sha256sum` and Core's `AsmapVersion`).
  """

  @enforce_keys [:bits, :version, :ip_bits]
  defstruct [:bits, :version, :ip_bits]

  @type t :: %__MODULE__{
          bits: binary(),
          version: <<_::256>>,
          ip_bits: non_neg_integer()
        }

  @standard_ip_bits 128

  # Bit-reversal lookup table for every byte 0..255.
  @rev_byte (for b <- 0..255 do
               <<b0::1, b1::1, b2::1, b3::1, b4::1, b5::1, b6::1, b7::1>> = <<b>>
               <<r>> = <<b7::1, b6::1, b5::1, b4::1, b3::1, b2::1, b1::1, b0::1>>
               r
             end)
            |> List.to_tuple()

  # --- Public API -------------------------------------------------------------

  @doc """
  Reads an ASMap file from disk and validates it for standard 128-bit IPs.
  """
  @spec load(Path.t()) :: {:ok, t()} | {:error, {:file, File.posix()} | :invalid_asmap}
  def load(path) do
    case File.read(path) do
      {:ok, raw} -> new(raw, @standard_ip_bits)
      {:error, reason} -> {:error, {:file, reason}}
    end
  end

  @doc """
  Validates raw ASMap bytecode for `ip_bits`-bit addresses (default 128) and
  returns `{:ok, %Exnode.P2P.ASMap{}}` or `{:error, :invalid_asmap}`.
  """
  @spec new(binary(), non_neg_integer()) :: {:ok, t()} | {:error, :invalid_asmap}
  def new(raw, ip_bits \\ @standard_ip_bits)
      when is_binary(raw) and is_integer(ip_bits) and ip_bits >= 0 do
    bits = reverse_bits_per_byte(raw)

    if sanity_check_bits(bits, ip_bits, [], :jump, false) do
      {:ok,
       %__MODULE__{
         bits: bits,
         version: :crypto.hash(:sha256, raw),
         ip_bits: ip_bits
       }}
    else
      {:error, :invalid_asmap}
    end
  end

  @doc """
  Core `SanityCheckAsmap`: validates raw ASMap bytecode by statically checking
  all reachable paths for `ip_bits`-bit inputs (default 128).
  """
  @spec sanity_check?(binary(), non_neg_integer()) :: boolean()
  def sanity_check?(raw, ip_bits \\ @standard_ip_bits)
      when is_binary(raw) and is_integer(ip_bits) and ip_bits >= 0 do
    raw
    |> reverse_bits_per_byte()
    |> sanity_check_bits(ip_bits, [], :jump, false)
  end

  @doc """
  Core `Interpret`: evaluates a validated `%Exnode.P2P.ASMap{}` against an
  `ip_bits`-bit big-endian address bitstring (16-byte binary for standard
  128-bit ASMaps). Returns the mapped ASN, or `0` if unmapped.
  """
  @spec interpret(t(), bitstring()) :: non_neg_integer()
  def interpret(%__MODULE__{bits: bits, ip_bits: ip_bits}, ip)
      when is_bitstring(ip) and bit_size(ip) == ip_bits do
    exec(bits, ip, 0)
  end

  @doc """
  Lowercase 64-character hex SHA-256 of the original ASMap bytes, matching
  `sha256sum` and Core's `getnetworkinfo` `asmap_version`.
  """
  @spec version_hex(t()) :: String.t()
  def version_hex(%__MODULE__{version: version}), do: Base.encode16(version, case: :lower)

  # --- Interpreter (Core `Interpret`) -----------------------------------------

  # Instruction type encoding (MSB-first after byte bit-reversal):
  #   0   -> RETURN
  #   10  -> JUMP
  #   110 -> MATCH
  #   111 -> DEFAULT

  defp exec(<<0::1, rest::bitstring>>, _ip, _default_asn) do
    {asn, _rest} = decode_asn(rest)
    asn
  end

  defp exec(<<1::1, 0::1, rest::bitstring>>, ip, default_asn) do
    {jump, rest} = decode_jump(rest)

    case ip do
      <<0::1, ip_rest::bitstring>> ->
        exec(rest, ip_rest, default_asn)

      <<1::1, ip_rest::bitstring>> ->
        <<_skip::bitstring-size(^jump), jumped::bitstring>> = rest
        exec(jumped, ip_rest, default_asn)
    end
  end

  defp exec(<<1::1, 1::1, 0::1, rest::bitstring>>, ip, default_asn) do
    {matchlen, pattern, rest} = decode_match(rest)

    case ip do
      <<^pattern::unsigned-big-size(^matchlen), ip_rest::bitstring>> ->
        exec(rest, ip_rest, default_asn)

      _ ->
        default_asn
    end
  end

  defp exec(<<1::1, 1::1, 1::1, rest::bitstring>>, ip, _default_asn) do
    {asn, rest} = decode_asn(rest)
    exec(rest, ip, asn)
  end

  # --- Validator (Core `SanityCheckAsmap`) ------------------------------------
  #
  # `jumps` is a stack of `{target_rem, saved_ip_bits}` where `target_rem` is
  # `bit_size(rest)` at the jump destination. Using remaining bit count mirrors
  # Core's forward `pos` offsets identically (`pos >= target` <=> `rem <= target_rem`).

  defp sanity_check_bits(<<>>, _ip_bits, _jumps, _prev_op, _had_inc), do: false

  defp sanity_check_bits(rest, _ip_bits, [{target_rem, _} | _], _prev_op, _had_inc)
       when bit_size(rest) <= target_rem,
       do: false

  # RETURN
  defp sanity_check_bits(<<0::1, rest::bitstring>>, _ip_bits, jumps, prev_op, _had_inc) do
    if prev_op == :default do
      false
    else
      case decode_asn(rest) do
        :invalid ->
          false

        {_asn, rest} ->
          case jumps do
            [] ->
              rem_bits = bit_size(rest)
              rem_bits <= 7 and rest == <<0::size(rem_bits)>>

            [{target_rem, saved_ip_bits} | rest_jumps] ->
              if bit_size(rest) == target_rem do
                sanity_check_bits(rest, saved_ip_bits, rest_jumps, :jump, false)
              else
                false
              end
          end
      end
    end
  end

  # JUMP
  defp sanity_check_bits(<<1::1, 0::1, rest::bitstring>>, ip_bits, jumps, _prev_op, _had_inc) do
    case decode_jump(rest) do
      :invalid ->
        false

      {jump, rest} ->
        target_rem = bit_size(rest) - jump

        cond do
          target_rem < 0 ->
            false

          ip_bits == 0 ->
            false

          jumps != [] and target_rem <= elem(hd(jumps), 0) ->
            false

          true ->
            next_ip_bits = ip_bits - 1

            sanity_check_bits(
              rest,
              next_ip_bits,
              [{target_rem, next_ip_bits} | jumps],
              :jump,
              false
            )
        end
    end
  end

  # MATCH
  defp sanity_check_bits(
         <<1::1, 1::1, 0::1, rest::bitstring>>,
         ip_bits,
         jumps,
         prev_op,
         had_inc
       ) do
    case decode_match(rest) do
      :invalid ->
        false

      {matchlen, _pattern, rest} ->
        had_inc = if prev_op == :match, do: had_inc, else: false

        cond do
          matchlen < 8 and had_inc ->
            false

          ip_bits < matchlen ->
            false

          true ->
            sanity_check_bits(rest, ip_bits - matchlen, jumps, :match, matchlen < 8)
        end
    end
  end

  # DEFAULT
  defp sanity_check_bits(
         <<1::1, 1::1, 1::1, rest::bitstring>>,
         ip_bits,
         jumps,
         prev_op,
         _had_inc
       ) do
    if prev_op == :default do
      false
    else
      case decode_asn(rest) do
        :invalid -> false
        {_asn, rest} -> sanity_check_bits(rest, ip_bits, jumps, :default, false)
      end
    end
  end

  # Instruction straddles EOF (1- or 2-bit tail of `1`s)
  defp sanity_check_bits(_rest, _ip_bits, _jumps, _prev_op, _had_inc), do: false

  # --- Variable-length decoders (Core `DecodeBits`) ---------------------------
  #
  # Compiled into prefix-free bitstring pattern-matching clauses. Each class k
  # matches k `1`-bits followed by a `0`-bit (omitted on the final class) and
  # `bit_sizes[k]` big-endian mantissa bits.

  # ASN_BIT_SIZES = [15..24], minval = 1
  asn_classes =
    Enum.map_reduce(Enum.with_index(15..24), 1, fn {size, k}, base ->
      {{k, size, base}, base + Bitwise.bsl(1, size)}
    end)
    |> elem(0)

  for {k, size, base} <- asn_classes do
    if k < 9 do
      prefix = Bitwise.bsl(Bitwise.bsl(1, k) - 1, 1)
      prefix_bits = k + 1

      defp decode_asn(
             <<unquote(prefix)::size(unquote(prefix_bits)), m::unsigned-big-size(unquote(size)),
               rest::bitstring>>
           ),
           do: {unquote(base) + m, rest}
    else
      prefix = Bitwise.bsl(1, k) - 1

      defp decode_asn(
             <<unquote(prefix)::size(unquote(k)), m::unsigned-big-size(unquote(size)),
               rest::bitstring>>
           ),
           do: {unquote(base) + m, rest}
    end
  end

  defp decode_asn(_), do: :invalid

  # MATCH_BIT_SIZES = [1..8], minval = 2.
  # Class k yields value 2^(k+1) + m, so matchlen = bit_width(val) - 1 = k + 1
  # and the lower `matchlen` pattern bits are directly `m`.
  for {size, k} <- Enum.with_index(1..8) do
    if k < 7 do
      prefix = Bitwise.bsl(Bitwise.bsl(1, k) - 1, 1)
      prefix_bits = k + 1

      defp decode_match(
             <<unquote(prefix)::size(unquote(prefix_bits)),
               pattern::unsigned-big-size(unquote(size)), rest::bitstring>>
           ),
           do: {unquote(size), pattern, rest}
    else
      prefix = Bitwise.bsl(1, k) - 1

      defp decode_match(
             <<unquote(prefix)::size(unquote(k)), pattern::unsigned-big-size(unquote(size)),
               rest::bitstring>>
           ),
           do: {unquote(size), pattern, rest}
    end
  end

  defp decode_match(_), do: :invalid

  # JUMP_BIT_SIZES = [5..30], minval = 17
  jump_classes =
    Enum.map_reduce(Enum.with_index(5..30), 17, fn {size, k}, base ->
      {{k, size, base}, base + Bitwise.bsl(1, size)}
    end)
    |> elem(0)

  for {k, size, base} <- jump_classes do
    if k < 25 do
      prefix = Bitwise.bsl(Bitwise.bsl(1, k) - 1, 1)
      prefix_bits = k + 1

      defp decode_jump(
             <<unquote(prefix)::size(unquote(prefix_bits)), m::unsigned-big-size(unquote(size)),
               rest::bitstring>>
           ),
           do: {unquote(base) + m, rest}
    else
      prefix = Bitwise.bsl(1, k) - 1

      defp decode_jump(
             <<unquote(prefix)::size(unquote(k)), m::unsigned-big-size(unquote(size)),
               rest::bitstring>>
           ),
           do: {unquote(base) + m, rest}
    end
  end

  defp decode_jump(_), do: :invalid

  defp reverse_bits_per_byte(bin) do
    for <<b <- bin>>, into: <<>>, do: <<elem(@rev_byte, b)>>
  end
end
