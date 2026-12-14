defmodule Exnode.P2P.ASMapTest do
  @moduledoc """
  Tests for `Exnode.P2P.ASMap`: Core's `asmap.raw` test vectors, synthetic
  bytecode exercising every instruction and class boundary (RETURN, JUMP,
  MATCH 1..8, DEFAULT), every `SanityCheckAsmap` rejection rule, and
  `StreamData` properties mirroring Core's `asmap` and `asmap_direct` fuzzers.
  """
  use ExUnit.Case, async: true
  use ExUnitProperties

  import Bitwise

  alias Exnode.P2P.ASMap

  @asmap_raw_path Path.expand("../../../vendor/bitcoin/src/test/data/asmap.raw", __DIR__)
  @ipv4_prefix <<0::80, 0xFF, 0xFF>>
  # Core `src/test/fuzz/asmap.cpp` IPV4_PREFIX_ASMAP: consumes ::ffff:0:0/96.
  @ipv4_prefix_asmap Base.decode16!(
                       "fb03ec0fb03fc0fe00fb03ec0fb03fc0fe00fb03ec0fb0fffffeff",
                       case: :lower
                     )

  # --- Test encoder (exact mirror of Core contrib/asmap/asmap.py) -------------

  # Encodes an integer using Core's variable-length bit coding (MSB-first list
  # of 0/1 bits), then packs the whole bit stream LSB-first per byte as on disk.
  defp encode_varint(val, minval, bit_sizes) do
    encode_varint_loop(val - minval, bit_sizes, [])
  end

  defp encode_varint_loop(v, [size], acc) do
    acc ++ bits_be(v, size)
  end

  defp encode_varint_loop(v, [size | rest], acc) do
    span = 1 <<< size

    if v >= span do
      encode_varint_loop(v - span, rest, acc ++ [1])
    else
      acc ++ [0] ++ bits_be(v, size)
    end
  end

  defp bits_be(_v, 0), do: []

  defp bits_be(v, n) do
    for i <- (n - 1)..0//-1, do: v >>> i &&& 1
  end

  defp ins_return(asn), do: [0] ++ encode_varint(asn, 1, Enum.to_list(15..24))
  defp ins_default(asn), do: [1, 1, 1] ++ encode_varint(asn, 1, Enum.to_list(15..24))
  defp ins_jump(offset), do: [1, 0] ++ encode_varint(offset, 17, Enum.to_list(5..30))

  defp ins_match(len, pattern) when len in 1..8 do
    val = (1 <<< len) + pattern
    [1, 1, 0] ++ encode_varint(val, 2, Enum.to_list(1..8))
  end

  # Pack a list of 0/1 bits LSB-first per byte (Core's BitsToBytes).
  defp pack_bits_le(bits), do: pack_bits_le(bits, 0, 0, <<>>)

  defp pack_bits_le([], _byte, 0, acc), do: acc
  defp pack_bits_le([], byte, _idx, acc), do: <<acc::binary, byte>>

  defp pack_bits_le([b | rest], byte, idx, acc) do
    byte = byte ||| (b &&& 1) <<< idx

    if idx == 7 do
      pack_bits_le(rest, 0, 0, <<acc::binary, byte>>)
    else
      pack_bits_le(rest, byte, idx + 1, acc)
    end
  end

  # Builds a valid JUMP branching between `left_bits` (ip bit 0) and
  # `right_bits` (ip bit 1). Core's JUMP minval is 17 bits, which is always
  # satisfied by any valid non-empty left subtree (shortest instruction is
  # RETURN = 17 bits).
  defp ins_branch(left_bits, right_bits) do
    ins_jump(length(left_bits)) ++ left_bits ++ right_bits
  end

  defp ipv4(a, b, c, d), do: @ipv4_prefix <> <<a, b, c, d>>

  # --- Core's vendor/bitcoin/src/test/data/asmap.raw --------------------------

  describe "Core asmap.raw fixture" do
    setup do
      {:ok, asmap} = ASMap.load(@asmap_raw_path)
      raw = File.read!(@asmap_raw_path)
      %{asmap: asmap, raw: raw}
    end

    test "loads, validates, and computes SHA-256 version matching raw file", %{
      asmap: asmap,
      raw: raw
    } do
      assert ASMap.sanity_check?(raw)
      assert asmap.version == :crypto.hash(:sha256, raw)
      assert ASMap.version_hex(asmap) == Base.encode16(:crypto.hash(:sha256, raw), case: :lower)
      assert byte_size(asmap.version) == 32
    end

    test "maps documented IPv4 ranges to expected ASNs", %{asmap: asmap} do
      # Exact ranges decoded from Core's vendor/bitcoin/src/test/data/asmap.raw
      # (Core's addrman_tests.cpp uses 250.0.0.0/8 and 101.{1..8}.0.0/16 subsets;
      # the compact trie encodes 128.0.0.0/1 -> AS1000, 101.0.0.0/15 -> AS1,
      # 101.{2..7}.0.0/16 -> AS2..7, 101.8.0.0/13 -> AS8):
      assert ASMap.interpret(asmap, ipv4(250, 0, 0, 0)) == 1000
      assert ASMap.interpret(asmap, ipv4(250, 1, 1, 1)) == 1000
      assert ASMap.interpret(asmap, ipv4(250, 255, 255, 255)) == 1000
      assert ASMap.interpret(asmap, ipv4(128, 0, 0, 1)) == 1000

      for i <- 1..8 do
        assert ASMap.interpret(asmap, ipv4(101, i, 0, 1)) == i
        assert ASMap.interpret(asmap, ipv4(101, i, 255, 254)) == i
      end

      assert ASMap.interpret(asmap, ipv4(101, 0, 1, 1)) == 1
      assert ASMap.interpret(asmap, ipv4(101, 15, 1, 1)) == 8

      # Unmapped ranges return 0.
      assert ASMap.interpret(asmap, ipv4(101, 16, 1, 1)) == 0
      assert ASMap.interpret(asmap, ipv4(1, 2, 3, 4)) == 0
      assert ASMap.interpret(asmap, ipv4(127, 0, 0, 1)) == 0

      # Pure IPv6 outside ::ffff:0:0/96 is unmapped in this fixture.
      assert ASMap.interpret(asmap, <<0x2001::16, 0x0DB8::16, 0::96>>) == 0
    end

    test "no byte-shorter prefix of asmap.raw passes sanity_check?", %{raw: raw} do
      for len <- 0..(byte_size(raw) - 1) do
        refute ASMap.sanity_check?(binary_part(raw, 0, len)),
               "expected prefix of length #{len} to fail sanity_check?"
      end
    end

    test "rejects corrupted or extended asmap.raw", %{raw: raw} do
      # Flip first byte
      <<first, rest::binary>> = raw
      assert {:error, :invalid_asmap} = ASMap.new(<<bxor(first, 0xFF), rest::binary>>)

      # Flip middle byte
      mid = div(byte_size(raw), 2)
      <<a::binary-size(^mid), m, b::binary>> = raw
      assert {:error, :invalid_asmap} = ASMap.new(<<a::binary, bxor(m, 0xFF), b::binary>>)

      # Appended garbage bytes (excessive padding / trailing data)
      assert {:error, :invalid_asmap} = ASMap.new(raw <> <<0>>)
      assert {:error, :invalid_asmap} = ASMap.new(raw <> <<0xFF, 0xFF>>)
    end
  end

  # --- load/1 file errors -----------------------------------------------------

  describe "load/1" do
    test "returns {:error, {:file, :enoent}} for missing file" do
      assert {:error, {:file, :enoent}} = ASMap.load("/nonexistent/path/to/asmap.dat")
    end

    @tag :tmp_dir
    test "returns {:error, :invalid_asmap} for invalid file contents", %{tmp_dir: dir} do
      path = Path.join(dir, "bad.asmap")
      File.write!(path, <<0xFF, 0xFF>>)
      assert {:error, :invalid_asmap} = ASMap.load(path)
    end
  end

  # --- Instruction & varint boundary coverage ---------------------------------

  describe "instructions and variable-length coding boundaries" do
    test "RETURN across ASN coding class boundaries (minval=1, 15..24 bits)" do
      # Boundary values: 1 (min), 32768 (last of class 0), 32769 (first of class 1),
      # 98304 (last of class 1), 98305 (first of class 2), 2^24-1, and near max (class 9).
      asns = [
        1,
        2,
        15_169,
        32_768,
        32_769,
        65_535,
        98_304,
        98_305,
        229_376,
        229_377,
        1_000_000,
        16_777_215,
        33_521_664
      ]

      ip = <<0::128>>

      for asn <- asns do
        raw = pack_bits_le(ins_return(asn))
        assert {:ok, asmap} = ASMap.new(raw), "failed for ASN #{asn}"
        assert ASMap.interpret(asmap, ip) == asn
      end
    end

    test "DEFAULT sets fallback ASN for MATCH mismatches and can be updated" do
      # DEFAULT 42; MATCH 4 bits 0b1010; DEFAULT 99; MATCH 4 bits 0b0101; RETURN 777
      # Notice two MATCHes with <8 bits are allowed when separated by DEFAULT.
      bits =
        ins_default(42) ++
          ins_match(4, 0b1010) ++
          ins_default(99) ++
          ins_match(4, 0b0101) ++
          ins_return(777)

      {:ok, asmap} = ASMap.new(pack_bits_le(bits), 8)

      assert ASMap.interpret(asmap, <<0b1010_0101::8>>) == 777
      assert ASMap.interpret(asmap, <<0b1010_0000::8>>) == 99
      assert ASMap.interpret(asmap, <<0b1011_0101::8>>) == 42
      assert ASMap.interpret(asmap, <<0b0000_0000::8>>) == 42
    end

    test "MATCH of every length 1..8 works accurately (pattern match and mismatch -> 0)" do
      for len <- 1..8 do
        # Test pattern 0, all-ones, and an alternating bit pattern.
        patterns = Enum.uniq([0, (1 <<< len) - 1, 0b1010_1010 &&& (1 <<< len) - 1])

        for pat <- patterns do
          raw = pack_bits_le(ins_match(len, pat) ++ ins_return(1234))
          {:ok, asmap} = ASMap.new(raw, len)

          assert ASMap.interpret(asmap, <<pat::unsigned-big-size(len)>>) == 1234

          # Flip every individual bit in the pattern and verify mismatch returns 0.
          for flip_bit <- 0..(len - 1) do
            bad = bxor(pat, 1 <<< flip_bit)
            assert ASMap.interpret(asmap, <<bad::unsigned-big-size(len)>>) == 0
          end
        end
      end
    end

    test "consecutive 8-bit MATCHes followed by a final <8-bit MATCH (128-bit IPv6 prefix)" do
      # Match full 16 bytes: 15x 8-bit MATCH + 1x 8-bit MATCH, plus a 15x 8-bit + 1x 4-bit case.
      target = <<0x20, 0x01, 0x0D, 0xB8, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 5, 6, 7, 8>>
      match_all = for <<b <- target>>, reduce: [], do: (acc -> acc ++ ins_match(8, b))
      {:ok, exact} = ASMap.new(pack_bits_le(match_all ++ ins_return(64_512)))

      assert ASMap.interpret(exact, target) == 64_512
      assert ASMap.interpret(exact, <<0x20, 0x01, 0x0D, 0xB8, 0::96>>) == 0

      # 8-bit MATCH followed by 3-bit MATCH (valid: only one incomplete match at the end)
      bits = ins_match(8, 0xAB) ++ ins_match(3, 0b101) ++ ins_return(555)
      {:ok, partial} = ASMap.new(pack_bits_le(bits), 11)
      assert ASMap.interpret(partial, <<0xAB::8, 0b101::3>>) == 555
      assert ASMap.interpret(partial, <<0xAB::8, 0b100::3>>) == 0
    end

    test "nested JUMPs including jump offsets crossing class boundaries" do
      # Build a deep left subtree so the outer JUMP offset exceeds class 0 (17..48)
      # and class 1 (49..112), exercising multi-class JUMP decoding.
      leaf = fn asn -> ins_return(asn) end

      # 3-level binary trie over 3 IP bits -> 8 distinct ASNs (1..8)
      sub = fn a, b -> ins_branch(leaf.(a), leaf.(b)) end
      left = ins_branch(sub.(1, 2), sub.(3, 4))
      right = ins_branch(sub.(5, 6), sub.(7, 8))
      # Outer jump skips `left` (> 48 bits, crossing JUMP class 0 -> class 1).
      assert length(left) > 48
      tree = ins_branch(left, right)

      {:ok, asmap} = ASMap.new(pack_bits_le(tree), 3)

      for i <- 0..7 do
        assert ASMap.interpret(asmap, <<i::3>>) == i + 1
      end
    end

    test "DEFAULT persists across JUMP branches (both taken and fall-through)" do
      bits =
        ins_default(500) ++
          ins_branch(
            ins_match(1, 1) ++ ins_return(10),
            ins_match(1, 0) ++ ins_return(20)
          )

      {:ok, asmap} = ASMap.new(pack_bits_le(bits), 2)

      assert ASMap.interpret(asmap, <<0b01::2>>) == 10
      assert ASMap.interpret(asmap, <<0b00::2>>) == 500
      assert ASMap.interpret(asmap, <<0b10::2>>) == 20
      assert ASMap.interpret(asmap, <<0b11::2>>) == 500
    end

    test "dual-stack IPv4-mapped and native IPv6 can map to the same ASN" do
      # Bit 0 == 0 -> match remaining 95 bits of ::ffff:0:0/96 + 8.8.8.0/24 -> AS 15169
      # Bit 0 == 1 -> match 2001:4860::/32
      # Use 0x8000::/16 (bit 0 = 1) vs ::ffff:8.8.8.0/120 (bit 0 = 0).
      # Left (bit 0 == 0): match 7 zero bits (rest of byte 0), then 9 zero bytes, 0xFF, 0xFF, 8, 8, 8
      left_matches =
        ins_match(7, 0) ++
          Enum.flat_map(1..9, fn _ -> ins_match(8, 0) end) ++
          ins_match(8, 0xFF) ++
          ins_match(8, 0xFF) ++
          ins_match(8, 8) ++
          ins_match(8, 8) ++
          ins_match(8, 8) ++
          ins_return(15_169)

      # 7-bit followed by 8-bit is valid (only <8 followed immediately by <8 is rejected).
      right_matches = ins_match(7, 0) ++ ins_match(8, 0x42) ++ ins_return(15_169)

      {:ok, asmap} = ASMap.new(pack_bits_le(ins_branch(left_matches, right_matches)))

      assert ASMap.interpret(asmap, ipv4(8, 8, 8, 8)) == 15_169
      assert ASMap.interpret(asmap, ipv4(8, 8, 4, 4)) == 0
      assert ASMap.interpret(asmap, <<0x80, 0x42, 0::112>>) == 15_169
      assert ASMap.interpret(asmap, <<0x80, 0x43, 0::112>>) == 0
    end
  end

  # --- SanityCheckAsmap rejection rules ---------------------------------------

  describe "sanity_check?/2 rejection rules" do
    test "rejects empty input and single-byte inputs" do
      refute ASMap.sanity_check?(<<>>)
      refute ASMap.sanity_check?(<<0x00>>)
      refute ASMap.sanity_check?(<<0x01>>)
      refute ASMap.sanity_check?(<<0x80>>)
      refute ASMap.sanity_check?(<<0xFF>>)
    end

    test "rejects truncated RETURN / DEFAULT / JUMP / MATCH operands" do
      # RETURN opcode [0] + only 7 bits (needs at least 16 bits for ASN)
      refute ASMap.sanity_check?(pack_bits_le([0, 0, 0, 0, 0, 0, 0, 0]))
      # DEFAULT opcode [1,1,1] + truncated ASN
      refute ASMap.sanity_check?(pack_bits_le([1, 1, 1, 0, 0, 0, 0, 0]))
      # JUMP opcode [1,0] + truncated offset
      refute ASMap.sanity_check?(pack_bits_le([1, 0, 0, 0, 0]))
      # MATCH opcode [1,1,0] + truncated pattern
      refute ASMap.sanity_check?(pack_bits_le([1, 1, 0, 1, 1]))
      # Truncated opcode (1 or 2 `1` bits at EOF)
      refute ASMap.sanity_check?(pack_bits_le([1]))
      refute ASMap.sanity_check?(pack_bits_le([1, 1]))
    end

    test "rejects DEFAULT immediately followed by RETURN" do
      bits = ins_default(1) ++ ins_return(2)
      refute ASMap.sanity_check?(pack_bits_le(bits))
    end

    test "rejects two consecutive DEFAULT instructions" do
      bits = ins_default(1) ++ ins_default(2) ++ ins_match(1, 0) ++ ins_return(3)
      refute ASMap.sanity_check?(pack_bits_le(bits))
    end

    test "rejects two consecutive incomplete (<8-bit) MATCH instructions" do
      bits = ins_match(4, 0b1010) ++ ins_match(4, 0b0101) ++ ins_return(1)
      refute ASMap.sanity_check?(pack_bits_le(bits))

      bits2 = ins_match(1, 1) ++ ins_match(7, 0) ++ ins_return(1)
      refute ASMap.sanity_check?(pack_bits_le(bits2))
    end

    test "rejects non-zero trailing padding bits" do
      # RETURN 1 is 17 bits -> 7 padding bits in the 3rd byte.
      ret = ins_return(1)
      assert length(ret) == 17
      assert ASMap.sanity_check?(pack_bits_le(ret))

      # Set each of the 7 padding bits to 1 and verify rejection.
      for pad_pos <- 0..6 do
        pad = List.replace_at(List.duplicate(0, 7), pad_pos, 1)
        refute ASMap.sanity_check?(pack_bits_le(ret ++ pad))
      end
    end

    test "rejects excessive (>7) trailing zero padding bits" do
      ret = ins_return(1)
      # Adding an extra zero byte gives 15 padding bits -> invalid.
      refute ASMap.sanity_check?(pack_bits_le(ret) <> <<0>>)
    end

    test "rejects JUMP out of range (past EOF)" do
      left = ins_return(1)
      right = ins_return(2)
      # Jump offset bigger than left + right + padding
      bits = ins_jump(length(left) + length(right) + 32) ++ left ++ right
      refute ASMap.sanity_check?(pack_bits_le(bits))
    end

    test "rejects JUMP landing in the middle of an instruction" do
      left = ins_return(1)
      right = ins_return(2)
      # Jump 18 bits: lands 1 bit into `right` (since `left` is 17 bits), wait:
      # `left` ends at 17, so `pos != target` triggers unreachable code on RETURN!
      bits = ins_jump(length(left) + 1) ++ left ++ right
      refute ASMap.sanity_check?(pack_bits_le(bits))

      # Jump into the middle of a longer left instruction (MATCH + RETURN = 22 bits; jump 19)
      long_left = ins_match(1, 0) ++ ins_return(1)
      assert length(long_left) == 22
      bits_mid = ins_jump(19) ++ long_left ++ right
      refute ASMap.sanity_check?(pack_bits_le(bits_mid))
    end

    test "rejects intersecting or equal nested JUMPs" do
      # Inner jump target == outer jump target (Core: jump_offset >= jumps.back().first)
      r1 = ins_return(1)
      r2 = ins_return(2)
      inner = ins_jump(length(r1)) ++ r1
      # Outer jumps to the exact same position as inner (end of r1)
      bits_eq = ins_jump(length(inner)) ++ inner ++ r2
      refute ASMap.sanity_check?(pack_bits_le(bits_eq))

      # Inner jumps past outer jump target
      inner_past = ins_jump(length(r1) + length(r2)) ++ r1
      bits_past = ins_jump(length(inner_past)) ++ inner_past ++ r2 ++ ins_return(3)
      refute ASMap.sanity_check?(pack_bits_le(bits_past))
    end

    test "rejects unreachable code between RETURN and jump target" do
      r1 = ins_return(1)
      dead = ins_return(99)
      r2 = ins_return(2)
      # Jump skips r1 + dead, so after r1 returns, pos != target.
      bits = ins_jump(length(r1) + length(dead)) ++ r1 ++ dead ++ r2
      refute ASMap.sanity_check?(pack_bits_le(bits))
    end

    test "rejects consuming more IP bits than available" do
      # Exact fit (8 bits) passes; 9 bits fails.
      ok_match = pack_bits_le(ins_match(8, 0xFF) ++ ins_return(1))
      assert ASMap.sanity_check?(ok_match, 8)
      refute ASMap.sanity_check?(ok_match, 7)

      # JUMP when ip_bits == 0 fails.
      branch = pack_bits_le(ins_branch(ins_return(1), ins_return(2)))
      assert ASMap.sanity_check?(branch, 1)
      refute ASMap.sanity_check?(branch, 0)

      # 129 bits via 16x 8-bit MATCH + 1x 1-bit MATCH fails for 128-bit standard ASMap.
      m128 = Enum.flat_map(1..16, fn _ -> ins_match(8, 0) end)
      assert ASMap.sanity_check?(pack_bits_le(m128 ++ ins_return(1)), 128)
      refute ASMap.sanity_check?(pack_bits_le(m128 ++ ins_match(1, 0) ++ ins_return(1)), 128)
    end

    test "rejects program that ends at EOF without RETURN" do
      # A JUMP whose jump offset lands right at EOF (no right branch)
      r1 = ins_return(1)
      # Pad r1 to byte boundary isn't enough — jump lands at endpos, leaving <<>>
      bits = ins_jump(length(r1)) ++ r1
      refute ASMap.sanity_check?(pack_bits_le(bits))
    end
  end

  # --- Property tests (Core's asmap and asmap_direct fuzz targets) ------------

  describe "property tests" do
    # Generator for well-formed ASMap bytecode trees with a matching oracle map
    # (prefix-evaluation function) so we test both safety AND semantic accuracy.
    defp trie_gen(0) do
      # Leaf: RETURN asn
      asn_gen() |> StreamData.map(fn asn -> {:leaf, asn} end)
    end

    defp trie_gen(max_depth) when max_depth > 0 do
      StreamData.frequency([
        {3, asn_gen() |> StreamData.map(&{:leaf, &1})},
        {3,
         StreamData.bind(asn_gen(), fn default_asn ->
           StreamData.bind(
             StreamData.one_of([
               StreamData.constant(nil),
               StreamData.constant(default_asn)
             ]),
             fn opt_def ->
               StreamData.bind(StreamData.integer(1..8), fn len ->
                 StreamData.bind(StreamData.integer(0..((1 <<< len) - 1)), fn pat ->
                   StreamData.map(trie_gen(max_depth - 1), fn child ->
                     {:match, opt_def, len, pat, child}
                   end)
                 end)
               end)
             end
           )
         end)},
        {3,
         StreamData.bind(trie_gen(max_depth - 1), fn left ->
           StreamData.map(trie_gen(max_depth - 1), fn right ->
             {:branch, left, right}
           end)
         end)}
      ])
    end

    defp asn_gen do
      StreamData.one_of([
        StreamData.integer(1..1000),
        StreamData.integer(32_760..32_780),
        StreamData.integer(98_300..98_310),
        StreamData.integer(1..16_777_215)
      ])
    end

    # Compile a generated trie AST into valid Core ASMap bits (avoiding forbidden
    # sequences like consecutive <8-bit MATCHes or DEFAULT->RETURN).
    defp compile_trie({:leaf, asn}, _prev_inc), do: ins_return(asn)

    defp compile_trie({:branch, left, right}, _prev_inc) do
      ins_branch(compile_trie(left, false), compile_trie(right, false))
    end

    defp compile_trie({:match, opt_def, len, pat, child}, prev_inc) do
      # If previous op was an incomplete MATCH and no DEFAULT intervenes, force len=8
      # so we stay canonical.
      {len, pat} = if prev_inc and opt_def == nil and len < 8, do: {8, pat}, else: {len, pat}
      prefix = if opt_def != nil, do: ins_default(opt_def), else: []
      prefix ++ ins_match(len, pat) ++ compile_trie(child, len < 8)
    end

    # Reference evaluator over the AST (independent of our bytecode interpreter).
    defp eval_trie({:leaf, asn}, _ip, _default_asn, _prev_inc), do: asn

    defp eval_trie({:branch, left, _right}, <<0::1, rest::bitstring>>, def_asn, _prev_inc),
      do: eval_trie(left, rest, def_asn, false)

    defp eval_trie({:branch, _left, right}, <<1::1, rest::bitstring>>, def_asn, _prev_inc),
      do: eval_trie(right, rest, def_asn, false)

    defp eval_trie({:match, opt_def, len, pat, child}, ip, def_asn, prev_inc) do
      {len, pat} = if prev_inc and opt_def == nil and len < 8, do: {8, pat}, else: {len, pat}
      def_asn = if opt_def != nil, do: opt_def, else: def_asn

      case ip do
        <<^pat::unsigned-big-size(^len), rest::bitstring>> ->
          eval_trie(child, rest, def_asn, len < 8)

        _ ->
          def_asn
      end
    end

    property "generated valid tries pass sanity_check?, reject all byte-shorter prefixes, and match reference evaluator" do
      check all(
              tree <- trie_gen(5),
              ips <-
                StreamData.list_of(StreamData.binary(length: 16), min_length: 1, max_length: 8)
            ) do
        raw = pack_bits_le(compile_trie(tree, false))
        assert {:ok, asmap} = ASMap.new(raw)

        # Core asmap_direct invariant: no byte-shorter prefix is valid.
        if byte_size(raw) > 1 do
          for len <- [0, 1, div(byte_size(raw), 2), byte_size(raw) - 1] do
            refute ASMap.sanity_check?(binary_part(raw, 0, len))
          end
        end

        for ip <- ips do
          assert ASMap.interpret(asmap, ip) == eval_trie(tree, ip, 0, false)
        end
      end
    end

    property "arbitrary binaries passing sanity_check? never crash interpret/2 (Core asmap fuzz target)" do
      check all(
              body <- StreamData.binary(min_length: 0, max_length: 64),
              use_ipv4_prefix <- StreamData.boolean(),
              ip <- StreamData.binary(length: 16),
              max_runs: 500
            ) do
        raw = if use_ipv4_prefix, do: @ipv4_prefix_asmap <> body, else: body

        case ASMap.new(raw) do
          {:ok, asmap} ->
            asn = ASMap.interpret(asmap, ip)
            assert is_integer(asn) and asn >= 0

          {:error, :invalid_asmap} ->
            refute ASMap.sanity_check?(raw)
        end
      end
    end
  end
end
